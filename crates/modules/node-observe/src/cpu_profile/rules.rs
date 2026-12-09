//! `cpusys` and `cpuidle` AutoTracing rules, built on the rule runtime
//! ([`crate::rules`]).
//!
//! - **cpusys** (host): system CPU % from `/proc/stat` between ticks; when
//!   it is above the system threshold (45) and rose more than the delta
//!   threshold (20) points since the previous sample, the whole
//!   host is sampled.
//! - **cpuidle** (containers): per-container user / system / total CPU %
//!   of the container's capacity (`min(cpuset, quota/period)`) between
//!   ticks; a container above an absolute threshold (75 / 45 / 90) with a
//!   rise above its delta threshold (45 / 20 / 55) scores the summed
//!   excess; the highest score (ties: smaller id) outside its cooldown is
//!   sampled, filtered to its cgroup. An optional container filter
//!   limits the candidates.
//!
//! The sampling window (10 s) runs on a background thread; its flame
//! graph becomes the event's `flamedata` next to the threshold fields.
//! The cooldown (1800 s) starts with the trace and is persisted, so it
//! survives restarts.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::resource::HostResource;
use node_platform::{Container, CpuTimes, Platform};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{CpuProfileOptions, CpuProfileSession, CpuSamplerSource, UserStackResolver};
use crate::autotracing_run::{CpuInputs, ManualRun, describe, find_container};
use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::rules::threshold::validate_percent;
use crate::rules::{ContainerFilter, Cooldown, Threshold, max_score, select_target};
use crate::softirq_tracing::StackSymbolizer;

/// Opens the sampler of one window.
pub type SamplerFactory =
    Arc<dyn Fn(&CpuProfileOptions) -> Result<Box<dyn CpuSamplerSource>, String> + Send + Sync>;

/// Shared sampling machinery of both rules.
struct Sampling {
    factory: SamplerFactory,
    kernel: Arc<dyn StackSymbolizer>,
    user: Arc<dyn UserStackResolver>,
    run_duration: Duration,
}

/// A window: the body prefix and the profile identity.
struct Window {
    body: Value,
    resource: HostResource,
    /// `service.name` of the profile (the profiled workload).
    service: String,
    started_unix_nano: i64,
    options: CpuProfileOptions,
}

/// A window in flight and its result channel.
struct Running {
    window: Window,
    result: Mutex<Receiver<Result<super::CpuProfile, String>>>,
}

fn wall_nanos(wall: SystemTime) -> i64 {
    wall.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

impl Sampling {
    fn start(
        &self,
        options: CpuProfileOptions,
    ) -> Option<Mutex<Receiver<Result<super::CpuProfile, String>>>> {
        let (factory, kernel, user) =
            (self.factory.clone(), self.kernel.clone(), self.user.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("cpu-profile".into())
            .spawn(move || {
                let result = (|| {
                    let source = factory(&options)?;
                    std::thread::sleep(options.duration);
                    CpuProfileSession::new(source, kernel, user).finish()
                })();
                let _ = tx.send(result);
            })
            .ok()?;
        Some(Mutex::new(rx))
    }
}

/// Poll a running window; when it finished successfully, the event (with
/// the profile reference) and the profile upload.
fn collect(
    running: &mut Option<Running>,
    name: &str,
    wall: SystemTime,
    error_count: &mut u64,
) -> Vec<CollectedRecord> {
    let Some(r) = running.as_ref() else {
        return Vec::new();
    };
    let received = r
        .result
        .lock()
        .map(|rx| rx.try_recv())
        .unwrap_or(Err(TryRecvError::Disconnected));
    let outcome = match received {
        Err(TryRecvError::Empty) => return Vec::new(),
        Err(TryRecvError::Disconnected) => {
            Err("sampling thread exited without a result".to_string())
        }
        Ok(outcome) => outcome,
    };
    let Running { window, .. } = running.take().expect("running");
    let Ok(profile) = outcome else {
        *error_count += 1;
        return Vec::new();
    };
    window_records(window, profile, name, wall, None)
}

/// The event (with the profile reference) and the profile upload of a
/// finished window; `task_id`: the managed task of a manual run.
fn window_records(
    window: Window,
    profile: super::CpuProfile,
    name: &str,
    wall: SystemTime,
    task_id: Option<Uuid>,
) -> Vec<CollectedRecord> {
    let Window {
        mut body,
        resource,
        service,
        started_unix_nano,
        options,
    } = window;
    let upload = profile.upload(
        service,
        resource.clone(),
        task_id,
        options.frequency_hz,
        started_unix_nano,
        options.duration,
    );
    body["profile"] = upload.reference_json();
    body["sample_event"] = profile.sample_event.into();
    profile.graph.write_into(&mut body);
    let observed = wall_nanos(wall);
    vec![
        CollectedRecord::Event(HostEvent {
            schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
            id: Uuid::now_v7(),
            domain: EventDomain::HostAutotracing,
            name: name.to_string(),
            kind: EventKind::Anomaly,
            severity: Severity::Warn,
            time_unix_nano: observed,
            observed_time_unix_nano: observed,
            body,
            collector_name: Some(name.to_string()),
            task_id,
            resource,
        }),
        CollectedRecord::Profile(Box::new(upload)),
    ]
}

fn load_cooldown(path: &Option<PathBuf>, interval: Duration, error_count: &mut u64) -> Cooldown {
    match path {
        Some(p) => {
            Cooldown::load(p, interval, Duration::ZERO, SystemTime::now()).unwrap_or_else(|_| {
                *error_count += 1;
                Cooldown::new(interval)
            })
        }
        None => Cooldown::new(interval),
    }
}

fn save_cooldown(
    cooldown: &Cooldown,
    path: &Option<PathBuf>,
    now: Duration,
    wall: SystemTime,
    error_count: &mut u64,
) {
    if let Some(p) = path
        && cooldown.save(p, now, wall).is_err()
    {
        *error_count += 1;
    }
}

// --- cpusys ----------------------------------------------------------------

/// `cpusys` rule configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpusysConfig {
    pub sys_threshold: i64,
    pub delta_sys_threshold: i64,
    pub cooldown: Duration,
    pub run_duration: Duration,
}

impl Default for CpusysConfig {
    fn default() -> Self {
        Self {
            sys_threshold: 45,
            delta_sys_threshold: 20,
            cooldown: Duration::from_secs(1800),
            run_duration: Duration::from_secs(10),
        }
    }
}

impl CpusysConfig {
    pub fn validate(&self) -> Result<(), String> {
        validate_percent("system threshold", self.sys_threshold)?;
        validate_percent("system delta threshold", self.delta_sys_threshold)?;
        if self.run_duration.as_secs() == 0 {
            return Err("perf duration must be positive".into());
        }
        Ok(())
    }
}

/// System % between samples and its change.
#[derive(Debug, Clone, Copy, Default)]
struct SysState {
    previous: Option<(u64, u64)>,
    percent: Option<i64>,
    delta: i64,
}

impl SysState {
    /// Fold a `/proc/stat` sample in; `true` when a percentage is known.
    fn update(&mut self, t: CpuTimes) -> bool {
        let (system, total) = (t.system, t.total());
        let previous = self.previous.replace((system, total));
        let Some((ps, pt)) = previous else {
            return false;
        };
        if system < ps || total < pt || system - ps > total - pt {
            self.percent = None;
            self.delta = 0;
            return false;
        }
        if total == pt {
            return false;
        }
        let percent = (100 * (system - ps) / (total - pt)) as i64;
        self.delta = self.percent.map_or(0, |p| percent - p);
        self.percent = Some(percent);
        true
    }
}

const HOST_KEY: &str = "host";

/// The cpusys rule as a collector.
pub struct CpusysCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    config: CpusysConfig,
    sampling: Sampling,
    state: SysState,
    running: Option<Running>,
    cooldown: Cooldown,
    state_path: Option<PathBuf>,
    origin: Instant,
    error_count: u64,
}

impl std::fmt::Debug for CpusysCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CpusysCollector")
            .field("config", &self.config)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl CpusysCollector {
    pub fn new(
        platform: Arc<dyn Platform>,
        config: CpusysConfig,
        factory: SamplerFactory,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
        state_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        config.validate()?;
        let mut error_count = 0;
        let cooldown = load_cooldown(&state_path, config.cooldown, &mut error_count);
        Ok(Self {
            id: CollectorId::new("cpusys"),
            platform,
            sampling: Sampling {
                factory,
                kernel,
                user,
                run_duration: config.run_duration,
            },
            config,
            state: SysState::default(),
            running: None,
            cooldown,
            state_path,
            origin: Instant::now(),
            error_count,
        })
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    pub fn sampling(&self) -> bool {
        self.running.is_some()
    }

    fn tick_at(&mut self, now: Duration, wall: SystemTime) -> Vec<CollectedRecord> {
        let records: Vec<CollectedRecord> =
            collect(&mut self.running, "cpusys", wall, &mut self.error_count)
                .into_iter()
                .collect();
        let Ok(times) = self.platform.cpu_stat() else {
            self.error_count += 1;
            return records;
        };
        if !self.state.update(times)
            || self.running.is_some()
            || !self.cooldown.ready(HOST_KEY, now)
        {
            return records;
        }
        let percent = self.state.percent.unwrap_or(0);
        let threshold =
            Threshold::with_delta(self.config.sys_threshold, self.config.delta_sys_threshold);
        if threshold.score(percent, self.state.delta).is_none() {
            return records;
        }
        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return records;
        };
        self.cooldown.trigger(HOST_KEY, now);
        save_cooldown(
            &self.cooldown,
            &self.state_path,
            now,
            wall,
            &mut self.error_count,
        );
        let body = json!({
            "system_percent": percent,
            "system_percent_threshold": self.config.sys_threshold,
            "system_percent_delta": self.state.delta,
            "system_percent_delta_threshold": self.config.delta_sys_threshold,
        });
        let options = CpuProfileOptions {
            duration: self.sampling.run_duration,
            ..CpuProfileOptions::default()
        };
        let service = format!("host:{}", resource.host_name);
        match self.sampling.start(options.clone()) {
            Some(result) => {
                self.running = Some(Running {
                    window: Window {
                        body,
                        resource,
                        service,
                        started_unix_nano: wall_nanos(wall),
                        options,
                    },
                    result,
                })
            }
            None => self.error_count += 1,
        }
        records
    }
}

impl Collector for CpusysCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }
    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }
    fn tick(&mut self) -> Vec<CollectedRecord> {
        let now = self.origin.elapsed();
        self.tick_at(now, SystemTime::now())
    }
}

// --- cpuidle ---------------------------------------------------------------

/// `cpuidle` rule configuration.
#[derive(Debug, Clone)]
pub struct CpuidleConfig {
    pub user_threshold: i64,
    pub sys_threshold: i64,
    pub usage_threshold: i64,
    pub delta_user_threshold: i64,
    pub delta_sys_threshold: i64,
    pub delta_usage_threshold: i64,
    pub cooldown: Duration,
    pub run_duration: Duration,
    /// Container filter; `None`: every container.
    pub filter: Option<ContainerFilter>,
}

impl Default for CpuidleConfig {
    fn default() -> Self {
        Self {
            user_threshold: 75,
            sys_threshold: 45,
            usage_threshold: 90,
            delta_user_threshold: 45,
            delta_sys_threshold: 20,
            delta_usage_threshold: 55,
            cooldown: Duration::from_secs(1800),
            run_duration: Duration::from_secs(10),
            filter: None,
        }
    }
}

impl CpuidleConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, v) in [
            ("user threshold", self.user_threshold),
            ("system threshold", self.sys_threshold),
            ("usage threshold", self.usage_threshold),
            ("user delta threshold", self.delta_user_threshold),
            ("system delta threshold", self.delta_sys_threshold),
            ("usage delta threshold", self.delta_usage_threshold),
        ] {
            validate_percent(name, v)?;
        }
        if self.run_duration.as_secs() == 0 {
            return Err("perf duration must be positive".into());
        }
        Ok(())
    }

    fn thresholds(&self) -> [Threshold; 3] {
        [
            Threshold::with_delta(self.user_threshold, self.delta_user_threshold),
            Threshold::with_delta(self.sys_threshold, self.delta_sys_threshold),
            Threshold::with_delta(self.usage_threshold, self.delta_usage_threshold),
        ]
    }
}

/// user / system / total.
type Triple = [i64; 3];

/// Per-container CPU state between ticks.
#[derive(Debug, Clone, Default)]
struct ContainerState {
    cgroup_path: String,
    previous: Option<([u64; 3], Duration)>,
    percent: Option<Triple>,
    delta: Triple,
    sampled: bool,
}

impl ContainerState {
    fn reset(&mut self) {
        self.previous = None;
        self.percent = None;
        self.delta = [0; 3];
    }

    /// Fold a sample in; `true` when a percentage is known for this tick.
    fn update(&mut self, usage: [u64; 3], capacity: f64, now: Duration) -> bool {
        let previous = self.previous.replace((usage, now));
        let Some((prev, at)) = previous else {
            return false;
        };
        let elapsed_us = now.saturating_sub(at).as_micros() as f64;
        if usage.iter().zip(prev).any(|(c, p)| *c < p) || elapsed_us <= 0.0 || capacity <= 0.0 {
            self.percent = None;
            self.delta = [0; 3];
            return false;
        }
        let pct = |i: usize| ((usage[i] - prev[i]) as f64 * 100.0 / elapsed_us / capacity) as i64;
        let current = [pct(0), pct(1), pct(2)];
        self.delta = match self.percent {
            Some(p) => [current[0] - p[0], current[1] - p[1], current[2] - p[2]],
            None => [0; 3],
        };
        self.percent = Some(current);
        true
    }
}

/// The cpuidle threshold fields of one container.
fn idle_body(c: &CpuidleConfig, state: &ContainerState) -> Value {
    let p = state.percent.unwrap_or_default();
    let d = state.delta;
    json!({
        "user_percent": p[0],
        "user_percent_threshold": c.user_threshold,
        "user_percent_delta": d[0],
        "user_percent_delta_threshold": c.delta_user_threshold,
        "system_percent": p[1],
        "system_percent_threshold": c.sys_threshold,
        "system_percent_delta": d[1],
        "system_percent_delta_threshold": c.delta_sys_threshold,
        "total_percent": p[2],
        "total_percent_threshold": c.usage_threshold,
        "total_percent_delta": d[2],
        "total_percent_delta_threshold": c.delta_usage_threshold,
    })
}

/// The cpuidle rule as a collector.
pub struct CpuidleCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    config: CpuidleConfig,
    sampling: Sampling,
    containers: HashMap<String, ContainerState>,
    running: Option<Running>,
    cooldown: Cooldown,
    state_path: Option<PathBuf>,
    origin: Instant,
    error_count: u64,
}

impl std::fmt::Debug for CpuidleCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CpuidleCollector")
            .field("containers", &self.containers.len())
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl CpuidleCollector {
    pub fn new(
        platform: Arc<dyn Platform>,
        config: CpuidleConfig,
        factory: SamplerFactory,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
        state_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        config.validate()?;
        let mut error_count = 0;
        let cooldown = load_cooldown(&state_path, config.cooldown, &mut error_count);
        Ok(Self {
            id: CollectorId::new("cpuidle"),
            platform,
            sampling: Sampling {
                factory,
                kernel,
                user,
                run_duration: config.run_duration,
            },
            config,
            containers: HashMap::new(),
            running: None,
            cooldown,
            state_path,
            origin: Instant::now(),
            error_count,
        })
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    pub fn sampling(&self) -> bool {
        self.running.is_some()
    }

    fn tick_at(&mut self, now: Duration, wall: SystemTime) -> Vec<CollectedRecord> {
        let records: Vec<CollectedRecord> =
            collect(&mut self.running, "cpuidle", wall, &mut self.error_count)
                .into_iter()
                .collect();
        let Ok(containers) = self.platform.containers() else {
            self.error_count += 1;
            return records;
        };
        let watched: BTreeMap<&str, &Container> = containers
            .iter()
            .filter(|c| self.config.filter.as_ref().is_none_or(|f| f.matches(c)))
            .map(|c| (c.id.as_str(), c))
            .collect();
        self.containers
            .retain(|id, _| watched.contains_key(id.as_str()));
        self.cooldown.retain(|id| watched.contains_key(id));

        for (id, c) in &watched {
            let state = self.containers.entry(id.to_string()).or_default();
            if state.cgroup_path != c.cgroup_path {
                state.reset();
                state.cgroup_path = c.cgroup_path.clone();
            }
            state.sampled = match self.platform.container_cpu_sample(c) {
                Ok(s) => state.update([s.user_us, s.system_us, s.total_us], s.capacity_cores, now),
                // The container may have gone between listing and reading.
                Err(_) => false,
            };
        }
        if self.running.is_some() {
            return records;
        }
        let thresholds = self.config.thresholds();
        let candidates: Vec<(String, i64)> = self
            .containers
            .iter()
            .filter(|(_, s)| s.sampled)
            .filter_map(|(id, s)| {
                let p = s.percent?;
                max_score((0..3).map(|i| (&thresholds[i], p[i], s.delta[i])))
                    .map(|score| (id.clone(), score))
            })
            .collect();
        let Some((id, _)) = select_target(candidates, &self.cooldown, now) else {
            return records;
        };
        let Ok(mut resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return records;
        };
        let container = watched[id.as_str()];
        (resource.container, resource.kubernetes) = container.to_host_contexts();
        self.cooldown.trigger(&id, now);
        save_cooldown(
            &self.cooldown,
            &self.state_path,
            now,
            wall,
            &mut self.error_count,
        );
        let body = idle_body(&self.config, &self.containers[&id]);
        // The profiled workload: pod, else container name, else id.
        let service = container
            .pod_name
            .clone()
            .or_else(|| container.name.clone())
            .unwrap_or_else(|| id.clone());
        let options = CpuProfileOptions {
            duration: self.sampling.run_duration,
            container_id: Some(id),
            ..CpuProfileOptions::default()
        };
        match self.sampling.start(options.clone()) {
            Some(result) => {
                self.running = Some(Running {
                    window: Window {
                        body,
                        resource,
                        service,
                        started_unix_nano: wall_nanos(wall),
                        options,
                    },
                    result,
                })
            }
            None => self.error_count += 1,
        }
        records
    }
}

impl Collector for CpuidleCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }
    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }
    fn tick(&mut self) -> Vec<CollectedRecord> {
        let now = self.origin.elapsed();
        self.tick_at(now, SystemTime::now())
    }
}

// --- manual runs (managed `autotracing_run`) --------------------------------

/// Pre-sample length when cpuidle picks the busiest container itself.
const PICK_SAMPLE: Duration = Duration::from_secs(1);

/// One window on the caller's thread.
fn sample_blocking(
    inputs: &CpuInputs,
    options: &CpuProfileOptions,
    cancel: &AtomicBool,
) -> Result<super::CpuProfile, String> {
    let source = (inputs.factory)(options).map_err(|e| format!("cpu sampling: {e}"))?;
    if !crate::autotracing_run::sleep_unless_cancelled(cancel, options.duration) {
        return Err("cancelled".into());
    }
    CpuProfileSession::new(source, inputs.kernel.clone(), inputs.user.clone())
        .finish()
        .map_err(|e| format!("cpu sampling: {e}"))
}

/// cpusys, fired now: the host is sampled for the rule's window and the
/// system CPU % is measured over it.
pub(crate) fn run_cpusys_now(
    platform: &dyn Platform,
    inputs: &CpuInputs,
    task_id: Option<Uuid>,
    cancel: &AtomicBool,
) -> Result<ManualRun, String> {
    let config = &inputs.cpusys;
    let resource = platform
        .host_resource()
        .map_err(|e| format!("host resource: {e}"))?;
    let mut state = SysState::default();
    state.update(platform.cpu_stat().map_err(|e| format!("cpu stat: {e}"))?);
    let options = CpuProfileOptions {
        duration: config.run_duration,
        ..CpuProfileOptions::default()
    };
    let started = SystemTime::now();
    let profile = sample_blocking(inputs, &options, cancel)?;
    state.update(platform.cpu_stat().map_err(|e| format!("cpu stat: {e}"))?);
    let percent = state.percent.unwrap_or(0);
    let samples = profile.samples;
    let body = json!({
        "system_percent": percent,
        "system_percent_threshold": config.sys_threshold,
        "system_percent_delta": 0,
        "system_percent_delta_threshold": config.delta_sys_threshold,
    });
    let window = Window {
        body,
        service: format!("host:{}", resource.host_name),
        resource,
        started_unix_nano: wall_nanos(started),
        options,
    };
    Ok(ManualRun {
        records: window_records(window, profile, "cpusys", SystemTime::now(), task_id),
        summary: format!(
            "cpusys: host system CPU {percent}% over {}s, {samples} samples",
            config.run_duration.as_secs()
        ),
    })
}

/// cpuidle, fired now: `container_id`, else the busiest container passing
/// the rule's filter (total CPU over a 1 s pre-sample), sampled for the
/// rule's window; its CPU % is measured over that window.
pub(crate) fn run_cpuidle_now(
    platform: &dyn Platform,
    inputs: &CpuInputs,
    container_id: Option<&str>,
    task_id: Option<Uuid>,
    cancel: &AtomicBool,
) -> Result<ManualRun, String> {
    let config = &inputs.cpuidle;
    let origin = Instant::now();
    let containers = platform
        .containers()
        .map_err(|e| format!("containers: {e}"))?;
    let read = |c: &Container, state: &mut ContainerState| match platform.container_cpu_sample(c) {
        Ok(s) => Ok(state.update(
            [s.user_us, s.system_us, s.total_us],
            s.capacity_cores,
            origin.elapsed(),
        )),
        Err(e) => Err(format!("cpu of container {}: {e}", describe(c))),
    };
    let (container, mut state) = match container_id {
        Some(id) => {
            let c = find_container(&containers, id)?;
            let mut state = ContainerState::default();
            read(c, &mut state)?;
            (c, state)
        }
        None => {
            let mut states: Vec<(&Container, ContainerState)> = containers
                .iter()
                .filter(|c| config.filter.as_ref().is_none_or(|f| f.matches(c)))
                .filter_map(|c| {
                    let mut state = ContainerState::default();
                    read(c, &mut state).ok().map(|_| (c, state))
                })
                .collect();
            if states.is_empty() {
                return Err("no container to trace on this node".into());
            }
            if !crate::autotracing_run::sleep_unless_cancelled(cancel, PICK_SAMPLE) {
                return Err("cancelled".into());
            }
            for (c, state) in &mut states {
                // A container gone meanwhile just loses the pick.
                let _ = read(c, state);
            }
            states
                .into_iter()
                .max_by(|(a, sa), (b, sb)| {
                    let total = |s: &ContainerState| s.percent.map_or(i64::MIN, |p| p[2]);
                    total(sa).cmp(&total(sb)).then_with(|| b.id.cmp(&a.id))
                })
                .expect("non-empty")
        }
    };
    let mut resource = platform
        .host_resource()
        .map_err(|e| format!("host resource: {e}"))?;
    (resource.container, resource.kubernetes) = container.to_host_contexts();
    let service = container
        .pod_name
        .clone()
        .or_else(|| container.name.clone())
        .unwrap_or_else(|| container.id.clone());
    let options = CpuProfileOptions {
        duration: config.run_duration,
        container_id: Some(container.id.clone()),
        ..CpuProfileOptions::default()
    };
    let started = SystemTime::now();
    let profile = sample_blocking(inputs, &options, cancel)?;
    // The window's CPU % (the previous sample is from before the window;
    // no previous percentage, so the deltas are 0).
    state.percent = None;
    read(container, &mut state)?;
    let total = state.percent.map_or(0, |p| p[2]);
    let samples = profile.samples;
    let window = Window {
        body: idle_body(config, &state),
        resource,
        service,
        started_unix_nano: wall_nanos(started),
        options,
    };
    Ok(ManualRun {
        records: window_records(window, profile, "cpuidle", SystemTime::now(), task_id),
        summary: format!(
            "cpuidle: container {} total CPU {total}% over {}s, {samples} samples",
            describe(container),
            config.run_duration.as_secs()
        ),
    })
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
