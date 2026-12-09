//! `iotracing` AutoTracing rule.
//!
//! A sampler thread reads `/proc/diskstats` every [`SAMPLE_INTERVAL`] (5 s)
//! — independent of the agent's collection interval, so a few-seconds IO
//! storm is still caught — and derives per-device iostat figures (util %,
//! aqu-sz, r/w bytes/s, IOPS, await ms). A device whose figures are over a
//! threshold in two consecutive samples triggers one trace window right
//! away (an [`IotracingSession`] on a background thread, so the window is
//! exact and stalls are read continuously); its snapshot plus the
//! triggering `reason_snapshot` become one `iotracing` event, handed to the
//! next collector tick.
//!
//! Default thresholds: util above 90 %; on NVMe additionally
//! read above 2000 MB/s or write above 1500 MB/s (util alone is
//! meaningless there); r_await / w_await above 100 ms. `md*` devices are
//! skipped.
//!
//! A cooldown (default 300 s, persisted) separates traces, so a disk that
//! stays busy is not re-traced every few seconds.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use node_platform::{DiskstatsEntry, Platform};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{IoResolver, IotracingOptions, IotracingSession, IotracingSource};
use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::rules::Cooldown;
use crate::softirq_tracing::StackSymbolizer;

/// Cooldown key: the rule traces the host, one window at a time.
const COOLDOWN_KEY: &str = "host";

/// diskstats sampling period.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// Rule configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IotracingRuleConfig {
    /// Read throughput threshold, MB/s (NVMe only, with util).
    pub rbps_threshold_mb: u64,
    /// Write throughput threshold, MB/s (NVMe only, with util).
    pub wbps_threshold_mb: u64,
    /// Utilization threshold, percent.
    pub util_threshold: u64,
    /// r_await / w_await threshold, ms.
    pub await_threshold_ms: u64,
    /// Trace window.
    pub run_duration: Duration,
    /// Top processes in the snapshot.
    pub max_process: usize,
    /// Top files per process in the snapshot.
    pub max_files_per_process: usize,
    pub cooldown: Duration,
}

impl Default for IotracingRuleConfig {
    fn default() -> Self {
        Self {
            rbps_threshold_mb: 2000,
            wbps_threshold_mb: 1500,
            util_threshold: 90,
            await_threshold_ms: 100,
            run_duration: Duration::from_secs(10),
            max_process: 10,
            max_files_per_process: 5,
            cooldown: Duration::from_secs(300),
        }
    }
}

impl IotracingRuleConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("util threshold", self.util_threshold),
            ("await threshold", self.await_threshold_ms),
            ("read bps threshold", self.rbps_threshold_mb),
            ("write bps threshold", self.wbps_threshold_mb),
        ] {
            if value == 0 {
                return Err(format!("io {name} must be positive"));
            }
        }
        if self.run_duration.as_secs() == 0 {
            return Err("io tracing duration must be positive".into());
        }
        if self.max_process == 0 || self.max_files_per_process == 0 {
            return Err("io max process / files dump must be positive".into());
        }
        Ok(())
    }

    fn session_options(&self) -> IotracingOptions {
        IotracingOptions {
            duration: self.run_duration,
            max_process: self.max_process,
            max_files_per_process: self.max_files_per_process,
            ..IotracingOptions::default()
        }
    }
}

/// Per-device iostat figures over one interval.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStatus {
    pub read_bps: u64,
    pub read_iops: u64,
    /// ms per read.
    pub read_await: u64,
    pub write_bps: u64,
    pub write_iops: u64,
    pub write_await: u64,
    /// percent.
    pub io_util: u64,
    pub queue_size: u64,
}

impl DiskStatus {
    fn to_json(self) -> Value {
        json!({
            "read_bps": self.read_bps,
            "read_iops": self.read_iops,
            "read_await": self.read_await,
            "write_bps": self.write_bps,
            "write_iops": self.write_iops,
            "write_await": self.write_await,
            "io_util": self.io_util,
            "queue_size": self.queue_size,
        })
    }
}

/// iostat figures between two diskstats samples; zero on a counter reset.
pub fn disk_metric(prev: &DiskstatsEntry, cur: &DiskstatsEntry, interval_secs: u64) -> DiskStatus {
    if interval_secs == 0
        || cur.reads < prev.reads
        || cur.writes < prev.writes
        || cur.io_ticks < prev.io_ticks
        || cur.read_sectors < prev.read_sectors
        || cur.write_sectors < prev.write_sectors
        || cur.read_ticks < prev.read_ticks
        || cur.write_ticks < prev.write_ticks
        || cur.weighted_io_ticks < prev.weighted_io_ticks
    {
        return DiskStatus::default();
    }
    let (dr, dw) = (cur.reads - prev.reads, cur.writes - prev.writes);
    DiskStatus {
        io_util: (cur.io_ticks - prev.io_ticks) / (interval_secs * 10),
        queue_size: (cur.weighted_io_ticks - prev.weighted_io_ticks) / (interval_secs * 1000),
        read_bps: (cur.read_sectors - prev.read_sectors) * node_platform::SECTOR_SIZE
            / interval_secs,
        write_bps: (cur.write_sectors - prev.write_sectors) * node_platform::SECTOR_SIZE
            / interval_secs,
        read_iops: dr / interval_secs,
        write_iops: dw / interval_secs,
        read_await: (cur.read_ticks - prev.read_ticks)
            .checked_div(dr)
            .unwrap_or(0),
        write_await: (cur.write_ticks - prev.write_ticks)
            .checked_div(dw)
            .unwrap_or(0),
    }
}

/// Which threshold fired, if any: both samples must be over it.
pub fn threshold_reason(
    prev: &DiskStatus,
    cur: &DiskStatus,
    config: &IotracingRuleConfig,
    nvme: bool,
) -> Option<&'static str> {
    let both =
        |f: fn(&DiskStatus) -> u64, threshold: u64| f(prev) > threshold && f(cur) > threshold;
    if both(|d| d.io_util, config.util_threshold) {
        if !nvme {
            return Some("ioutil");
        }
        if both(|d| d.read_bps, config.rbps_threshold_mb * 1024 * 1024) {
            return Some("read_bps");
        }
        if both(|d| d.write_bps, config.wbps_threshold_mb * 1024 * 1024) {
            return Some("write_bps");
        }
    }
    if both(|d| d.read_await, config.await_threshold_ms) {
        return Some("read_await");
    }
    if both(|d| d.write_await, config.await_threshold_ms) {
        return Some("write_await");
    }
    None
}

/// One-line human summary of the triggering figures.
pub fn summary(reason: &str, device: &str, s: &DiskStatus, config: &IotracingRuleConfig) -> String {
    match reason {
        "ioutil" => format!(
            "ioutil={}% (threshold={}%) on {device}, aqu-sz={}, r_await={}ms w_await={}ms",
            s.io_util, config.util_threshold, s.queue_size, s.read_await, s.write_await
        ),
        "read_bps" => format!(
            "read_bps={}MB/s (threshold={}MB/s) on {device}, aqu-sz={}, r_await={}ms w_await={}ms",
            s.read_bps / 1024 / 1024,
            config.rbps_threshold_mb,
            s.queue_size,
            s.read_await,
            s.write_await
        ),
        "write_bps" => format!(
            "write_bps={}MB/s (threshold={}MB/s) on {device}, aqu-sz={}, r_await={}ms w_await={}ms",
            s.write_bps / 1024 / 1024,
            config.wbps_threshold_mb,
            s.queue_size,
            s.read_await,
            s.write_await
        ),
        "read_await" => format!(
            "r_await={}ms (threshold={}ms) on {device}, aqu-sz={}",
            s.read_await, config.await_threshold_ms, s.queue_size
        ),
        "write_await" => format!(
            "w_await={}ms (threshold={}ms) on {device}, aqu-sz={}",
            s.write_await, config.await_threshold_ms, s.queue_size
        ),
        _ => format!("{reason} on {device}"),
    }
}

/// Opens the BPF side of a trace window.
pub type ProbeFactory =
    Arc<dyn Fn(&IotracingOptions) -> Result<Box<dyn IotracingSource>, String> + Send + Sync>;

struct Running {
    reason: Value,
    /// Mutex: collectors are `Sync`, a receiver is not.
    result: std::sync::Mutex<Receiver<Result<Value, String>>>,
}

/// Rule state: sampling, cooldown and the trace window in progress.
struct RuleState {
    platform: Arc<dyn Platform>,
    config: IotracingRuleConfig,
    factory: ProbeFactory,
    resolver: Arc<dyn IoResolver>,
    symbolizer: Arc<dyn StackSymbolizer>,
    interval_secs: u64,
    last_raw: HashMap<String, DiskstatsEntry>,
    last_metric: HashMap<String, DiskStatus>,
    running: Option<Running>,
    cooldown: Cooldown,
    state_path: Option<PathBuf>,
    origin: Instant,
    error_count: u64,
    /// Finished windows' events waiting for the next tick.
    pending: Vec<CollectedRecord>,
}

/// The rule as a collector. Without [`IotracingCollector::start_sampling`]
/// (tests, embedding) every tick samples once.
pub struct IotracingCollector {
    id: CollectorId,
    state: Arc<Mutex<RuleState>>,
    sampler: Option<(Arc<AtomicBool>, std::thread::JoinHandle<()>)>,
}

impl std::fmt::Debug for IotracingCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("IotracingCollector")
            .field("config", &state.config)
            .field("running", &state.running.is_some())
            .field("error_count", &state.error_count)
            .field("sampling", &self.sampler.is_some())
            .finish()
    }
}

impl IotracingCollector {
    /// `interval`: the period between samples when the collector samples on
    /// its ticks (see [`Self::start_sampling`] for the sampler thread).
    pub fn new(
        platform: Arc<dyn Platform>,
        config: IotracingRuleConfig,
        interval: Duration,
        factory: ProbeFactory,
        resolver: Arc<dyn IoResolver>,
        symbolizer: Arc<dyn StackSymbolizer>,
        state_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        config.validate()?;
        let mut error_count = 0;
        let cooldown = match &state_path {
            Some(path) => Cooldown::load(path, config.cooldown, Duration::ZERO, SystemTime::now())
                .unwrap_or_else(|_| {
                    error_count += 1;
                    Cooldown::new(config.cooldown)
                }),
            None => Cooldown::new(config.cooldown),
        };
        let state = RuleState {
            platform,
            config,
            factory,
            resolver,
            symbolizer,
            interval_secs: interval.as_secs().max(1),
            last_raw: HashMap::new(),
            last_metric: HashMap::new(),
            running: None,
            cooldown,
            state_path,
            origin: Instant::now(),
            error_count,
            pending: Vec::new(),
        };
        Ok(Self {
            id: CollectorId::new("iotracing"),
            state: Arc::new(Mutex::new(state)),
            sampler: None,
        })
    }

    /// Sample diskstats every `interval` on a thread of its own (production:
    /// [`SAMPLE_INTERVAL`]); ticks then only hand over finished windows.
    pub fn start_sampling(mut self, interval: Duration) -> Self {
        if self.sampler.is_some() {
            return self;
        }
        let interval = interval.max(Duration::from_secs(1));
        self.lock().interval_secs = interval.as_secs();
        let stop = Arc::new(AtomicBool::new(false));
        let (state, thread_stop) = (self.state.clone(), stop.clone());
        let spawned = std::thread::Builder::new()
            .name("iotracing-sampler".into())
            .spawn(move || {
                let mut next = Instant::now();
                while !thread_stop.load(Ordering::Relaxed) {
                    if Instant::now() >= next {
                        next += interval;
                        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
                        let now = state.origin.elapsed();
                        let records = state.step(now, SystemTime::now());
                        state.pending.extend(records);
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        match spawned {
            Ok(handle) => self.sampler = Some((stop, handle)),
            Err(_) => self.lock().error_count += 1,
        }
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RuleState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn error_count(&self) -> u64 {
        self.lock().error_count
    }

    /// A trace window is in progress.
    pub fn tracing(&self) -> bool {
        self.lock().running.is_some()
    }

    /// One sampling step at `now` (what a tick does without the sampler
    /// thread; tests drive time with it).
    pub fn tick_at(&mut self, now: Duration, wall: SystemTime) -> Vec<CollectedRecord> {
        let mut state = self.lock();
        let mut records = std::mem::take(&mut state.pending);
        records.extend(state.step(now, wall));
        records
    }
}

impl Drop for IotracingCollector {
    fn drop(&mut self) {
        if let Some((stop, handle)) = self.sampler.take() {
            stop.store(true, Ordering::Relaxed);
            let _ = handle.join();
        }
    }
}

impl RuleState {
    /// Sample diskstats; the first device over its thresholds, if any.
    fn sample(&mut self) -> Option<(String, Value)> {
        let Ok(stats) = self.platform.diskstats() else {
            self.error_count += 1;
            return None;
        };
        self.last_raw
            .retain(|d, _| stats.iter().any(|s| &s.device == d));
        self.last_metric
            .retain(|d, _| stats.iter().any(|s| &s.device == d));
        let mut hit = None;
        for cur in stats {
            if cur.device.starts_with("md") {
                continue;
            }
            if let Some(prev) = self.last_raw.get(&cur.device) {
                let metric = disk_metric(prev, &cur, self.interval_secs);
                let previous = self
                    .last_metric
                    .get(&cur.device)
                    .copied()
                    .unwrap_or_default();
                if hit.is_none()
                    && let Some(reason) = threshold_reason(
                        &previous,
                        &metric,
                        &self.config,
                        cur.device.starts_with("nvme"),
                    )
                {
                    let label = format!("{}({}:{})", cur.device, cur.major, cur.minor);
                    hit = Some((
                        cur.device.clone(),
                        json!({
                            "type": reason,
                            "device": cur.device,
                            "major_num": cur.major,
                            "minor_num": cur.minor,
                            "iostatus": metric.to_json(),
                            "summary": summary(reason, &label, &metric, &self.config),
                        }),
                    ));
                }
                self.last_metric.insert(cur.device.clone(), metric);
            }
            self.last_raw.insert(cur.device.clone(), cur);
        }
        hit
    }

    fn start(&mut self, reason: Value, now: Duration, wall: SystemTime) {
        // The cooldown starts with the trace attempt (as dload).
        self.cooldown.trigger(COOLDOWN_KEY, now);
        if let Some(path) = &self.state_path
            && self.cooldown.save(path, now, wall).is_err()
        {
            self.error_count += 1;
        }
        let options = self.config.session_options();
        let (factory, resolver, symbolizer) = (
            self.factory.clone(),
            self.resolver.clone(),
            self.symbolizer.clone(),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("iotracing".into())
            .spawn(move || {
                let result = (|| {
                    let source = factory(&options)?;
                    let mut session = IotracingSession::new(source, options);
                    while !session.due() {
                        session.poll(resolver.as_ref(), symbolizer.as_ref())?;
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    session
                        .finish(resolver.as_ref(), symbolizer.as_ref())
                        .map(|(body, _)| body)
                })();
                let _ = tx.send(result);
            });
        match spawned {
            Ok(_) => {
                self.running = Some(Running {
                    reason,
                    result: std::sync::Mutex::new(rx),
                })
            }
            Err(_) => self.error_count += 1,
        }
    }

    /// A finished window's event, if any.
    fn collect(&mut self, wall: SystemTime) -> Vec<CollectedRecord> {
        let Some(running) = &self.running else {
            return Vec::new();
        };
        let received = running
            .result
            .lock()
            .map(|rx| rx.try_recv())
            .unwrap_or(Err(TryRecvError::Disconnected));
        let outcome = match received {
            Err(TryRecvError::Empty) => return Vec::new(),
            Err(TryRecvError::Disconnected) => {
                Err("trace thread exited without a result".to_string())
            }
            Ok(outcome) => outcome,
        };
        let reason = self.running.take().expect("running").reason;
        let Ok(mut body) = outcome else {
            self.error_count += 1;
            return Vec::new();
        };
        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };
        body["reason_snapshot"] = reason;
        vec![CollectedRecord::Event(io_event(body, resource, wall))]
    }

    /// Hand over a finished window, sample once, open a window on a hit.
    fn step(&mut self, now: Duration, wall: SystemTime) -> Vec<CollectedRecord> {
        let records = self.collect(wall);
        let hit = self.sample();
        if let Some((_, reason)) = hit
            && self.running.is_none()
            && self.cooldown.ready(COOLDOWN_KEY, now)
        {
            self.start(reason, now, wall);
        }
        records
    }
}

/// The `iotracing` event of one finished window.
fn io_event(
    body: Value,
    resource: host_observe::resource::HostResource,
    wall: SystemTime,
) -> HostEvent {
    let observed = wall
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    HostEvent {
        schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
        id: Uuid::now_v7(),
        domain: EventDomain::HostAutotracing,
        name: "iotracing".to_string(),
        kind: EventKind::Anomaly,
        severity: Severity::Warn,
        time_unix_nano: observed,
        observed_time_unix_nano: observed,
        body,
        collector_name: Some("iotracing".to_string()),
        task_id: None,
        resource,
    }
}

/// iotracing, fired now (managed `autotracing_run`): one trace window on
/// the caller's thread; `reason_snapshot` is the busiest disk (util) over
/// the window, type `manual`.
pub(crate) fn trace_now(
    platform: &dyn Platform,
    inputs: &crate::autotracing_run::IoInputs,
    cancel: &AtomicBool,
) -> Result<crate::autotracing_run::ManualRun, String> {
    let config = &inputs.config;
    let before = platform
        .diskstats()
        .map_err(|e| format!("diskstats: {e}"))?;
    let options = config.session_options();
    let source = (inputs.factory)(&options).map_err(|e| format!("io tracing: {e}"))?;
    let mut session = IotracingSession::new(source, options);
    let (resolver, symbolizer) = (inputs.resolver.as_ref(), inputs.symbolizer.as_ref());
    while !session.due() {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        session
            .poll(resolver, symbolizer)
            .map_err(|e| format!("io tracing: {e}"))?;
        std::thread::sleep(Duration::from_millis(100));
    }
    let (mut body, _) = session
        .finish(resolver, symbolizer)
        .map_err(|e| format!("io tracing: {e}"))?;
    let resource = platform
        .host_resource()
        .map_err(|e| format!("host resource: {e}"))?;
    let secs = config.run_duration.as_secs().max(1);
    let busiest = platform
        .diskstats()
        .unwrap_or_default()
        .into_iter()
        .filter(|cur| !cur.device.starts_with("md"))
        .filter_map(|cur| {
            let prev = before.iter().find(|p| p.device == cur.device)?;
            let metric = disk_metric(prev, &cur, secs);
            Some((cur, metric))
        })
        .max_by(|(a, ma), (b, mb)| {
            ma.io_util
                .cmp(&mb.io_util)
                .then_with(|| b.device.cmp(&a.device))
        });
    let processes = body["process_file_io_stats"].as_array().map_or(0, Vec::len);
    let disk = match busiest {
        Some((cur, metric)) => {
            let label = format!("{}({}:{})", cur.device, cur.major, cur.minor);
            let line = format!(
                "manual run: ioutil={}% on {label}, aqu-sz={}, r_await={}ms w_await={}ms",
                metric.io_util, metric.queue_size, metric.read_await, metric.write_await
            );
            body["reason_snapshot"] = json!({
                "type": "manual",
                "device": cur.device,
                "major_num": cur.major,
                "minor_num": cur.minor,
                "iostatus": metric.to_json(),
                "summary": line,
            });
            format!(", busiest disk {label} util {}%", metric.io_util)
        }
        None => String::new(),
    };
    Ok(crate::autotracing_run::ManualRun {
        records: vec![CollectedRecord::Event(io_event(
            body,
            resource,
            SystemTime::now(),
        ))],
        summary: format!(
            "iotracing: {}s window, {processes} processes with file IO{disk}",
            config.run_duration.as_secs()
        ),
    })
}

impl Collector for IotracingCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        if self.sampler.is_some() {
            // The sampler thread samples; hand over what finished since.
            let mut state = self.lock();
            let mut records = std::mem::take(&mut state.pending);
            records.extend(state.collect(SystemTime::now()));
            return records;
        }
        let now = self.lock().origin.elapsed();
        self.tick_at(now, SystemTime::now())
    }
}

#[cfg(test)]
#[path = "rule_tests.rs"]
mod tests;
