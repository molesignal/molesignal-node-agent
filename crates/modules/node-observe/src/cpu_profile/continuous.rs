//! Continuous native profiling (`profile_native`): on-CPU sampling and
//! off-CPU tracing, each on by its own switch.
//!
//! Each enabled probe stays attached to the whole host and every window
//! (`interval`, default 10 s) is drained from the BPF maps while it keeps
//! running, so windows are contiguous. Each window is split by workload —
//! a process is mapped to its container through its cgroup — and uploaded
//! as one pprof profile per workload and mode (`cpu_on` / `cpu_off`):
//!
//! - a container: service = pod name, else container name, else id; the
//!   profile resource carries the container / pod identity;
//! - the host (`host:<host name>`): processes outside containers, processes
//!   that exited before the window was drained, and containers beyond
//!   `max_workloads` (the smallest by weight), so nothing is dropped.
//!
//! Each mode runs on its own worker thread (attach, drain, symbolize,
//! encode); [`Collector::tick`] only collects finished windows. A failed
//! attach is retried every interval. Off by default (on-CPU: one perf
//! event per CPU at 99 Hz; off-CPU: scheduler tracepoints on every context
//! switch; both plus per-window symbolization).

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use host_observe::resource::HostResource;
use node_ebpf::abi::PerfStackKey;
use node_platform::{CgroupContext, Container, Platform};

use super::offcpu::{OffcpuAggregate, offcpu_upload};
use super::{UserStackResolver, cpu_upload, fold};
use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::pprof::ProfileUpload;
use crate::softirq_tracing::StackSymbolizer;

/// Collector id (the capability manifest name).
pub const COLLECTOR_NAME: &str = "profile_native";

/// What a continuous worker profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuousMode {
    OnCpu,
    OffCpu,
}

impl ContinuousMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnCpu => "oncpu",
            Self::OffCpu => "offcpu",
        }
    }
}

/// One drained window.
#[derive(Debug, Clone, PartialEq)]
pub enum WindowData {
    /// `(stack key, samples)`.
    OnCpu(Vec<(PerfStackKey, u64)>),
    OffCpu(Vec<OffcpuAggregate>),
}

/// The BPF side of a continuous worker.
pub trait ContinuousSource: Send {
    /// Read and clear what accumulated since the previous drain.
    fn drain(&mut self) -> Result<WindowData, String>;
}

#[cfg(target_os = "linux")]
impl ContinuousSource for node_ebpf::linux::CpuSamplerProbe {
    fn drain(&mut self) -> Result<WindowData, String> {
        node_ebpf::linux::CpuSamplerProbe::drain(self)
            .map(WindowData::OnCpu)
            .map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "linux")]
impl ContinuousSource for node_ebpf::linux::OffcpuProbe {
    fn drain(&mut self) -> Result<WindowData, String> {
        node_ebpf::linux::OffcpuProbe::drain(self)
            .map(|samples| WindowData::OffCpu(samples.into_iter().map(Into::into).collect()))
            .map_err(|e| e.to_string())
    }
}

/// Opens the whole-host probe of a mode.
pub type ContinuousSourceFactory = Arc<
    dyn Fn(ContinuousMode, &ContinuousCpuConfig) -> Result<Box<dyn ContinuousSource>, String>
        + Send
        + Sync,
>;

/// Attach the whole-host probe of `mode` (on-CPU: hardware cycles, else
/// the software clock; off-CPU: all phases, `offcpu_min_duration`).
pub fn attach_continuous(
    mode: ContinuousMode,
    config: &ContinuousCpuConfig,
) -> Result<Box<dyn ContinuousSource>, String> {
    #[cfg(target_os = "linux")]
    {
        use node_ebpf::linux::{CpuSamplerConfig, CpuSamplerProbe, OffcpuConfig, OffcpuProbe};
        Ok(match mode {
            ContinuousMode::OnCpu => Box::new(
                CpuSamplerProbe::attach(&CpuSamplerConfig {
                    frequency_hz: config.frequency_hz,
                    ..Default::default()
                })
                .map_err(|e| format!("attach continuous on-CPU sampler: {e}"))?,
            ),
            ContinuousMode::OffCpu => Box::new(
                OffcpuProbe::attach(&OffcpuConfig {
                    min_duration_ns: config.offcpu_min_duration.as_nanos() as u64,
                    ..Default::default()
                })
                .map_err(|e| format!("attach continuous off-CPU profiler: {e}"))?,
            ),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mode, config);
        Err("continuous profiling needs Linux (eBPF)".into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContinuousCpuConfig {
    /// Window length (default 10 s).
    pub interval: Duration,
    /// On-CPU samples per second per CPU (default 99).
    pub frequency_hz: u64,
    /// Container profiles per window and mode; the rest merge into the
    /// host profile.
    pub max_workloads: usize,
    /// Sample on-CPU stacks.
    pub oncpu: bool,
    /// Trace off-CPU time.
    pub offcpu: bool,
    /// Off-CPU: shorter intervals are ignored (default 1 ms).
    pub offcpu_min_duration: Duration,
}

impl Default for ContinuousCpuConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(10),
            frequency_hz: 99,
            max_workloads: 32,
            oncpu: true,
            offcpu: false,
            offcpu_min_duration: Duration::from_millis(1),
        }
    }
}

impl ContinuousCpuConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&self.interval) {
            return Err("interval must be 1..=3600 s".into());
        }
        if !(1..=1000).contains(&self.frequency_hz) {
            return Err("frequency must be 1..=1000 Hz".into());
        }
        if !(1..=1024).contains(&self.max_workloads) {
            return Err("max_workloads must be 1..=1024".into());
        }
        if !self.oncpu && !self.offcpu {
            return Err("enable on-CPU and / or off-CPU profiling".into());
        }
        Ok(())
    }

    fn modes(&self) -> Vec<ContinuousMode> {
        let mut out = Vec::new();
        if self.oncpu {
            out.push(ContinuousMode::OnCpu);
        }
        if self.offcpu {
            out.push(ContinuousMode::OffCpu);
        }
        out
    }
}

/// One workload's share of a window.
#[derive(Debug, Clone, PartialEq)]
pub struct Workload<T> {
    pub service: String,
    pub resource: HostResource,
    pub items: Vec<T>,
    /// Summed weight (samples / nanoseconds).
    pub weight: u64,
}

/// Group a window's items by workload: host first, then containers by
/// weight (descending, ties by id); at most `max_workloads` containers, the
/// rest merged into the host. Workloads without items are absent.
pub fn group_by_workload<T>(
    items: Vec<T>,
    pid: impl Fn(&T) -> u32,
    weight: impl Fn(&T) -> u64,
    platform: &dyn Platform,
    max_workloads: usize,
) -> Result<Vec<Workload<T>>, String> {
    let host = platform
        .host_resource()
        .map_err(|e| format!("host resource: {e}"))?;
    // pid -> container id (None: host), resolved once per window.
    let mut by_pid: HashMap<u32, Option<String>> = HashMap::new();
    let mut contexts: HashMap<String, CgroupContext> = HashMap::new();
    let mut groups: BTreeMap<Option<String>, Vec<T>> = BTreeMap::new();
    for item in items {
        let p = pid(&item);
        let container = by_pid
            .entry(p)
            .or_insert_with(|| {
                let ctx = platform.cgroup(p).ok()?;
                let id = ctx.container_id.clone()?;
                contexts.entry(id.clone()).or_insert(ctx);
                Some(id)
            })
            .clone();
        groups.entry(container).or_default().push(item);
    }

    let total = |v: &[T]| v.iter().map(&weight).sum::<u64>();
    let mut ranked: Vec<(String, u64)> = groups
        .iter()
        .filter_map(|(id, v)| id.clone().map(|id| (id, total(v))))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (id, _) in ranked.iter().skip(max_workloads) {
        if let Some(moved) = groups.remove(&Some(id.clone())) {
            groups.entry(None).or_default().extend(moved);
        }
    }

    let containers = platform.containers().unwrap_or_default();
    let find = |id: &str| -> Option<&Container> {
        containers
            .iter()
            .find(|c| c.id.starts_with(id) || id.starts_with(c.id.as_str()))
    };
    let mut order: Vec<Option<String>> = vec![None];
    order.extend(
        ranked
            .into_iter()
            .take(max_workloads)
            .map(|(id, _)| Some(id)),
    );
    let mut out = Vec::new();
    for group in order {
        let Some(items) = groups.remove(&group) else {
            continue;
        };
        let mut resource = host.clone();
        let service = match &group {
            None => format!("host:{}", host.host_name),
            Some(id) => match find(id) {
                Some(c) => {
                    (resource.container, resource.kubernetes) = c.to_host_contexts();
                    c.pod_name
                        .clone()
                        .or_else(|| c.name.clone())
                        .unwrap_or_else(|| id.clone())
                }
                None => {
                    if let Some(ctx) = contexts.get(id) {
                        (resource.container, resource.kubernetes) = ctx.to_host_contexts();
                    }
                    id.clone()
                }
            },
        };
        let weight = total(&items);
        out.push(Workload {
            service,
            resource,
            items,
            weight,
        });
    }
    Ok(out)
}

/// One workload's on-CPU share of a window.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkloadProfile {
    pub service: String,
    pub resource: HostResource,
    pub folded: BTreeMap<Vec<String>, u64>,
    pub samples: u64,
}

impl WorkloadProfile {
    pub fn upload(
        &self,
        frequency_hz: u64,
        start_unix_nano: i64,
        duration: Duration,
    ) -> ProfileUpload {
        cpu_upload(
            &self.folded,
            self.service.clone(),
            self.resource.clone(),
            None,
            frequency_hz,
            start_unix_nano,
            duration,
        )
    }
}

/// Split an on-CPU window by workload and fold each share.
pub fn split_window(
    samples: &[(PerfStackKey, u64)],
    platform: &dyn Platform,
    kernel: &dyn StackSymbolizer,
    user: &dyn UserStackResolver,
    max_workloads: usize,
) -> Result<Vec<WorkloadProfile>, String> {
    Ok(group_by_workload(
        samples.to_vec(),
        |(k, _)| k.pid,
        |(_, n)| *n,
        platform,
        max_workloads,
    )?
    .into_iter()
    .map(|w| WorkloadProfile {
        folded: fold(&w.items, kernel, user),
        samples: w.weight,
        service: w.service,
        resource: w.resource,
    })
    .collect())
}

/// The uploads of one drained window.
fn window_uploads(
    data: WindowData,
    config: &ContinuousCpuConfig,
    platform: &dyn Platform,
    kernel: &dyn StackSymbolizer,
    user: &dyn UserStackResolver,
    start_unix_nano: i64,
    duration: Duration,
) -> Result<Vec<ProfileUpload>, String> {
    Ok(match data {
        WindowData::OnCpu(samples) => {
            split_window(&samples, platform, kernel, user, config.max_workloads)?
                .iter()
                .map(|w| w.upload(config.frequency_hz, start_unix_nano, duration))
                .collect()
        }
        WindowData::OffCpu(aggregates) => group_by_workload(
            aggregates,
            |a| a.pid,
            |a| a.total_ns,
            platform,
            config.max_workloads,
        )?
        .into_iter()
        .map(|w| {
            offcpu_upload(
                &super::offcpu::fold(&w.items, kernel, user),
                w.service,
                w.resource,
                None,
                start_unix_nano,
                duration,
            )
        })
        .collect(),
    })
}

/// What a worker reports per window (or per failed attach / drain).
type WindowOutcome = (ContinuousMode, Result<Vec<ProfileUpload>, String>);

/// Counters of the collector (self-monitoring and tests).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContinuousStats {
    pub windows: u64,
    pub uploads: u64,
    pub errors: u64,
    pub last_error: Option<String>,
}

pub struct ContinuousCpuProfiler {
    id: CollectorId,
    results: Mutex<Receiver<WindowOutcome>>,
    /// Dropping them wakes and stops the workers.
    stops: Vec<Sender<()>>,
    workers: Vec<JoinHandle<()>>,
    stats: ContinuousStats,
}

impl std::fmt::Debug for ContinuousCpuProfiler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContinuousCpuProfiler")
            .field("id", &self.id)
            .field("workers", &self.workers.len())
            .field("stats", &self.stats)
            .finish()
    }
}

/// What a worker needs.
struct Worker {
    mode: ContinuousMode,
    platform: Arc<dyn Platform>,
    config: ContinuousCpuConfig,
    factory: ContinuousSourceFactory,
    kernel: Arc<dyn StackSymbolizer>,
    user: Arc<dyn UserStackResolver>,
    results: Sender<WindowOutcome>,
    stop: Receiver<()>,
}

fn wall_nanos(wall: SystemTime) -> i64 {
    wall.duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

impl Worker {
    /// Wait until `deadline`; false when stopped.
    fn wait(&self, deadline: Instant) -> bool {
        let timeout = deadline.saturating_duration_since(Instant::now());
        matches!(
            self.stop.recv_timeout(timeout),
            Err(RecvTimeoutError::Timeout)
        )
    }

    fn send(&self, outcome: Result<Vec<ProfileUpload>, String>) -> bool {
        self.results.send((self.mode, outcome)).is_ok()
    }

    fn run(self) {
        let interval = self.config.interval;
        loop {
            let mut source = match (self.factory)(self.mode, &self.config) {
                Ok(s) => s,
                Err(e) => {
                    if !self.send(Err(e)) || !self.wait(Instant::now() + interval) {
                        return;
                    }
                    continue;
                }
            };
            let mut start = (Instant::now(), wall_nanos(SystemTime::now()));
            let mut deadline = start.0 + interval;
            loop {
                if !self.wait(deadline) {
                    return;
                }
                let drained = source.drain();
                let end = (Instant::now(), wall_nanos(SystemTime::now()));
                let duration = end.0.duration_since(start.0);
                let outcome = drained.and_then(|data| {
                    window_uploads(
                        data,
                        &self.config,
                        self.platform.as_ref(),
                        self.kernel.as_ref(),
                        self.user.as_ref(),
                        start.1,
                        duration,
                    )
                });
                let failed = outcome.is_err();
                if !self.send(outcome) {
                    return;
                }
                if failed {
                    // Re-attach: a broken map is not worth draining again.
                    break;
                }
                start = end;
                deadline += interval;
                if deadline < Instant::now() {
                    // Fell behind (slow symbolization): restart the cadence.
                    deadline = Instant::now() + interval;
                }
            }
            drop(source);
        }
    }
}

impl ContinuousCpuProfiler {
    pub fn new(
        platform: Arc<dyn Platform>,
        config: ContinuousCpuConfig,
        factory: ContinuousSourceFactory,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
    ) -> Result<Self, String> {
        config.validate()?;
        let (results_tx, results_rx) = std::sync::mpsc::channel();
        let mut stops = Vec::new();
        let mut workers = Vec::new();
        for mode in config.modes() {
            let (stop_tx, stop_rx) = std::sync::mpsc::channel();
            let worker = Worker {
                mode,
                platform: platform.clone(),
                config: config.clone(),
                factory: factory.clone(),
                kernel: kernel.clone(),
                user: user.clone(),
                results: results_tx.clone(),
                stop: stop_rx,
            };
            let handle = std::thread::Builder::new()
                .name(format!("profiling-{}", mode.as_str()))
                .spawn(move || worker.run())
                .map_err(|e| format!("spawn profiling worker: {e}"))?;
            stops.push(stop_tx);
            workers.push(handle);
        }
        Ok(Self {
            id: CollectorId::new(COLLECTOR_NAME),
            results: Mutex::new(results_rx),
            stops,
            workers,
            stats: ContinuousStats::default(),
        })
    }

    pub fn stats(&self) -> &ContinuousStats {
        &self.stats
    }
}

impl Collector for ContinuousCpuProfiler {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Profile
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        let mut records = Vec::new();
        let Ok(rx) = self.results.lock() else {
            return records;
        };
        loop {
            match rx.try_recv() {
                Ok((_, Ok(uploads))) => {
                    self.stats.windows += 1;
                    self.stats.uploads += uploads.len() as u64;
                    records.extend(
                        uploads
                            .into_iter()
                            .map(|u| CollectedRecord::Profile(Box::new(u))),
                    );
                }
                Ok((mode, Err(e))) => {
                    self.stats.errors += 1;
                    self.stats.last_error = Some(format!("{}: {e}", mode.as_str()));
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        records
    }
}

impl Drop for ContinuousCpuProfiler {
    fn drop(&mut self) {
        self.stops.clear();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
#[path = "continuous_tests.rs"]
mod tests;
