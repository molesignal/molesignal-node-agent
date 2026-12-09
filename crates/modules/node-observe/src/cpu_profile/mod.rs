//! On-CPU sampling: the `perf` tool, the cpuidle /
//! cpusys AutoTracing rules ([`rules`]), off-CPU tracing ([`offcpu`]),
//! memory profiling ([`memory`]) and continuous profiling ([`continuous`]).
//!
//! A sampler counts (process, user stack, kernel stack) at 99 Hz per CPU
//! on the hardware cycles event, else the software cpu_clock
//! over a window, filtered by process or container cgroup. The counts are
//! folded into root-first frame paths — comm, user frames outermost
//! first, kernel frames (suffixed `_[k]`) outermost first — and rendered as a
//! nested-set flame graph: the `flamedata` rows
//! `{level, value, self, label}` (pre-order, root `total` at level 0,
//! siblings sorted by label) that the MoleSignal UI renders.
//!
//! The complete folded stacks become a pprof profile uploaded through the
//! profile intake ([`cpu_upload`]); event bodies keep the budgeted flame
//! graph and a reference to the profile.

pub mod continuous;
pub mod memory;
pub mod offcpu;
pub mod rules;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use node_ebpf::abi::PerfStackKey;
use serde_json::{Value, json};

use crate::softirq_tracing::StackSymbolizer;

/// Frames kept per stack (`PERF_SAMPLE_STACK_DEPTH`).
const STACK_DEPTH: usize = node_ebpf::abi::PERF_SAMPLE_STACK_DEPTH;

/// What and how long to sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuProfileOptions {
    /// Window (tool default 5 s).
    pub duration: Duration,
    pub frequency_hz: u64,
    /// Only this process; 0: all.
    pub tgid: u32,
    /// Only this container (12-hex id prefix); `None`: all.
    pub container_id: Option<String>,
    /// On-CPU sampling or off-CPU tracing.
    pub mode: ProfileMode,
    /// Off-CPU: which intervals to keep.
    pub offcpu_phase: offcpu::OffcpuPhase,
    /// Off-CPU: shorter intervals are ignored (default 1 ms).
    pub offcpu_min_duration: Duration,
    /// Physical memory modes: percent of new pages sampled (1..=100).
    pub probability: u32,
}

/// What `perf` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfileMode {
    /// 99 Hz CPU-clock stack sampling.
    #[default]
    OnCpu,
    /// Scheduler-traced time spent off CPU (blocked / runqueue).
    OffCpu,
    /// Memory allocation / usage ([`memory`]).
    Memory(memory::MemoryMode),
}

impl ProfileMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "oncpu" | "on_cpu" | "" => Some(Self::OnCpu),
            "offcpu" | "off_cpu" => Some(Self::OffCpu),
            other => memory::MemoryMode::parse(other).map(Self::Memory),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnCpu => "oncpu",
            Self::OffCpu => "offcpu",
            Self::Memory(m) => m.as_str(),
        }
    }
}

impl Default for CpuProfileOptions {
    fn default() -> Self {
        Self {
            duration: Duration::from_secs(5),
            frequency_hz: 99,
            tgid: 0,
            container_id: None,
            mode: ProfileMode::OnCpu,
            offcpu_phase: offcpu::OffcpuPhase::All,
            offcpu_min_duration: Duration::from_millis(1),
            probability: 100,
        }
    }
}

impl CpuProfileOptions {
    pub fn validate(&self) -> Result<(), String> {
        if self.duration.as_secs() == 0 {
            return Err("perf needs a duration of at least 1 s".into());
        }
        if !(1..=1000).contains(&self.frequency_hz) {
            return Err("frequency must be 1..=1000 Hz".into());
        }
        if !(1..=100).contains(&self.probability) {
            return Err("probability must be 1..=100 percent".into());
        }
        Ok(())
    }
}

/// The BPF side of a sampling window.
pub trait CpuSamplerSource: Send {
    /// Detach and dump the stack counts.
    fn finish(&mut self) -> Result<Vec<(PerfStackKey, u64)>, String>;

    /// The sampling event (`cpu_cycles` hardware PMU, `cpu_clock`
    /// software fallback).
    fn sample_event(&self) -> &'static str {
        "cpu_clock"
    }
}

#[cfg(target_os = "linux")]
impl CpuSamplerSource for node_ebpf::linux::CpuSamplerProbe {
    fn finish(&mut self) -> Result<Vec<(PerfStackKey, u64)>, String> {
        self.detach();
        self.dump().map_err(|e| e.to_string())
    }

    fn sample_event(&self) -> &'static str {
        self.event().as_str()
    }
}

/// Resolve a container to the sampler's cgroup filter and attach.
/// The cgroup filter of a container target: `(inode, unified)`; `(0,
/// false)` without a container.
pub fn resolve_cgroup(
    container_id: Option<&str>,
    platform: &dyn node_platform::Platform,
) -> Result<(u64, bool), String> {
    let Some(id) = container_id else {
        return Ok((0, false));
    };
    let containers = platform
        .containers()
        .map_err(|e| format!("list containers: {e}"))?;
    let c = containers
        .iter()
        .find(|c| c.id.starts_with(id) || id.starts_with(c.id.as_str()))
        .ok_or_else(|| format!("container {id} not found"))?;
    let ino = platform
        .container_cgroup_ino(c)
        .map_err(|e| format!("container {id} cgroup: {e}"))?;
    Ok((ino, c.version == node_platform::CgroupVersion::V2))
}

pub fn attach_sampler(
    options: &CpuProfileOptions,
    platform: &dyn node_platform::Platform,
) -> Result<Box<dyn CpuSamplerSource>, String> {
    let (cgroup_ino, cgroup_v2) = resolve_cgroup(options.container_id.as_deref(), platform)?;
    #[cfg(target_os = "linux")]
    {
        let probe =
            node_ebpf::linux::CpuSamplerProbe::attach(&node_ebpf::linux::CpuSamplerConfig {
                frequency_hz: options.frequency_hz,
                tgid: options.tgid,
                cgroup_ino,
                cgroup_v2,
                ..Default::default()
            })
            .map_err(|e| format!("attach perf sampler: {e}"))?;
        Ok(Box::new(probe))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cgroup_ino, cgroup_v2);
        Err("perf needs Linux (eBPF)".into())
    }
}

/// User-space frame names of a process.
pub trait UserStackResolver: Send + Sync {
    fn resolve(&self, pid: u32, addrs: &[u64]) -> Vec<String>;
}

impl UserStackResolver for node_platform::usym::UserSymbolizer {
    fn resolve(&self, pid: u32, addrs: &[u64]) -> Vec<String> {
        node_platform::usym::UserSymbolizer::resolve(self, pid, addrs)
    }
}

/// Root-first frame paths with their sample counts (identical paths
/// merged).
pub fn fold(
    samples: &[(PerfStackKey, u64)],
    kernel: &dyn StackSymbolizer,
    user: &dyn UserStackResolver,
) -> BTreeMap<Vec<String>, u64> {
    let mut out = BTreeMap::new();
    for (key, count) in samples {
        let mut path = vec![key.comm_str().into_owned()];
        let ustack = key.user_frames();
        if !ustack.is_empty() {
            path.extend(
                user.resolve(key.pid, ustack)
                    .into_iter()
                    .rev()
                    .filter(|f| !f.is_empty()),
            );
        }
        let kstack = key.kernel_frames();
        if !kstack.is_empty() {
            path.extend(
                kernel
                    .resolve(kstack, STACK_DEPTH)
                    .into_iter()
                    .rev()
                    .filter(|f| !f.is_empty())
                    .map(|f| format!("{f}_[k]")),
            );
        }
        *out.entry(path).or_insert(0) += count;
    }
    out
}

#[derive(Default)]
struct Node {
    total: u64,
    own: u64,
    children: BTreeMap<String, Node>,
}

/// Byte budget of `flamedata` in an event body (the body cap is 64 KiB).
pub const FLAME_BUDGET_BYTES: usize = 48 * 1024;
/// Longest frame label kept (long C++ / Rust symbols).
const LABEL_MAX: usize = 256;
/// Estimated JSON bytes of a row besides its label.
const ROW_OVERHEAD: usize = 48;

/// A flame graph that fits a byte budget.
#[derive(Debug, Clone, PartialEq)]
pub struct FlameGraph {
    pub rows: Vec<Value>,
    /// Nodes with fewer samples were pruned to fit (0: nothing pruned);
    /// their samples remain in the parent's value.
    pub min_value: u64,
}

impl FlameGraph {
    /// Add `flamedata` (and the pruning floor, when pruned) to a body.
    pub fn write_into(self, body: &mut Value) {
        if self.min_value > 0 {
            body["flamedata_min_value"] = self.min_value.into();
        }
        body["flamedata"] = Value::Array(self.rows);
    }
}

fn clip(label: &str) -> String {
    if label.len() <= LABEL_MAX {
        return label.to_string();
    }
    let end = (0..=LABEL_MAX - 3)
        .rev()
        .find(|&i| label.is_char_boundary(i))
        .unwrap_or(0);
    format!("{}...", &label[..end])
}

/// The nested-set flame graph, pruned to `budget` bytes: nodes
/// below the smallest sample floor that fits are dropped (a node's total
/// never exceeds its parent's, so pruning keeps whole subtrees out).
pub fn flame_graph(folded: &BTreeMap<Vec<String>, u64>, budget: usize) -> FlameGraph {
    let rows = flame_data(folded);
    let size = |floor: u64| -> usize {
        rows.iter()
            .filter(|r| r["value"].as_u64().unwrap_or(0) >= floor)
            .map(|r| ROW_OVERHEAD + r["label"].as_str().map_or(0, str::len))
            .sum()
    };
    if size(0) <= budget {
        return FlameGraph { rows, min_value: 0 };
    }
    let mut floors: Vec<u64> = rows.iter().filter_map(|r| r["value"].as_u64()).collect();
    floors.sort_unstable();
    floors.dedup();
    let idx = floors.partition_point(|&f| size(f) > budget);
    let floor = floors.get(idx).copied().unwrap_or(u64::MAX);
    let rows = rows
        .into_iter()
        .filter(|r| r["value"].as_u64().unwrap_or(0) >= floor)
        .collect();
    FlameGraph {
        rows,
        min_value: floor,
    }
}

/// The nested-set flame graph rows (unbounded).
pub fn flame_data(folded: &BTreeMap<Vec<String>, u64>) -> Vec<Value> {
    let mut root = Node::default();
    for (path, &count) in folded {
        root.total += count;
        let mut node = &mut root;
        for frame in path {
            node = node.children.entry(frame.clone()).or_default();
            node.total += count;
        }
        node.own += count;
    }
    let mut rows = Vec::new();
    fn walk(node: &Node, label: &str, level: u64, rows: &mut Vec<Value>) {
        rows.push(
            json!({ "level": level, "value": node.total, "self": node.own, "label": clip(label) }),
        );
        for (name, child) in &node.children {
            walk(child, name, level + 1, rows);
        }
    }
    if root.total > 0 {
        walk(&root, "total", 0, &mut rows);
    }
    rows
}

/// The result of a window: the budgeted flame graph for event bodies and
/// the complete folded stacks for the pprof profile.
#[derive(Debug, Clone, PartialEq)]
pub struct CpuProfile {
    pub graph: FlameGraph,
    pub folded: BTreeMap<Vec<String>, u64>,
    pub samples: u64,
    /// The sampling event (`cpu_cycles` / `cpu_clock`).
    pub sample_event: &'static str,
}

impl CpuProfile {
    /// The pprof bytes of this window.
    pub fn pprof(&self, frequency_hz: u64, start_unix_nano: i64, duration: Duration) -> Vec<u8> {
        crate::pprof::cpu_profile(
            &self.folded,
            frequency_hz,
            start_unix_nano,
            duration.as_nanos() as i64,
        )
        .encode_bytes()
    }

    /// The upload of this window: `service` names the profiled workload.
    pub fn upload(
        &self,
        service: String,
        resource: host_observe::resource::HostResource,
        task_id: Option<uuid::Uuid>,
        frequency_hz: u64,
        start_unix_nano: i64,
        duration: Duration,
    ) -> crate::pprof::ProfileUpload {
        cpu_upload(
            &self.folded,
            service,
            resource,
            task_id,
            frequency_hz,
            start_unix_nano,
            duration,
        )
    }
}

/// The on-CPU profile upload of folded stacks: `service` names the
/// profiled workload.
pub fn cpu_upload(
    folded: &BTreeMap<Vec<String>, u64>,
    service: String,
    resource: host_observe::resource::HostResource,
    task_id: Option<uuid::Uuid>,
    frequency_hz: u64,
    start_unix_nano: i64,
    duration: Duration,
) -> crate::pprof::ProfileUpload {
    let payload = crate::pprof::cpu_profile(
        folded,
        frequency_hz,
        start_unix_nano,
        duration.as_nanos() as i64,
    )
    .encode_bytes();
    crate::pprof::ProfileUpload {
        artifact: host_observe::profile::ProfileArtifact {
            schema_version: host_observe::profile::PROFILE_SCHEMA_VERSION,
            task_id,
            language: host_observe::profile::ProfileLanguage::Native,
            profile_type: host_observe::profile::ProfileType::CpuOn,
            sample_frequency_hz: frequency_hz as u32,
            start_time_unix_nano: start_unix_nano,
            duration_nanos: duration.as_nanos() as i64,
            service_name: service,
            resource,
            artifact: crate::pprof::artifact_reference(&payload),
        },
        payload,
    }
}

/// One sampling window.
pub struct CpuProfileSession {
    source: Box<dyn CpuSamplerSource>,
    kernel: Arc<dyn StackSymbolizer>,
    user: Arc<dyn UserStackResolver>,
}

impl CpuProfileSession {
    pub fn new(
        source: Box<dyn CpuSamplerSource>,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
    ) -> Self {
        Self {
            source,
            kernel,
            user,
        }
    }

    /// Detach, dump and fold.
    pub fn finish(mut self) -> Result<CpuProfile, String> {
        let samples = self.source.finish()?;
        let sample_event = self.source.sample_event();
        let total = samples.iter().map(|(_, n)| n).sum();
        let folded = fold(&samples, self.kernel.as_ref(), self.user.as_ref());
        Ok(CpuProfile {
            graph: flame_graph(&folded, FLAME_BUDGET_BYTES),
            folded,
            samples: total,
            sample_event,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
