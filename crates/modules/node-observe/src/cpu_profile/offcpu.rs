//! Native off-CPU profiling: time
//! tasks spend switched out, by phase — `blocked` (sleeping until woken)
//! and `runqueue` (runnable, waiting for a CPU: woken, preempted, yielded,
//! or a missed wakeup) — attributed to the stacks at switch-out.
//!
//! The kernel aggregates per (pid, kind, user stack, kernel stack); paths
//! fold as comm → `[kind]` → user frames → kernel frames (`_[k]`), so the
//! flame graph splits by phase right under the process. The pprof profile
//! carries `samples/count` (intervals) and `off_cpu/nanoseconds`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use node_ebpf::abi::OffcpuKind;

use super::{CpuProfileOptions, FLAME_BUDGET_BYTES, FlameGraph, UserStackResolver, flame_graph};
use crate::softirq_tracing::StackSymbolizer;

/// Which intervals to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OffcpuPhase {
    #[default]
    All,
    Blocked,
    Runqueue,
}

impl OffcpuPhase {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "all" | "" => Some(Self::All),
            "blocked" => Some(Self::Blocked),
            "runqueue" => Some(Self::Runqueue),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Blocked => "blocked",
            Self::Runqueue => "runqueue",
        }
    }
}

/// One kernel aggregate with its stacks (innermost first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffcpuAggregate {
    pub pid: u32,
    pub comm: String,
    pub kind: OffcpuKind,
    pub user_stack: Vec<u64>,
    pub kernel_stack: Vec<u64>,
    pub total_ns: u64,
    pub count: u64,
}

/// The BPF side of an off-CPU window.
pub trait OffcpuSource: Send {
    /// Detach and dump the aggregates.
    fn finish(&mut self) -> Result<Vec<OffcpuAggregate>, String>;
}

#[cfg(target_os = "linux")]
impl OffcpuSource for node_ebpf::linux::OffcpuProbe {
    fn finish(&mut self) -> Result<Vec<OffcpuAggregate>, String> {
        self.detach();
        Ok(self
            .dump()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(OffcpuAggregate::from)
            .collect())
    }
}

#[cfg(target_os = "linux")]
impl From<node_ebpf::linux::OffcpuSample> for OffcpuAggregate {
    fn from(s: node_ebpf::linux::OffcpuSample) -> Self {
        Self {
            pid: s.key.pid,
            comm: s.key.comm_str().into_owned(),
            kind: s.key.kind(),
            user_stack: s.user_stack,
            kernel_stack: s.kernel_stack,
            total_ns: s.value.total_ns,
            count: s.value.count,
        }
    }
}

/// Resolve the target and attach the off-CPU probe (Linux only).
pub fn attach_offcpu(
    options: &CpuProfileOptions,
    platform: &dyn node_platform::Platform,
) -> Result<Box<dyn OffcpuSource>, String> {
    let (cgroup_ino, cgroup_v2) = super::resolve_cgroup(options.container_id.as_deref(), platform)?;
    #[cfg(target_os = "linux")]
    {
        use node_ebpf::linux::{OffcpuConfig, OffcpuPhase as BpfPhase, OffcpuProbe};
        let phase = match options.offcpu_phase {
            OffcpuPhase::All => BpfPhase::All,
            OffcpuPhase::Blocked => BpfPhase::Blocked,
            OffcpuPhase::Runqueue => BpfPhase::Runqueue,
        };
        let probe = OffcpuProbe::attach(&OffcpuConfig {
            phase,
            min_duration_ns: options.offcpu_min_duration.as_nanos() as u64,
            tgid: options.tgid,
            cgroup_ino,
            cgroup_v2,
        })
        .map_err(|e| format!("attach off-CPU profiler: {e}"))?;
        Ok(Box::new(probe))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cgroup_ino, cgroup_v2);
        Err("perf needs Linux (eBPF)".into())
    }
}

/// Offsets beyond this mean the address is outside every known symbol
/// (e.g. JIT-compiled BPF, absent from kallsyms) and resolved to the
/// nearest lower one by accident.
const IMPLAUSIBLE_OFFSET: u64 = 1 << 20;

/// Kernel frames (innermost first) recorded inside the sched_switch
/// tracepoint carry the tracing machinery itself (`__traceiter_*`,
/// `bpf_trace_run*`, the BPF program); drop it so stacks end at the
/// scheduler.
pub fn trim_tracing_frames(frames: Vec<String>) -> Vec<String> {
    let is_tracing = |frame: &str| {
        let name = frame.split('/').next().unwrap_or(frame);
        let offset = frame
            .split("/+")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok());
        name.starts_with("__traceiter_")
            || name.starts_with("bpf_trace_run")
            || name.starts_with("__bpf_trace_")
            || name.starts_with("bpf_prog_")
            || offset.is_some_and(|o| o > IMPLAUSIBLE_OFFSET)
    };
    let start = frames
        .iter()
        .position(|f| !is_tracing(f))
        .unwrap_or(frames.len());
    frames.into_iter().skip(start).collect()
}

/// Root-first paths with `(intervals, nanoseconds)`.
pub fn fold(
    aggregates: &[OffcpuAggregate],
    kernel: &dyn StackSymbolizer,
    user: &dyn UserStackResolver,
) -> BTreeMap<Vec<String>, (u64, u64)> {
    let mut out: BTreeMap<Vec<String>, (u64, u64)> = BTreeMap::new();
    for a in aggregates {
        let mut path = vec![a.comm.clone(), format!("[{}]", a.kind.as_str())];
        if !a.user_stack.is_empty() {
            path.extend(
                user.resolve(a.pid, &a.user_stack)
                    .into_iter()
                    .rev()
                    .filter(|f| !f.is_empty()),
            );
        }
        if !a.kernel_stack.is_empty() {
            path.extend(
                trim_tracing_frames(kernel.resolve(&a.kernel_stack, a.kernel_stack.len()))
                    .into_iter()
                    .rev()
                    .filter(|f| !f.is_empty())
                    .map(|f| format!("{f}_[k]")),
            );
        }
        let entry = out.entry(path).or_default();
        entry.0 += a.count;
        entry.1 += a.total_ns;
    }
    out
}

/// The result of an off-CPU window.
#[derive(Debug, Clone, PartialEq)]
pub struct OffcpuProfile {
    /// Flame graph valued in microseconds.
    pub graph: FlameGraph,
    pub folded: BTreeMap<Vec<String>, (u64, u64)>,
    pub intervals: u64,
    pub total_ns: u64,
}

impl OffcpuProfile {
    pub fn pprof(&self, start_unix_nano: i64, duration: Duration) -> Vec<u8> {
        crate::pprof::offcpu_profile(&self.folded, start_unix_nano, duration.as_nanos() as i64)
            .encode_bytes()
    }

    /// The upload of this window (`ProfileType::CpuOff`).
    pub fn upload(
        &self,
        service: String,
        resource: host_observe::resource::HostResource,
        task_id: Option<uuid::Uuid>,
        start_unix_nano: i64,
        duration: Duration,
    ) -> crate::pprof::ProfileUpload {
        offcpu_upload(
            &self.folded,
            service,
            resource,
            task_id,
            start_unix_nano,
            duration,
        )
    }
}

/// The off-CPU profile upload of folded `(intervals, ns)` stacks
/// (`ProfileType::CpuOff`).
pub fn offcpu_upload(
    folded: &BTreeMap<Vec<String>, (u64, u64)>,
    service: String,
    resource: host_observe::resource::HostResource,
    task_id: Option<uuid::Uuid>,
    start_unix_nano: i64,
    duration: Duration,
) -> crate::pprof::ProfileUpload {
    let payload = crate::pprof::offcpu_profile(folded, start_unix_nano, duration.as_nanos() as i64)
        .encode_bytes();
    crate::pprof::ProfileUpload {
        artifact: host_observe::profile::ProfileArtifact {
            schema_version: host_observe::profile::PROFILE_SCHEMA_VERSION,
            task_id,
            language: host_observe::profile::ProfileLanguage::Native,
            profile_type: host_observe::profile::ProfileType::CpuOff,
            sample_frequency_hz: 0,
            start_time_unix_nano: start_unix_nano,
            duration_nanos: duration.as_nanos() as i64,
            service_name: service,
            resource,
            artifact: crate::pprof::artifact_reference(&payload),
        },
        payload,
    }
}

/// One off-CPU window.
pub struct OffcpuSession {
    source: Box<dyn OffcpuSource>,
    kernel: Arc<dyn StackSymbolizer>,
    user: Arc<dyn UserStackResolver>,
}

impl OffcpuSession {
    pub fn new(
        source: Box<dyn OffcpuSource>,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
    ) -> Self {
        Self {
            source,
            kernel,
            user,
        }
    }

    pub fn finish(mut self) -> Result<OffcpuProfile, String> {
        let aggregates = self.source.finish()?;
        let folded = fold(&aggregates, self.kernel.as_ref(), self.user.as_ref());
        let micros: BTreeMap<Vec<String>, u64> = folded
            .iter()
            .map(|(p, &(_, ns))| (p.clone(), ns / 1000))
            .collect();
        Ok(OffcpuProfile {
            graph: flame_graph(&micros, FLAME_BUDGET_BYTES),
            intervals: aggregates.iter().map(|a| a.count).sum(),
            total_ns: aggregates.iter().map(|a| a.total_ns).sum(),
            folded,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::super::tests::{FakeKernel, FakeUser};
    use super::*;

    pub(crate) struct FakeOffcpu(pub Vec<OffcpuAggregate>, pub Arc<Mutex<bool>>);

    impl OffcpuSource for FakeOffcpu {
        fn finish(&mut self) -> Result<Vec<OffcpuAggregate>, String> {
            *self.1.lock().unwrap() = true;
            Ok(std::mem::take(&mut self.0))
        }
    }

    pub(crate) fn aggregates() -> Vec<OffcpuAggregate> {
        let agg = |kind, user: &[u64], kernel: &[u64], ns, count| OffcpuAggregate {
            pid: 10,
            comm: "mysqld".into(),
            kind,
            user_stack: user.to_vec(),
            kernel_stack: kernel.to_vec(),
            total_ns: ns,
            count,
        };
        vec![
            agg(OffcpuKind::Blocked, &[0x2, 0x1], &[0xb, 0xa], 40_000_000, 4),
            agg(
                OffcpuKind::RunqueuePreempted,
                &[0x3, 0x1],
                &[],
                6_000_000,
                30,
            ),
            // Same path again (another thread): merged.
            agg(OffcpuKind::Blocked, &[0x2, 0x1], &[0xb, 0xa], 10_000_000, 1),
        ]
    }

    #[test]
    fn folds_with_the_phase_under_the_process() {
        let folded = fold(&aggregates(), &FakeKernel, &FakeUser);
        let paths: Vec<(Vec<&str>, (u64, u64))> = folded
            .iter()
            .map(|(p, v)| (p.iter().map(String::as_str).collect(), *v))
            .collect();
        assert_eq!(
            paths,
            vec![
                (
                    vec!["mysqld", "[blocked]", "u1", "u2", "ka_[k]", "kb_[k]"],
                    (5, 50_000_000)
                ),
                (
                    vec!["mysqld", "[runqueue_preempted]", "u1", "u3"],
                    (30, 6_000_000)
                ),
            ]
        );
    }

    #[test]
    fn session_yields_a_microsecond_graph_and_an_offcpu_pprof() {
        let finished = Arc::new(Mutex::new(false));
        let profile = OffcpuSession::new(
            Box::new(FakeOffcpu(aggregates(), finished.clone())),
            Arc::new(FakeKernel),
            Arc::new(FakeUser),
        )
        .finish()
        .unwrap();
        assert!(*finished.lock().unwrap());
        assert_eq!((profile.intervals, profile.total_ns), (35, 56_000_000));
        assert_eq!(profile.graph.rows[0]["value"], 56_000, "microseconds");
        let upload = profile.upload(
            "db".into(),
            host_observe::resource::HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            None,
            1_700_000_000_000_000_000,
            Duration::from_secs(5),
        );
        upload.artifact.validate().unwrap();
        assert_eq!(
            upload.artifact.profile_type,
            host_observe::profile::ProfileType::CpuOff
        );
        use prost::Message;
        let p = crate::pprof::Profile::decode(upload.payload.as_slice()).unwrap();
        assert_eq!(p.sample.iter().map(|s| s.value[1]).sum::<i64>(), 56_000_000);
    }

    #[test]
    fn tracing_machinery_is_trimmed_from_the_leaf() {
        let frames = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let raw = frames(&[
            "__smp_locks_end/+307163848 [kernel]",
            "bpf_trace_run4/+147 [kernel]",
            "__traceiter_sched_switch/+69 [kernel]",
            "__schedule/+993 [kernel]",
            "schedule/+39 [kernel]",
            "bpf_trace_run4/+1 [kernel]",
        ]);
        assert_eq!(
            trim_tracing_frames(raw),
            frames(&[
                "__schedule/+993 [kernel]",
                "schedule/+39 [kernel]",
                "bpf_trace_run4/+1 [kernel]"
            ]),
            "only the leaf run is trimmed"
        );
        assert!(trim_tracing_frames(frames(&["bpf_prog_abc/+1 [bpf]"])).is_empty());
    }

    #[test]
    fn phases_parse() {
        assert_eq!(OffcpuPhase::parse("blocked"), Some(OffcpuPhase::Blocked));
        assert_eq!(OffcpuPhase::parse("bogus"), None);
        assert_eq!(
            super::super::ProfileMode::parse("offcpu"),
            Some(super::super::ProfileMode::OffCpu)
        );
    }
}
