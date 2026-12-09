//! Native memory profiling, the `perf` tool's memory modes:
//!
//! - `virtual_alloc`: anonymous `mmap` lengths, in bytes;
//! - `physical_alloc`: new anonymous pages, sampled with `probability`
//!   percent and scaled back (bytes = pages × page size × 100 / p);
//! - `physical_usage`: new anonymous pages minus the ones unmapped again
//!   before the window ends — what is still mapped, by allocating stack.
//!   Stacks whose pages were all unmapped are dropped.
//!
//! The kernel aggregates per (pid, user stack, kernel stack); paths fold as
//! comm → user frames → kernel frames (`_[k]`). The flame graph is valued
//! in bytes; the pprof profile carries `alloc_objects/count` +
//! `alloc_space/bytes` (alloc modes) or `inuse_space/bytes` (usage), the
//! standard pprof heap-profile sample types.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use super::{CpuProfileOptions, FLAME_BUDGET_BYTES, FlameGraph, UserStackResolver, flame_graph};
use crate::softirq_tracing::StackSymbolizer;

/// What to measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryMode {
    VirtualAlloc,
    PhysicalAlloc,
    PhysicalUsage,
}

impl MemoryMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "virtual_alloc" => Some(Self::VirtualAlloc),
            "physical_alloc" => Some(Self::PhysicalAlloc),
            "physical_usage" => Some(Self::PhysicalUsage),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::VirtualAlloc => "virtual_alloc",
            Self::PhysicalAlloc => "physical_alloc",
            Self::PhysicalUsage => "physical_usage",
        }
    }

    /// Sampled modes (take `probability`).
    pub fn is_physical(self) -> bool {
        self != Self::VirtualAlloc
    }

    pub fn profile_type(self) -> host_observe::profile::ProfileType {
        use host_observe::profile::ProfileType;
        match self {
            Self::VirtualAlloc => ProfileType::VirtualAllocation,
            Self::PhysicalAlloc => ProfileType::PhysicalAllocation,
            Self::PhysicalUsage => ProfileType::PhysicalUsage,
        }
    }
}

/// One kernel aggregate with its stacks (innermost first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemAggregate {
    pub pid: u32,
    pub comm: String,
    pub user_stack: Vec<u64>,
    pub kernel_stack: Vec<u64>,
    /// Bytes (virtual_alloc) or sampled base pages (physical modes).
    pub amount: i64,
    pub events: u64,
}

/// The BPF side of a memory window.
pub trait MemSource: Send {
    /// Detach and dump the aggregates.
    fn finish(&mut self) -> Result<Vec<MemAggregate>, String>;
}

#[cfg(target_os = "linux")]
impl MemSource for node_ebpf::linux::MemprofProbe {
    fn finish(&mut self) -> Result<Vec<MemAggregate>, String> {
        self.detach();
        Ok(self
            .dump()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|s| MemAggregate {
                pid: s.key.pid,
                comm: s.key.comm_str().into_owned(),
                user_stack: s.user_stack,
                kernel_stack: s.kernel_stack,
                amount: s.value.amount,
                events: s.value.events,
            })
            .collect())
    }
}

/// Resolve the target and attach the memory probe (Linux only).
pub fn attach_memory(
    mode: MemoryMode,
    options: &CpuProfileOptions,
    platform: &dyn node_platform::Platform,
) -> Result<Box<dyn MemSource>, String> {
    let (cgroup_ino, cgroup_v2) = super::resolve_cgroup(options.container_id.as_deref(), platform)?;
    #[cfg(target_os = "linux")]
    {
        use node_ebpf::linux::{MemprofConfig, MemprofMode, MemprofProbe};
        let probe = MemprofProbe::attach(&MemprofConfig {
            mode: match mode {
                MemoryMode::VirtualAlloc => MemprofMode::VirtualAlloc,
                MemoryMode::PhysicalAlloc => MemprofMode::PhysicalAlloc,
                MemoryMode::PhysicalUsage => MemprofMode::PhysicalUsage,
            },
            probability: options.probability,
            tgid: options.tgid,
            cgroup_ino,
            cgroup_v2,
        })
        .map_err(|e| format!("attach memory profiler: {e}"))?;
        Ok(Box::new(probe))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mode, cgroup_ino, cgroup_v2);
        Err("perf needs Linux (eBPF)".into())
    }
}

/// System page size.
pub fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if n > 0 { n as u64 } else { 4096 }
}

/// Bytes of an aggregate: pages are scaled by page size and the sampling
/// rate.
fn to_bytes(mode: MemoryMode, amount: i64, page_size: u64, probability: u32) -> i64 {
    match mode {
        MemoryMode::VirtualAlloc => amount,
        _ => {
            amount.saturating_mul(page_size as i64).saturating_mul(100)
                / i64::from(probability.clamp(1, 100))
        }
    }
}

/// Root-first paths with `(events, bytes)`; non-positive amounts (usage
/// fully unmapped) are dropped. Events are scaled like bytes in the
/// physical modes.
pub fn fold(
    aggregates: &[MemAggregate],
    mode: MemoryMode,
    page_size: u64,
    probability: u32,
    kernel: &dyn StackSymbolizer,
    user: &dyn UserStackResolver,
) -> BTreeMap<Vec<String>, (u64, u64)> {
    let scale = |events: u64| -> u64 {
        if mode.is_physical() {
            events.saturating_mul(100) / u64::from(probability.clamp(1, 100))
        } else {
            events
        }
    };
    let mut out: BTreeMap<Vec<String>, (u64, u64)> = BTreeMap::new();
    for a in aggregates {
        let bytes = to_bytes(mode, a.amount, page_size, probability);
        if bytes <= 0 {
            continue;
        }
        let mut path = vec![a.comm.clone()];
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
                kernel
                    .resolve(&a.kernel_stack, a.kernel_stack.len())
                    .into_iter()
                    .rev()
                    .filter(|f| !f.is_empty())
                    .map(|f| format!("{f}_[k]")),
            );
        }
        let entry = out.entry(path).or_default();
        entry.0 += scale(a.events);
        entry.1 += bytes as u64;
    }
    out
}

/// The result of a memory window.
#[derive(Debug, Clone, PartialEq)]
pub struct MemProfile {
    pub mode: MemoryMode,
    /// Flame graph valued in bytes.
    pub graph: FlameGraph,
    pub folded: BTreeMap<Vec<String>, (u64, u64)>,
    pub events: u64,
    pub bytes: u64,
}

impl MemProfile {
    pub fn pprof(&self, start_unix_nano: i64, duration: Duration) -> Vec<u8> {
        crate::pprof::memory_profile(
            &self.folded,
            self.mode == MemoryMode::PhysicalUsage,
            start_unix_nano,
            duration.as_nanos() as i64,
        )
        .encode_bytes()
    }
}

/// One memory window.
pub struct MemSession {
    source: Box<dyn MemSource>,
    mode: MemoryMode,
    probability: u32,
    kernel: Arc<dyn StackSymbolizer>,
    user: Arc<dyn UserStackResolver>,
}

impl MemSession {
    pub fn new(
        source: Box<dyn MemSource>,
        mode: MemoryMode,
        probability: u32,
        kernel: Arc<dyn StackSymbolizer>,
        user: Arc<dyn UserStackResolver>,
    ) -> Self {
        Self {
            source,
            mode,
            probability,
            kernel,
            user,
        }
    }

    pub fn finish(mut self) -> Result<MemProfile, String> {
        let aggregates = self.source.finish()?;
        let folded = fold(
            &aggregates,
            self.mode,
            page_size(),
            self.probability,
            self.kernel.as_ref(),
            self.user.as_ref(),
        );
        let bytes_by_path: BTreeMap<Vec<String>, u64> =
            folded.iter().map(|(p, &(_, b))| (p.clone(), b)).collect();
        Ok(MemProfile {
            mode: self.mode,
            graph: flame_graph(&bytes_by_path, FLAME_BUDGET_BYTES),
            events: folded.values().map(|(e, _)| e).sum(),
            bytes: folded.values().map(|(_, b)| b).sum(),
            folded,
        })
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
pub(crate) mod tests;
