//! node-ebpf: kernel interaction and ABI port (BPF C assets, loader, attach,
//! perf buffer).
//!
//! Kernel interaction and ABI only — no metric naming or event business
//! rules. The first version keeps the proven CO-RE BPF C programs
//! (`bpf/*.c`, `bpf/include/abi/*`); the user-space loader candidate is
//! `libbpf-rs`, to be settled by a compatibility spike.

pub mod abi;
pub mod kallsyms;
#[cfg(target_os = "linux")]
pub mod linux;

use thiserror::Error;

/// BPF load/attach/read error. Must identify the specific collector and the
/// recovery path; missing tracepoint/BTF, verifier rejection and lost samples
/// are all diagnosable.
#[derive(Debug, Error)]
pub enum BpfError {
    #[error("loader `{0}` is not implemented yet")]
    Unimplemented(&'static str),
    #[error("verifier rejected probe `{name}`: {log}")]
    VerifierRejected { name: String, log: String },
    #[error("attach target missing for probe `{name}`: {target}")]
    AttachTargetMissing { name: String, target: String },
    #[error("kernel/BTF/tracefs feature missing: {detail}")]
    KernelFeatureMissing { detail: String },
    #[error("lost samples on probe `{name}`: {count}")]
    LostSamples { name: String, count: u64 },
}

/// Lifecycle port for a single BPF probe.
///
/// Constraints: attach and map resources are RAII-owned; on cancel, stop
/// reading first, then detach, then close maps/FDs. Each collector degrades
/// independently: a missing optional kprobe must not bring down the whole
/// agent.
pub trait BpfProbe: Send + Sync {
    /// Stable probe/collector name (`oom`, `runqlat`, ...), used for errors
    /// and self-monitoring.
    fn name(&self) -> &str;

    /// Load and attach to the kernel.
    fn attach(&mut self) -> Result<(), BpfError>;

    /// Consume one event source (perf buffer / ring buffer / map read).
    fn poll(&mut self) -> Result<(), BpfError>;

    /// Stop reading and detach; idempotent, resources then released by RAII.
    fn detach(&mut self);
}

/// Placeholder probe: no kernel interaction, used for assembly and contract
/// tests.
pub struct NoopProbe {
    name: String,
}

impl NoopProbe {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

impl BpfProbe for NoopProbe {
    fn name(&self) -> &str {
        &self.name
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Err(BpfError::Unimplemented("attach"))
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        Err(BpfError::Unimplemented("poll"))
    }

    fn detach(&mut self) {}
}

/// Load kernel `skb_drop_reason` enum names from vmlinux BTF; `None` when
/// BTF or the enum is missing.
#[cfg(target_os = "linux")]
pub fn load_skb_drop_reason_names() -> Option<std::collections::BTreeMap<u32, String>> {
    let btf = libbpf_rs::btf::Btf::from_vmlinux().ok()?;
    let enum_ = btf.type_by_name::<libbpf_rs::btf::types::Enum>("skb_drop_reason")?;
    let mut names = std::collections::BTreeMap::new();
    for member in enum_.iter() {
        if let Some(name) = member.name {
            names.insert(member.value as u32, name.to_string_lossy().to_string());
        }
    }
    Some(names)
}

#[cfg(not(target_os = "linux"))]
pub fn load_skb_drop_reason_names() -> Option<std::collections::BTreeMap<u32, String>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_probe_reports_unimplemented_and_detach_is_idempotent() {
        let mut probe = NoopProbe::new("oom");
        assert_eq!(probe.name(), "oom");
        assert!(matches!(probe.attach(), Err(BpfError::Unimplemented(_))));
        probe.detach();
        probe.detach(); // idempotent
    }
}
