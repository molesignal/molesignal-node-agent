//! Attach feasibility tests for the four representative probe categories:
//! kprobe (oom), tracepoint sched (runqlat), tracepoint skb
//! (dropwatch), perf_event software (on-CPU profile). The BPF programs in
//! `bpf/feasibility.bpf.c` do not read event data — they only prove the
//! kernel accepts the attach.
//!
//! Requires a real Linux kernel with BTF and root privileges; skipped with a
//! reason otherwise.
//!
//!   cargo test -p node-ebpf --test feasibility_linux

#![cfg(target_os = "linux")]

use node_ebpf::linux::FeasibilityProbe;

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root (CAP_BPF / CAP_SYS_ADMIN / CAP_PERFMON)");
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available (/sys/kernel/btf/vmlinux missing)");
    }
    None
}

#[test]
fn all_four_probe_categories_attach() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Attaching proves load + verifier + attach for every category; the error
    // names the failing category and target.
    let probe = FeasibilityProbe::attach().expect("all four probe categories attach");
    drop(probe); // links detach via RAII
}

#[test]
fn missing_attach_target_is_diagnosable() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // A kprobe on a symbol that cannot exist must yield
    // BpfError::AttachTargetMissing, not a generic failure. This exercises
    // the loader's error classification path with a real kernel.
    let open = node_ebpf::linux::test_only::open_never_exists();
    match open {
        Err(node_ebpf::BpfError::AttachTargetMissing { name, target }) => {
            assert!(!name.is_empty());
            assert!(target.contains("oom_kill_process"));
        }
        other => panic!("expected AttachTargetMissing, got {other:?}"),
    }
}
