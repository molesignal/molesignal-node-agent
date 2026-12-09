//! Linux integration test for the memory_free probe.
//!
//! Requires root + BTF. Attaching proves load + verifier + the two vmscan
//! tracepoints and the `try_to_compact_pages` kprobe/kretprobe; dumping
//! proves the HASH map read path. Run with:
//!
//!   cargo test -p node-ebpf --test memory_free_linux -- --nocapture

#![cfg(target_os = "linux")]

use node_ebpf::linux::MemoryFreeCompactProbe;

fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root (CAP_BPF / CAP_SYS_ADMIN)");
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available (/sys/kernel/btf/vmlinux missing)");
    }
    None
}

#[test]
fn memory_free_probe_attaches_and_dumps() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    let probe = MemoryFreeCompactProbe::attach().expect("attach memory_free probe");
    let entry = probe.dump().expect("dump mm_free_compact_map");
    eprintln!("entry: {entry:?}");
    drop(probe);
}
