//! Linux integration tests for the netdev_hw probe.
//!
//! These require a real Linux kernel with BTF and root privileges
//! (CAP_BPF/CAP_SYS_ADMIN + perf event access). Environments that cannot
//! satisfy the preconditions skip with a printed reason — they never pass by
//! pretending. Run with:
//!
//!   cargo test -p node-ebpf --test netdev_hw_linux

#![cfg(target_os = "linux")]

use node_ebpf::linux::NetdevHwProbe;

/// None = environment is ready; Some(reason) = skip with this explanation.
fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root (CAP_BPF / CAP_SYS_ADMIN)");
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available (/sys/kernel/btf/vmlinux missing)");
    }
    None
}

#[test]
fn netdev_hw_probe_attaches_and_dumps() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Attaching proves load + verifier + kprobe attach + the net_device
    // rx_dropped CO-RE read; dumping proves the HASH map read path. The map
    // is empty until `carrier_down_count` is read, so no non-zero assertion
    // is made here.
    let probe = NetdevHwProbe::attach().expect("attach netdev_hw probe");
    let _drops = probe.dump().expect("dump netdev_hw map");
    drop(probe); // link detaches via RAII
}
