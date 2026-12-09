//! Linux integration tests for the iolatency probe.
//!
//! These require a real Linux kernel with BTF and root privileges
//! (CAP_BPF/CAP_SYS_ADMIN + perf event access). Environments that cannot
//! satisfy the preconditions skip with a printed reason — they never pass by
//! pretending. Run with:
//!
//!   cargo test -p node-ebpf --test iolatency_linux

#![cfg(target_os = "linux")]

use node_ebpf::abi::IolatencySample;
use node_ebpf::linux::IolatencyProbe;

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
fn iolatency_probe_attaches_and_dumps() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Attaching proves load + verifier + kprobe attach + block-layer CO-RE
    // (bio bi_disk -> bi_bdev->bd_disk relocation); dumping proves the HASH
    // map read path decodes the locked 104-byte ABI. The map is empty until
    // slow (>= 20 ms) block I/O occurs, so no non-zero assertion is made here.
    let probe = IolatencyProbe::attach().expect("attach iolatency probe");
    let samples: Vec<IolatencySample> = probe.dump().expect("dump iolatency map");
    assert_eq!(probe.stats().malformed_samples, 0, "no ABI-skewed values");
    drop(probe); // links detach via RAII

    // `samples` is advisory only: it is empty on an idle/quiet disk.
    let _ = samples;
}
