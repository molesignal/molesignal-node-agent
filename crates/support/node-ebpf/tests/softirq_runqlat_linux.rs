//! Linux integration tests for the softirq and runqlat probes.
//!
//! These require a real Linux kernel with BTF and root privileges
//! (CAP_BPF/CAP_SYS_ADMIN + perf event access). Environments that cannot
//! satisfy the preconditions skip with a printed reason — they never pass by
//! pretending. Run with:
//!
//!   cargo test -p node-ebpf --test softirq_runqlat_linux

#![cfg(target_os = "linux")]

use node_ebpf::abi::{RunqlatStat, SoftirqSample};
use node_ebpf::linux::{RunqlatProbe, SoftirqProbe};
use std::thread;
use std::time::Duration;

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
fn softirq_probe_attaches_and_dumps() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Attaching proves load + verifier + tracepoint attach; dumping proves the
    // per-cpu array read path decodes the locked ABI.
    let probe = SoftirqProbe::attach().expect("attach softirq probe");
    let samples: Vec<SoftirqSample> = probe.dump().expect("dump softirq map");
    assert!(
        samples.iter().any(|s| s.irq == 2 || s.irq == 3),
        "dump must include the NET_TX/NET_RX vectors; got {} samples",
        samples.len()
    );
    assert_eq!(probe.stats().malformed_samples, 0, "no ABI-skewed values");
    drop(probe); // links detach via RAII
}

#[test]
fn runqlat_probe_attaches_and_accumulates() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    let probe = RunqlatProbe::attach().expect("attach runqlat probe");

    // Generate wakeup -> on-cpu transitions: blocking sleeps get woken by the
    // timer, producing sched_wakeup + sched_switch pairs the probe buckets.
    let workers: Vec<_> = (0..8)
        .map(|_| {
            thread::spawn(|| {
                for _ in 0..50 {
                    thread::sleep(Duration::from_millis(5));
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }

    let stat: RunqlatStat = probe.dump().expect("dump runqlat map");
    let total: u64 = stat.zones.iter().sum();
    assert!(
        total > 0,
        "runqlat must observe scheduler latency; got zones {:?}",
        stat.zones
    );
    assert_eq!(probe.stats().malformed_samples, 0, "no ABI-skewed values");
    drop(probe);
}
