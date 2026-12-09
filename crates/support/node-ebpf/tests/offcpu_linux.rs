//! Linux integration test: the native off-CPU profiler on a real kernel.
//!   - a thread sleeping 20 ms at a time accrues `blocked` time with stacks;
//!   - two threads pinned to one CPU preempt each other: `runqueue_*` time;
//!   - phase `blocked` keeps no runqueue interval.
//!
//! Requires root with BTF; skips with a printed reason.
//!
//!   cargo test -p node-ebpf --test offcpu_linux

#![cfg(target_os = "linux")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use node_ebpf::abi::OffcpuKind;
use node_ebpf::linux::{OffcpuConfig, OffcpuPhase, OffcpuProbe, OffcpuSample};

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    None
}

fn pin_to_cpu0() {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(0, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
    }
}

/// Sleepers plus two CPU-0 spinners for `secs`, profiled with `phase`.
fn profile(phase: OffcpuPhase) -> Vec<OffcpuSample> {
    let mut probe = OffcpuProbe::attach(&OffcpuConfig {
        phase,
        min_duration_ns: 100_000,
        tgid: std::process::id(),
        ..OffcpuConfig::default()
    })
    .expect("attach offcpu");
    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    threads.push(std::thread::spawn(|| {
        for _ in 0..25 {
            std::thread::sleep(Duration::from_millis(20));
        }
        0u64
    }));
    for _ in 0..2 {
        let stop = stop.clone();
        threads.push(std::thread::spawn(move || {
            pin_to_cpu0();
            let mut x = 0u64;
            while !stop.load(Ordering::Relaxed) {
                x = x.wrapping_mul(31).wrapping_add(7);
            }
            x
        }));
    }
    std::thread::sleep(Duration::from_millis(700));
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        let _ = t.join();
    }
    probe.detach();
    let samples = probe.dump().expect("dump");
    let stats = probe.stats();
    eprintln!("{phase:?}: {} aggregates, stats {stats:?}", samples.len());
    assert_eq!(probe.malformed_entries(), 0);
    samples
}

fn total(samples: &[OffcpuSample], pred: impl Fn(OffcpuKind) -> bool) -> (u64, u64) {
    samples
        .iter()
        .filter(|s| pred(s.key.kind()))
        .fold((0, 0), |(ns, n), s| {
            (ns + s.value.total_ns, n + s.value.count)
        })
}

#[test]
fn blocked_and_runqueue_time_is_attributed() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let me = std::process::id();
    let all = profile(OffcpuPhase::All);
    assert!(all.iter().all(|s| s.key.pid == me), "only this process");
    let (blocked_ns, blocked_n) = total(&all, |k| k == OffcpuKind::Blocked);
    let (rq_ns, rq_n) = total(&all, |k| k != OffcpuKind::Blocked);
    eprintln!(
        "blocked {blocked_n} x = {} ms, runqueue {rq_n} x = {} ms",
        blocked_ns / 1_000_000,
        rq_ns / 1_000_000
    );
    assert!(blocked_ns >= 200_000_000, "the sleeper blocks ~25 x 20 ms");
    assert!(rq_n > 0, "pinned spinners wait for CPU 0");
    assert!(
        all.iter()
            .any(|s| s.key.kind() == OffcpuKind::Blocked && !s.kernel_stack.is_empty()),
        "blocked intervals carry the kernel stack"
    );

    let blocked_only = profile(OffcpuPhase::Blocked);
    assert!(
        blocked_only
            .iter()
            .all(|s| s.key.kind() == OffcpuKind::Blocked),
        "phase filter"
    );
    assert!(total(&blocked_only, |_| true).0 >= 200_000_000);
}

/// One distinct user stack per bit pattern: `depth` levels, each through
/// `branch_a` or `branch_b`, then a short sleep (a blocked switch-out).
#[inline(never)]
fn branch_a(bits: u32, depth: u32) {
    descend(bits, depth);
    std::hint::black_box(bits);
}

#[inline(never)]
fn branch_b(bits: u32, depth: u32) {
    descend(bits, depth);
    std::hint::black_box(depth);
}

#[inline(never)]
fn descend(bits: u32, depth: u32) {
    if depth == 0 {
        std::thread::sleep(Duration::from_micros(20));
    } else if bits & 1 == 0 {
        branch_a(bits >> 1, depth - 1);
    } else {
        branch_b(bits >> 1, depth - 1);
    }
}

/// More distinct stacks than `offcpu_stacks` / `offcpu_counts` hold: the
/// overflow is counted (failed stack ids, full counts), nothing breaks and
/// the dump stays bounded. Thousands of short-lived threads leave no open
/// interval behind (exit / free cleanup). The pressure half needs frame
/// pointers in the test binary:
///
///   RUSTFLAGS="-C force-frame-pointers=yes" cargo test -p node-ebpf \
///     --test offcpu_linux stack_map
#[test]
fn stack_map_pressure_and_thread_exit_cleanup() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let mut probe = OffcpuProbe::attach(&OffcpuConfig {
        phase: OffcpuPhase::Blocked,
        min_duration_ns: 0,
        tgid: std::process::id(),
        ..OffcpuConfig::default()
    })
    .expect("attach offcpu");

    // 8 threads x 4096 patterns = 32768 distinct user stacks (> 16384).
    let workers: Vec<_> = (0..8u32)
        .map(|t| {
            std::thread::spawn(move || {
                for i in 0..4096u32 {
                    descend((t << 12) | i, 15);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }

    // Thread churn: 3000 short-lived threads, 50 at a time.
    for _ in 0..60 {
        let batch: Vec<_> = (0..50)
            .map(|_| std::thread::spawn(|| std::thread::sleep(Duration::from_millis(1))))
            .collect();
        for t in batch {
            t.join().unwrap();
        }
    }
    // sched_process_free runs after an RCU grace period.
    std::thread::sleep(Duration::from_millis(300));
    let in_flight = probe.states_in_flight();

    probe.detach();
    let samples = probe.dump().expect("dump under pressure");
    let stats = probe.stats();
    let failed_user = samples.iter().filter(|s| s.key.user_stack_id < 0).count();
    let distinct_user: std::collections::HashSet<_> =
        samples.iter().map(|s| s.key.user_stack_id).collect();
    eprintln!(
        "pressure: {} aggregates, {} distinct user stack ids, {failed_user} with a failed user \
         stack, stats {stats:?}, open intervals after churn {in_flight}",
        samples.len(),
        distinct_user.len()
    );
    assert_eq!(probe.malformed_entries(), 0);
    assert!(
        samples.len() <= 16384,
        "the dump is bounded by offcpu_counts"
    );
    assert!(
        in_flight < 64,
        "exited threads leave no open interval: {in_flight}"
    );
    if distinct_user.len() < 1000 {
        // User stacks are walked by frame pointer: without them the
        // patterns collapse and the maps are never under pressure.
        eprintln!("pressure not exercised: build with RUSTFLAGS=\"-C force-frame-pointers=yes\"");
        return;
    }
    assert!(
        failed_user > 0 || stats.stack_failures > 0 || stats.counts_full > 0,
        "the overflow shows as failed stack ids or full counts"
    );
}

/// `drain` empties the aggregates while tracing continues: a thread
/// sleeping 20 ms at a time plus the test thread sleeping between drains
/// show about two seconds blocked in each of three one-second windows, with
/// their stacks (not a running total).
#[test]
fn drain_splits_continuous_tracing_into_windows() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let mut probe = OffcpuProbe::attach(&OffcpuConfig {
        phase: OffcpuPhase::Blocked,
        tgid: std::process::id(),
        ..OffcpuConfig::default()
    })
    .expect("attach offcpu");
    let stop = Arc::new(AtomicBool::new(false));
    let sleeper = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    let mut windows = Vec::new();
    for _ in 0..3 {
        std::thread::sleep(Duration::from_secs(1));
        let drained = probe.drain().expect("drain");
        assert!(
            drained.iter().any(|s| !s.kernel_stack.is_empty()),
            "stacks resolved"
        );
        windows.push(total(&drained, |k| k == OffcpuKind::Blocked).0 / 1_000_000);
    }
    stop.store(true, Ordering::Relaxed);
    sleeper.join().unwrap();
    eprintln!("blocked ms per window {windows:?}");
    for ms in &windows {
        // The sleeper and the test thread (sleeping between drains) each
        // block about 1 s per window.
        assert!(
            (1800..=2300).contains(ms),
            "about 2 s blocked per 1 s window: {windows:?}"
        );
    }
}

/// Once the stack map is half full, `drain` deletes the stacks no open
/// interval refers to (needs frame pointers for distinct user stacks; see
/// `stack_map_pressure_and_thread_exit_cleanup`).
#[test]
fn drain_trims_unreferenced_stacks() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let mut probe = OffcpuProbe::attach(&OffcpuConfig {
        phase: OffcpuPhase::Blocked,
        min_duration_ns: 0,
        tgid: std::process::id(),
        ..OffcpuConfig::default()
    })
    .expect("attach offcpu");
    let workers: Vec<_> = (0..4u32)
        .map(|t| std::thread::spawn(move || (0..3072u32).for_each(|i| descend((t << 12) | i, 14))))
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    let before = probe.stack_entries();
    if before < 8192 {
        eprintln!(
            "trim not exercised ({before} stacks): build with RUSTFLAGS=\"-C force-frame-pointers=yes\""
        );
        return;
    }
    probe.drain().expect("drain");
    let after = probe.stack_entries();
    eprintln!("stack entries {before} -> {after} after drain");
    assert!(after < before / 4, "unreferenced stacks deleted");
}
