//! Linux integration test: the on-CPU sampler on a real kernel. A thread
//! of this process spins while the sampler runs at 99 Hz:
//!   - tgid filter: samples of this process with user and kernel stacks;
//!   - cgroup v2 filter (this process's cgroup): this process is sampled;
//!   - a cgroup that matches nothing: no samples.
//!
//! Requires root with BTF; skips with a printed reason.
//!
//!   cargo test -p node-ebpf --test perf_linux

#![cfg(target_os = "linux")]

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use node_ebpf::linux::{CpuEvent, CpuSamplerConfig, CpuSamplerProbe, PmuPolicy};

/// The tests count process-wide FDs: run them one at a time.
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

#[inline(never)]
fn spin(stop: &AtomicBool) -> u64 {
    let mut x = 0u64;
    while !stop.load(Ordering::Relaxed) {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
    }
    x
}

fn sample(config: CpuSamplerConfig, secs: u64) -> Vec<(node_ebpf::abi::PerfStackKey, u64)> {
    let stop = Arc::new(AtomicBool::new(false));
    let spinner = {
        let stop = stop.clone();
        std::thread::spawn(move || spin(&stop))
    };
    let mut probe = CpuSamplerProbe::attach(&config).expect("attach sampler");
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    probe.detach();
    stop.store(true, Ordering::Relaxed);
    spinner.join().unwrap();
    let out = probe.dump().expect("dump counts");
    assert_eq!(probe.malformed_entries(), 0);
    out
}

/// Inode of this process's cgroup v2 directory, if on the unified hierarchy.
fn own_v2_cgroup_ino() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = content.lines().find_map(|l| l.strip_prefix("0::"))?;
    std::fs::metadata(format!("/sys/fs/cgroup{path}"))
        .ok()
        .map(|m| m.ino())
}

#[test]
fn samples_the_spinning_process_and_honours_filters() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let me = std::process::id();
    let by_pid = sample(
        CpuSamplerConfig {
            tgid: me,
            ..CpuSamplerConfig::default()
        },
        1,
    );
    let total: u64 = by_pid.iter().map(|(_, n)| n).sum();
    eprintln!("tgid filter: {} stacks, {total} samples", by_pid.len());
    assert!(total >= 50, "about 99 samples of a spinning thread in 1 s");
    assert!(by_pid.iter().all(|(k, _)| k.pid == me), "only this process");
    assert!(
        by_pid.iter().any(|(k, _)| !k.user_frames().is_empty()),
        "user stacks captured"
    );

    if let Some(ino) = own_v2_cgroup_ino() {
        let by_cgroup = sample(
            CpuSamplerConfig {
                cgroup_ino: ino,
                cgroup_v2: true,
                ..CpuSamplerConfig::default()
            },
            1,
        );
        let mine: u64 = by_cgroup
            .iter()
            .filter(|(k, _)| k.pid == me)
            .map(|(_, n)| n)
            .sum();
        eprintln!(
            "cgroup filter: {} stacks, {mine} samples of this process",
            by_cgroup.len()
        );
        assert!(mine >= 50, "this process is in its own cgroup");
        let none = sample(
            CpuSamplerConfig {
                cgroup_ino: u64::MAX - 7,
                cgroup_v2: true,
                ..CpuSamplerConfig::default()
            },
            1,
        );
        assert!(
            none.is_empty(),
            "a cgroup matching nothing yields no samples"
        );
    } else {
        eprintln!("cgroup v2 not in use: cgroup filter not exercised");
    }
}

/// Each PMU policy samples at the requested rate with the event it reports;
/// the default prefers hardware cycles and falls back to the software clock
/// (VMs without a PMU), and a failed hardware attach leaks no FDs.
#[test]
fn pmu_policy_selects_and_reports_the_event() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let me = std::process::id();
    let measure = |pmu: PmuPolicy| -> Option<(CpuEvent, u64)> {
        let stop = Arc::new(AtomicBool::new(false));
        let spinner = {
            let stop = stop.clone();
            std::thread::spawn(move || spin(&stop))
        };
        let probe = CpuSamplerProbe::attach(&CpuSamplerConfig {
            tgid: me,
            pmu,
            ..CpuSamplerConfig::default()
        });
        let result = probe.ok().map(|mut probe| {
            std::thread::sleep(Duration::from_secs(1));
            probe.detach();
            let event = probe.event();
            let total = probe.dump().expect("dump").iter().map(|(_, n)| n).sum();
            (event, total)
        });
        stop.store(true, Ordering::Relaxed);
        spinner.join().unwrap();
        result
    };

    let (event, total) = measure(PmuPolicy::SoftwareOnly).expect("software clock always attaches");
    eprintln!("software only: {} {total} samples", event.as_str());
    assert_eq!(event, CpuEvent::SoftwareCpuClock);
    assert!(total >= 50, "about 99 samples in 1 s");

    let (event, total) = measure(PmuPolicy::PreferHardware).expect("prefer hardware attaches");
    eprintln!("prefer hardware: {} {total} samples", event.as_str());
    assert!(
        total >= 50,
        "about 99 samples in 1 s with {}",
        event.as_str()
    );

    let before = open_fds();
    match measure(PmuPolicy::RequireHardware) {
        Some((event, total)) => {
            eprintln!("require hardware: {} {total} samples", event.as_str());
            assert_eq!(event, CpuEvent::HardwareCycles);
            assert!(total >= 50, "about 99 cycle samples in 1 s");
        }
        None => {
            eprintln!("require hardware: no PMU");
            assert_eq!(
                open_fds(),
                before,
                "a failed hardware attach closes its events"
            );
        }
    }
}

/// `drain` empties the counts while sampling continues: consecutive
/// windows each hold about one second of samples, not a running total.
#[test]
fn drain_splits_continuous_sampling_into_windows() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let spinner = {
        let stop = stop.clone();
        std::thread::spawn(move || spin(&stop))
    };
    let mut probe = CpuSamplerProbe::attach(&CpuSamplerConfig {
        tgid: std::process::id(),
        ..CpuSamplerConfig::default()
    })
    .expect("attach");
    let mut windows = Vec::new();
    for _ in 0..3 {
        std::thread::sleep(Duration::from_secs(1));
        let drained = probe.drain().expect("drain");
        windows.push(drained.iter().map(|(_, n)| n).sum::<u64>());
    }
    probe.detach();
    let rest: u64 = probe.dump().expect("dump").iter().map(|(_, n)| n).sum();
    stop.store(true, Ordering::Relaxed);
    spinner.join().unwrap();
    eprintln!("windows {windows:?}, after detach {rest}");
    for w in &windows {
        assert!(
            (80..=120).contains(w),
            "about 99 samples per 1 s window: {windows:?}"
        );
    }
    assert!(rest < 20, "the last drain left at most a few samples");
}

fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|d| d.count())
        .unwrap_or(0)
}

/// Attach / detach / dump / drop releases every perf event, link, map and
/// program FD (one per online CPU plus the object's), repeatedly.
#[test]
fn sampler_lifecycle_leaks_no_file_descriptors() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    // Warm up libbpf / BTF caches so their one-time FDs are not counted.
    drop(CpuSamplerProbe::attach(&CpuSamplerConfig::default()).expect("attach"));
    let before = open_fds();
    for _ in 0..5 {
        let mut probe = CpuSamplerProbe::attach(&CpuSamplerConfig {
            tgid: std::process::id(),
            ..CpuSamplerConfig::default()
        })
        .expect("attach");
        assert!(probe.cpus() > 0);
        assert!(open_fds() > before, "the probe holds FDs while attached");
        std::thread::sleep(Duration::from_millis(50));
        probe.detach();
        let _ = probe.dump().expect("dump after detach");
        drop(probe);
    }
    assert_eq!(open_fds(), before, "no FD survives the probe");
}

/// Without a PMU (simulated: hardware cycles fail on the last CPU after
/// the others opened), the default policy falls back to the software clock,
/// reports why, samples at the requested rate and leaks no FD; requiring
/// hardware fails cleanly.
#[test]
fn falls_back_to_the_software_clock_without_a_pmu() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    // Warm up one-time libbpf / BTF FDs.
    drop(CpuSamplerProbe::attach(&CpuSamplerConfig::default()).expect("attach"));
    // SAFETY: tests touching the environment hold SERIAL.
    unsafe { std::env::set_var("NODE_EBPF_SIMULATE_NO_PMU", "1") };
    let before = open_fds();
    let stop = Arc::new(AtomicBool::new(false));
    let spinner = {
        let stop = stop.clone();
        std::thread::spawn(move || spin(&stop))
    };
    let mut probe = CpuSamplerProbe::attach(&CpuSamplerConfig {
        tgid: std::process::id(),
        ..CpuSamplerConfig::default()
    })
    .expect("fallback attach");
    std::thread::sleep(Duration::from_secs(1));
    probe.detach();
    stop.store(true, Ordering::Relaxed);
    spinner.join().unwrap();
    let total: u64 = probe.dump().expect("dump").iter().map(|(_, n)| n).sum();
    let reason = probe.hardware_error().map(str::to_string);
    let event = probe.event();
    drop(probe);
    let required = CpuSamplerProbe::attach(&CpuSamplerConfig {
        pmu: PmuPolicy::RequireHardware,
        ..CpuSamplerConfig::default()
    });
    let after = open_fds();
    unsafe { std::env::remove_var("NODE_EBPF_SIMULATE_NO_PMU") };
    eprintln!(
        "fallback: {} {total} samples, reason {reason:?}",
        event.as_str()
    );
    assert_eq!(event, CpuEvent::SoftwareCpuClock);
    assert!(reason.as_deref().unwrap_or("").contains("simulated"));
    assert!(total >= 50, "about 99 samples in 1 s on the software clock");
    assert!(required.is_err(), "hardware required but absent");
    assert_eq!(
        after, before,
        "the partial hardware attach closed its events"
    );
}

/// One spinning thread per online CPU for 2 s: about 99 samples per CPU per
/// second land, none lost to the per-CPU events or the counts map.
#[test]
fn every_cpu_is_sampled_under_full_load() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    let stop = Arc::new(AtomicBool::new(false));
    let spinners: Vec<_> = (0..cpus)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || spin(&stop))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    let mut probe = CpuSamplerProbe::attach(&CpuSamplerConfig {
        tgid: std::process::id(),
        ..CpuSamplerConfig::default()
    })
    .expect("attach");
    std::thread::sleep(Duration::from_secs(2));
    probe.detach();
    stop.store(true, Ordering::Relaxed);
    for s in spinners {
        s.join().unwrap();
    }
    let samples = probe.dump().expect("dump");
    let total: u64 = samples.iter().map(|(_, n)| n).sum();
    let expected = 99 * 2 * cpus;
    eprintln!(
        "full load: {cpus} CPUs, {total} samples (expected ~{expected}), {} stacks, event {}",
        samples.len(),
        probe.event().as_str()
    );
    assert_eq!(probe.malformed_entries(), 0);
    // Other processes on the box (the soak) take a little CPU time.
    assert!(
        total * 100 >= expected * 80,
        "at least 80 % of the ideal sample count: {total} / {expected}"
    );
    assert!(total <= expected * 105 / 100, "no over-sampling");
}
