//! Linux integration tests for the memory reclaim collectors.
//!
//! `memory_reclaim` (metric): a container-shaped cgroup
//! (`system.slice/docker-<64 hex>.scope`) with `memory.max = 16M` reads a
//! 64 MiB file whose cache was dropped beforehand; the clean page cache is
//! charged to the reader's memcg and every charge beyond the limit enters
//! memcg reclaim (clean cache is always reclaimable, so nothing is
//! OOM-killed — unlike dirty pages, whose writeback can lag the limit). The BPF counter
//! keyed by the cgroup's memory css must surface as that container's
//! `molesignal_host_memory_reclaim_directstall` Gauge through css ->
//! container attribution.
//!
//! `memory_reclaim_events`: `try_to_free_pages` only runs under host-wide
//! memory shortage, which a shared test box must not be pushed into; the
//! test covers the real load/verifier/attach path (threshold patched into
//! .rodata) and a quiet poll. Event decoding/attribution is covered by unit
//! tests.
//!
//! Requires root with BTF and cgroup v2 with the memory controller
//! delegated to `system.slice`; skips with a printed reason otherwise.
//!
//!   cargo test -p node-observe --test memory_reclaim_linux

#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use host_observe::metric::MetricValue;
use node_observe::memory_reclaim::DIRECTSTALL_METRIC;
use node_observe::{
    CollectedRecord, Collector, ContainerAttribution, MemoryReclaimCollector,
    MemoryReclaimEventsCollector,
};

fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    let subtree = fs::read_to_string("/sys/fs/cgroup/system.slice/cgroup.subtree_control")
        .unwrap_or_default();
    if !subtree.split_whitespace().any(|c| c == "memory") {
        return Some("cgroup v2 memory controller not delegated to system.slice");
    }
    None
}

/// Container cgroup with a resident member; torn down on drop.
struct Fixture {
    dir: PathBuf,
    resident: std::process::Child,
    scratch: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.resident.kill();
        let _ = self.resident.wait();
        let _ = fs::remove_file(&self.scratch);
        for _ in 0..50 {
            if fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("cgroup cleanup failed: {}", self.dir.display());
    }
}

fn fixture(tag: u64) -> Fixture {
    let full_id = format!("{:016x}", tag << 32 | std::process::id() as u64).repeat(4);
    let dir = PathBuf::from(format!(
        "/sys/fs/cgroup/system.slice/docker-{full_id}.scope"
    ));
    fs::create_dir(&dir).expect("mkdir container cgroup");
    fs::write(dir.join("memory.max"), "16M").expect("memory.max");
    let resident = std::process::Command::new("sleep")
        .arg("120")
        .spawn()
        .expect("spawn resident");
    fs::write(dir.join("cgroup.procs"), resident.id().to_string()).expect("move resident");
    Fixture {
        dir,
        resident,
        scratch: std::env::temp_dir().join(format!("memreclaim-{}.bin", std::process::id())),
    }
}

#[test]
fn memcg_reclaim_counts_land_on_the_container() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let fx = fixture(0x3ec1);
    let short_id = fx
        .dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .trim_start_matches("docker-")[..12]
        .to_string();

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let attribution = Arc::new(ContainerAttribution::new(
        platform.clone(),
        Some(Box::new(
            node_ebpf::linux::CgroupCssProbe::attach().expect("attach css probe"),
        )),
    ));
    let probe = node_ebpf::linux::MemoryReclaimProbe::attach().expect("attach memory_reclaim");
    eprintln!("css release tracked: {}", probe.css_release_tracked());
    let mut collector = MemoryReclaimCollector::new(Box::new(probe), platform, attribution);
    // First pass syncs the container's css (startup sync path).
    let _ = collector.tick();

    // A 64 MiB file written outside the cgroup, synced, cache dropped ...
    {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let mut file = fs::File::create(&fx.scratch).expect("create scratch file");
        let chunk = vec![0x5au8; 1 << 20];
        for _ in 0..64 {
            file.write_all(&chunk).expect("write scratch file");
        }
        file.sync_all().expect("fsync scratch file");
        let rc = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        assert_eq!(rc, 0, "drop scratch file cache");
    }
    // ... then read back from inside the container: clean page cache
    // charged against a 16 MiB limit.
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "echo $$ > {}/cgroup.procs && cat {} > /dev/null",
            fx.dir.display(),
            fx.scratch.display()
        ))
        .status()
        .expect("run writer");
    assert!(
        status.success(),
        "reader inside the cgroup failed: {status:?}; memory.events:\n{}",
        fs::read_to_string(fx.dir.join("memory.events")).unwrap_or_default()
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stalls = None;
    while stalls.is_none() && Instant::now() < deadline {
        for record in collector.tick() {
            let CollectedRecord::Metric(m) = record else {
                continue;
            };
            assert_eq!(m.name, DIRECTSTALL_METRIC);
            let id = m.resource.container.as_ref().and_then(|c| c.id.clone());
            if id.as_deref() == Some(short_id.as_str())
                && let MetricValue::Int(v) = m.value
                && v > 0
            {
                stalls = Some(v);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let stalls = stalls.expect("directstall gauge > 0 for the container");
    eprintln!("container {short_id}: directstall = {stalls}");
    drop(fx);
}

#[test]
fn reclaim_events_probe_loads_and_stays_quiet_without_pressure() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let attribution = Arc::new(ContainerAttribution::new(platform.clone(), None));
    let probe = node_ebpf::linux::MemoryReclaimEventsProbe::attach(
        node_ebpf::linux::MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS,
    )
    .expect("attach memory_reclaim_events (load + verifier + kprobe pair)");
    let mut collector = MemoryReclaimEventsCollector::new(Box::new(probe), platform, attribution);
    for _ in 0..5 {
        for record in collector.tick() {
            if let CollectedRecord::Event(e) = record {
                // Only possible under genuine host-wide reclaim stalls.
                assert_eq!(e.name, "memory_reclaim");
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
