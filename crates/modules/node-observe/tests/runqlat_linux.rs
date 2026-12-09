//! Linux integration test for per-container run-queue latency.
//!
//! A container-shaped cgroup (`system.slice/docker-<64 hex>.scope`) with
//! the cpu controller runs a burst of short sleeps: every wakeup -> on-cpu
//! transition of its tasks is counted under the cgroup's task_group, whose
//! address is the cgroup's cpu css; css -> container attribution must turn
//! it into that container's `molesignal_host_runqlat_latency` zones, while
//! a second, idle container reports zeros (presence semantics).
//!
//! Requires root with BTF and cgroup v2 with the cpu controller delegated
//! to `system.slice`; skips with a printed reason otherwise.
//!
//!   cargo test -p node-observe --test runqlat_linux

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use host_observe::metric::MetricValue;
use node_observe::{CollectedRecord, Collector, ContainerAttribution, RunqlatCollector};

fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    let subtree = fs::read_to_string("/sys/fs/cgroup/system.slice/cgroup.subtree_control")
        .unwrap_or_default();
    if !subtree.split_whitespace().any(|c| c == "cpu") {
        return Some("cgroup v2 cpu controller not delegated to system.slice");
    }
    None
}

/// Container cgroup with a resident member; torn down on drop.
struct Fixture {
    dir: PathBuf,
    resident: std::process::Child,
}

impl Fixture {
    fn new(tag: u64) -> Self {
        let full_id = format!("{:016x}", tag << 32 | std::process::id() as u64).repeat(4);
        let dir = PathBuf::from(format!(
            "/sys/fs/cgroup/system.slice/docker-{full_id}.scope"
        ));
        fs::create_dir(&dir).expect("mkdir container cgroup");
        let resident = std::process::Command::new("sleep")
            .arg("120")
            .spawn()
            .expect("spawn resident");
        fs::write(dir.join("cgroup.procs"), resident.id().to_string()).expect("move resident");
        Fixture { dir, resident }
    }

    fn short_id(&self) -> String {
        self.dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches("docker-")[..12]
            .to_string()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.resident.kill();
        let _ = self.resident.wait();
        for _ in 0..50 {
            if fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("cgroup cleanup failed: {}", self.dir.display());
    }
}

/// `who` ("host" or short container id) -> zones.
fn zones(records: &[CollectedRecord]) -> BTreeMap<String, [i64; 4]> {
    let mut out = BTreeMap::<String, [i64; 4]>::new();
    for record in records {
        let CollectedRecord::Metric(m) = record else {
            continue;
        };
        assert_eq!(m.name, "molesignal_host_runqlat_latency");
        let who = m
            .resource
            .container
            .as_ref()
            .and_then(|c| c.id.clone())
            .unwrap_or_else(|| "host".into());
        let zone: usize = m.labels["zone"].parse().unwrap();
        let MetricValue::Int(v) = m.value else {
            panic!("int sum")
        };
        out.entry(who).or_default()[zone] = v;
    }
    out
}

#[test]
fn wakeups_land_on_the_container_task_group() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let busy = Fixture::new(0x7a11);
    let idle = Fixture::new(0x1d1e);

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let attribution = Arc::new(ContainerAttribution::new(
        platform.clone(),
        Some(Box::new(
            node_ebpf::linux::CgroupCssProbe::attach().expect("attach css probe"),
        )),
    ));
    let probe = node_ebpf::linux::RunqlatProbe::attach().expect("attach runqlat");
    eprintln!("task_group free tracked: {}", probe.tg_free_tracked());
    let mut collector =
        RunqlatCollector::new(Box::new(probe), platform).with_attribution(attribution);
    // First pass syncs both containers' css (startup sync path).
    let before = zones(&collector.tick());

    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "echo $$ > {}/cgroup.procs && for i in $(seq 200); do sleep 0.002; done",
            busy.dir.display()
        ))
        .status()
        .expect("run sleeper");
    assert!(status.success(), "sleeper failed: {status:?}");

    let deadline = Instant::now() + Duration::from_secs(10);
    let (busy_id, idle_id) = (busy.short_id(), idle.short_id());
    loop {
        let now = zones(&collector.tick());
        let busy_total: i64 = now.get(&busy_id).map_or(0, |z| z.iter().sum());
        if busy_total >= 400 {
            let host_total: i64 = now["host"].iter().sum();
            let host_before: i64 = before.get("host").map_or(0, |z| z.iter().sum());
            eprintln!(
                "busy {busy_id}: {:?}; idle {idle_id}: {:?}; host +{}",
                now[&busy_id],
                now.get(&idle_id),
                host_total - host_before
            );
            assert!(host_total >= busy_total, "host counts every task group");
            assert_eq!(
                now.get(&idle_id),
                Some(&[0, 0, 0, 0]),
                "an idle container with a cpu css reports zeros"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "busy container never reached 400 wakeups: {now:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    drop((busy, idle));
}
