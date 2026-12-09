//! Linux integration test for per-container block I/O latency.
//!
//! Real disks rarely take the >= 20 ms both the q2c and d2c zones need, so
//! the test uses a `null_blk` device whose completions are delayed by a
//! timer (`irqmode=2 completion_nsec=30000000`). A container-shaped cgroup
//! (`system.slice/docker-<64 hex>.scope`) reads it with O_DIRECT; every
//! read must land in that container's `molesignal_host_iolatency_blkdisk_*`
//! zones for the nullb disk through blkcg (io css) -> container
//! attribution, and in the per-disk series.
//!
//! The tracer hooks `__rq_qos_done_bio`, which the kernel only calls for
//! bios of queues with an rq_qos policy (wbt, io.latency, io.cost) — on a
//! queue with none, nothing is counted. The
//! fixture sets an `io.latency` target for the nullb device on the test
//! cgroup, which attaches the blk-iolatency policy to that queue.
//!
//! Requires root, BTF, cgroup v2 with the io controller delegated to
//! `system.slice`, and a delayed null_blk device loaded beforehand:
//!
//!   modprobe null_blk nr_devices=1 irqmode=2 completion_nsec=30000000
//!   cargo test -p node-observe --test iolatency_linux
//!   modprobe -r null_blk
//!
//! Skips with a printed reason otherwise.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use host_observe::metric::MetricValue;
use node_observe::{CollectedRecord, Collector, ContainerAttribution, IolatencyCollector};

const READS: u64 = 40;

fn param(name: &str) -> Option<u64> {
    fs::read_to_string(format!("/sys/module/null_blk/parameters/{name}"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// `major:minor` of a delayed nullb0, or why the test cannot run.
fn ready() -> Result<String, &'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Err("kernel BTF not available");
    }
    let subtree = fs::read_to_string("/sys/fs/cgroup/system.slice/cgroup.subtree_control")
        .unwrap_or_default();
    if !subtree.split_whitespace().any(|c| c == "io") {
        return Err("cgroup v2 io controller not delegated to system.slice");
    }
    if param("irqmode") != Some(2) || param("completion_nsec").unwrap_or(0) < 25_000_000 {
        return Err(
            "no delayed null_blk (modprobe null_blk nr_devices=1 irqmode=2 completion_nsec=30000000)",
        );
    }
    fs::read_to_string("/sys/block/nullb0/dev")
        .map(|s| s.trim().to_string())
        .map_err(|_| "/dev/nullb0 missing")
}

/// Container cgroup and its resident member; the member is killed first
/// so the cgroup can be removed even when an assertion panics.
struct Fixture {
    dir: PathBuf,
    resident: Option<std::process::Child>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut resident) = self.resident.take() {
            let _ = resident.kill();
            let _ = resident.wait();
        }
        for _ in 0..50 {
            if fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("cgroup cleanup failed: {}", self.dir.display());
    }
}

#[test]
fn slow_reads_land_on_the_container_blkcg() {
    let disk = match ready() {
        Ok(disk) => disk,
        Err(reason) => {
            eprintln!("SKIP: {reason}");
            return;
        }
    };
    let full_id = format!("{:016x}", 0x10a7u64 << 32 | std::process::id() as u64).repeat(4);
    let mut fx = Fixture {
        dir: PathBuf::from(format!(
            "/sys/fs/cgroup/system.slice/docker-{full_id}.scope"
        )),
        resident: None,
    };
    fs::create_dir(&fx.dir).expect("mkdir container cgroup");
    // Attach an rq_qos policy to the nullb queue (see module docs).
    fs::write(fx.dir.join("io.latency"), format!("{disk} target=100000")).expect("set io.latency");
    // A resident member makes the container discoverable before the reads.
    let resident = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn resident");
    fs::write(fx.dir.join("cgroup.procs"), resident.id().to_string()).expect("move resident");
    fx.resident = Some(resident);

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let attribution = Arc::new(ContainerAttribution::new(
        platform.clone(),
        Some(Box::new(
            node_ebpf::linux::CgroupCssProbe::attach().expect("attach css probe"),
        )),
    ));
    let probe = node_ebpf::linux::IolatencyProbe::attach().expect("attach iolatency");
    let mut collector =
        IolatencyCollector::new(Box::new(probe), platform).with_attribution(attribution);
    let _ = collector.tick(); // css sync

    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "echo $$ > {}/cgroup.procs && dd if=/dev/nullb0 of=/dev/null bs=4k count={READS} iflag=direct status=none",
            fx.dir.display()
        ))
        .status()
        .expect("run reader");
    assert!(status.success(), "reader failed: {status:?}");

    let short_id = &full_id[..12];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (mut container, mut host) = (0i64, 0i64);
        for record in collector.tick() {
            let CollectedRecord::Metric(m) = record else {
                continue;
            };
            if m.name != "molesignal_host_iolatency_blkdisk_d2c" || m.labels["disk"] != disk {
                continue;
            }
            let MetricValue::Int(v) = m.value else {
                panic!("int sum")
            };
            match m.resource.container.as_ref().and_then(|c| c.id.as_deref()) {
                Some(id) if id == short_id => container += v,
                Some(_) => {}
                None => host += v,
            }
        }
        if container >= READS as i64 {
            eprintln!("disk {disk}: container d2c {container}, host d2c {host}");
            // The per-disk entry is created by the disk's first bio, which
            // is not counted; container entries count every bio.
            assert!(
                host + 1 >= container,
                "the per-disk series counts every cgroup"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "container d2c stayed at {container} (host {host}) for {READS} delayed reads"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}
