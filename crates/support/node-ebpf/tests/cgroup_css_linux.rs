//! Linux integration test for the cgroup css probe.
//!
//! Creates a container-shaped cgroup (`docker-<64 hex>.scope`) under the
//! cgroup v2 `system.slice`, and checks the three paths of the
//! css-address -> container infrastructure on a real kernel:
//!   - `cgroup_mkdir` raw tracepoint -> upsert record with css addresses;
//!   - sync kprobe: reading the cgroup's `memory.current` reports the same
//!     cgroup and the same memory css (two independent hooks agree);
//!   - `cgroup_rmdir` raw tracepoint -> remove record.
//!
//! Non-container cgroups (short knode names) must not be reported.
//! Requires root with BTF and cgroup v2; skips with a printed reason
//! otherwise.
//!
//!   cargo test -p node-ebpf --test cgroup_css_linux

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use node_ebpf::BpfProbe;
use node_ebpf::abi::{CgroupCssEvent, CgroupCssOp};
use node_ebpf::linux::CgroupCssProbe;

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    if !PathBuf::from("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Some("cgroup2 not mounted at /sys/fs/cgroup");
    }
    None
}

/// Removes the test cgroups on drop (rmdir only succeeds once empty).
struct CgroupDirs(Vec<PathBuf>);

impl Drop for CgroupDirs {
    fn drop(&mut self) {
        for dir in self.0.iter().rev() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

fn drain_until(
    probe: &mut CgroupCssProbe,
    deadline: Duration,
    mut done: impl FnMut(&[CgroupCssEvent]) -> bool,
) -> Vec<CgroupCssEvent> {
    let end = Instant::now() + deadline;
    let mut seen = Vec::new();
    while Instant::now() < end {
        BpfProbe::poll(probe).expect("poll");
        seen.extend(probe.take_events());
        if done(&seen) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    seen
}

fn container_id() -> String {
    // 64 hex chars, unique per test process.
    format!("{:016x}", std::process::id() as u64).repeat(4)
}

#[test]
fn cgroup_css_reports_lifecycle_and_sync() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let parent = Path::new("/sys/fs/cgroup/system.slice");
    let controllers =
        std::fs::read_to_string(parent.join("cgroup.subtree_control")).unwrap_or_default();
    if !controllers.split_whitespace().any(|c| c == "memory") {
        eprintln!("SKIP: memory controller not delegated to system.slice");
        return;
    }

    let mut probe = CgroupCssProbe::attach().expect("attach cgroup_css probe");
    eprintln!("sync kprobe attached to: {:?}", probe.sync_symbols());
    assert!(
        probe.sync_symbols().contains(&"memory_current_read"),
        "cgroup v2 sync handler must attach"
    );

    let knode = format!("docker-{}.scope", container_id());
    let dir = parent.join(&knode);
    let short = parent.join(format!("nrxl-short-{}", std::process::id()));
    let _cleanup = CgroupDirs(vec![dir.clone(), short.clone()]);

    // mkdir: an upsert for the container cgroup, nothing for the short one.
    std::fs::create_dir(&short).expect("mkdir short cgroup");
    std::fs::create_dir(&dir).expect("mkdir container cgroup");
    let seen = drain_until(&mut probe, Duration::from_secs(5), |s| {
        s.iter().any(|e| e.knode_name_str() == knode)
    });
    let mkdir = seen
        .iter()
        .find(|e| e.knode_name_str() == knode)
        .copied()
        .expect("mkdir record for the container cgroup");
    assert_eq!(mkdir.op(), Some(CgroupCssOp::Upsert));
    assert_ne!(mkdir.cgroup, 0);
    assert_ne!(mkdir.css_memory, 0, "memory controller is enabled");
    assert_ne!(mkdir.css_cpu, 0, "cpu controller is enabled");
    assert_ne!(mkdir.css_io, 0, "io controller is enabled");
    assert_eq!(mkdir.css_cpuacct, 0, "cgroup v2 has no cpuacct css");
    assert_eq!(mkdir.cgroup_level, 2, "/system.slice/<container>");
    assert!(
        seen.iter()
            .all(|e| !e.knode_name_str().starts_with("nrxl-short-")),
        "short knode names are filtered in BPF"
    );

    // Sync: reading memory.current reports the same cgroup and css.
    let _ = std::fs::read_to_string(dir.join("memory.current")).expect("read memory.current");
    let seen = drain_until(&mut probe, Duration::from_secs(5), |s| {
        s.iter().any(|e| e.knode_name_str() == knode)
    });
    let sync = seen
        .iter()
        .find(|e| e.knode_name_str() == knode)
        .copied()
        .expect("sync record for the container cgroup");
    assert_eq!(sync.op(), Some(CgroupCssOp::Upsert));
    assert_eq!(sync.cgroup, mkdir.cgroup, "same struct cgroup");
    assert_eq!(sync.css_memory, mkdir.css_memory, "same memory css");
    assert_eq!(sync.css_cpu, mkdir.css_cpu, "same cpu css");

    // rmdir: a remove record for the same cgroup.
    std::fs::remove_dir(&dir).expect("rmdir container cgroup");
    let seen = drain_until(&mut probe, Duration::from_secs(5), |s| {
        s.iter()
            .any(|e| e.knode_name_str() == knode && e.op() == Some(CgroupCssOp::Remove))
    });
    let rmdir = seen
        .iter()
        .find(|e| e.knode_name_str() == knode && e.op() == Some(CgroupCssOp::Remove))
        .copied()
        .expect("rmdir record for the container cgroup");
    assert_eq!(rmdir.cgroup, mkdir.cgroup);
    assert_eq!(rmdir.css_memory, mkdir.css_memory);

    let stats = probe.stats();
    assert_eq!(stats.malformed_samples, 0);
    eprintln!(
        "cgroup_css: cgroup={:#x} memory_css={:#x} cpu_css={:#x} io_css={:#x}",
        mkdir.cgroup, mkdir.css_memory, mkdir.css_cpu, mkdir.css_io
    );
}
