//! Linux integration test: css/netns -> container attribution end to end.
//!
//! Builds a container-shaped cgroup (`system.slice/docker-<64 hex>.scope`)
//! with a resident process in its own network namespace, *before* the css
//! probe attaches — so its css addresses can only come from the startup
//! sync path (attribution reads `memory.current`, the kprobe reports the
//! cgroup). Then:
//!   - a real OOM kill inside the cgroup: the kernel's victim memcg css
//!     must resolve back to the container, filling the
//!     `container_id` (full runtime id), `container_hostname` and cgroup
//!     snapshot, and stamping the event resource;
//!   - the resident's network namespace (inum read independently from
//!     /proc) must resolve to the same container, by inum and by cookie.
//!
//! Requires root with BTF, cgroup v2 with the memory controller delegated
//! to `system.slice`, and `unshare`; skips with a printed reason otherwise.
//!
//!   cargo test -p node-observe --test container_attribution_linux

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use node_observe::oom::OomCollector;
use node_observe::{CollectedRecord, Collector, ContainerAttribution, EventCgroupNetns};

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

fn netns_inum(pid: u32) -> u32 {
    fs::metadata(format!("/proc/{pid}/ns/net"))
        .map(|m| m.ino() as u32)
        .unwrap_or(0)
}

/// Kills the resident and removes the cgroup on drop.
struct Fixture {
    dir: PathBuf,
    resident: std::process::Child,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.resident.kill();
        let _ = self.resident.wait();
        // The cgroup empties asynchronously after the last exit.
        for _ in 0..50 {
            if fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        eprintln!("cgroup cleanup failed: {}", self.dir.display());
    }
}

/// Fork a child into `dir` that allocates far beyond `memory.max`.
fn spawn_hog(dir: &Path) -> i32 {
    // SAFETY: fork is used deliberately; the child path never returns.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let me = unsafe { libc::getpid() }.to_string();
        if fs::write(dir.join("cgroup.procs"), me).is_err() {
            unsafe { libc::_exit(2) };
        }
        let mut hog = vec![0u8; 64 * 1024 * 1024];
        for chunk in hog.chunks_mut(4096) {
            chunk[0] = 1;
        }
        std::hint::black_box(&hog);
        unsafe { libc::pause() };
        unsafe { libc::_exit(0) };
    }
    pid
}

#[test]
fn css_and_netns_attribution_on_a_real_kernel() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let full_id = format!("{:016x}", 0xa77u64 << 32 | std::process::id() as u64).repeat(4);
    let short_id = full_id[..12].to_string();
    let dir = PathBuf::from(format!(
        "/sys/fs/cgroup/system.slice/docker-{full_id}.scope"
    ));
    fs::create_dir(&dir).expect("mkdir container cgroup");
    fs::write(dir.join("memory.max"), "8M").expect("memory.max");

    // Resident in its own network namespace (the container's "init").
    let resident = match std::process::Command::new("unshare")
        .args(["-n", "sleep", "120"])
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            let _ = fs::remove_dir(&dir);
            eprintln!("SKIP: cannot run unshare: {e}");
            return;
        }
    };
    let resident_pid = resident.id();
    let fixture = Fixture { dir, resident };
    fs::write(fixture.dir.join("cgroup.procs"), resident_pid.to_string())
        .expect("move resident into the cgroup");
    let host_inum = netns_inum(1);
    let deadline = Instant::now() + Duration::from_secs(5);
    while netns_inum(resident_pid) == host_inum && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let resident_inum = netns_inum(resident_pid);
    assert_ne!(resident_inum, host_inum, "resident left the host netns");

    // Attach only now: the container predates the probe.
    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let css_probe = node_ebpf::linux::CgroupCssProbe::attach().expect("attach css probe");
    let attribution = Arc::new(
        ContainerAttribution::new(platform.clone(), Some(Box::new(css_probe)))
            .with_intervals(Duration::from_secs(3600), Duration::from_millis(200)),
    );
    attribution.sync();
    assert!(
        attribution.css_entries() > 0,
        "startup sync learned css addresses"
    );

    // --- netns attribution (inum read independently from /proc) ---
    let by_inum = attribution
        .resolve(EventCgroupNetns {
            netns_inum: resident_inum,
            ..Default::default()
        })
        .expect("netns inum resolves to the container");
    assert_eq!(by_inum.container.id, short_id);
    let cookie = node_platform::container_netns::netns_cookie_of_pid(Path::new("/"), resident_pid)
        .expect("netns cookie")
        .expect("kernel supports SO_NETNS_COOKIE");
    let by_cookie = attribution
        .resolve(EventCgroupNetns {
            netns_cookie: cookie,
            ..Default::default()
        })
        .expect("netns cookie resolves to the container");
    assert_eq!(by_cookie.container.id, short_id);

    // --- css attribution through a real OOM kill ---
    let mut collector = OomCollector::new(
        Box::new(node_ebpf::linux::OomProbe::attach().expect("attach oom probe")),
        platform,
    )
    .with_attribution(attribution.clone());
    let hog = spawn_hog(&fixture.dir);
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(hog, &mut status, 0) }, hog);
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
        "hog was OOM-killed: status={status}"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut event = None;
    while event.is_none() && Instant::now() < deadline {
        for record in collector.tick() {
            if let CollectedRecord::Event(e) = record
                && e.name == "oom"
                && e.body["victim"]["pid"] == hog
            {
                event = Some(e);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let event = event.unwrap_or_else(|| panic!("no oom event for pid {hog}"));
    eprintln!(
        "attributed oom victim: {}",
        serde_json::to_string_pretty(&event.body["victim"]).unwrap()
    );

    let victim = &event.body["victim"];
    assert_eq!(victim["container_id"], full_id.as_str(), "full runtime id");
    assert_eq!(
        victim["container_hostname"],
        short_id.as_str(),
        "no runtime metadata: short id"
    );
    assert_eq!(
        victim["cgroup"]["path"],
        format!("system.slice/docker-{full_id}.scope").as_str()
    );
    assert_eq!(victim["cgroup"]["max"], 8 * 1024 * 1024);
    assert!(victim["cgroup"]["events"]["oom_kill"].as_u64().unwrap_or(0) >= 1);
    let ctx = event
        .resource
        .container
        .as_ref()
        .expect("resource container");
    assert_eq!(ctx.id.as_deref(), Some(short_id.as_str()));
    assert_eq!(ctx.runtime.as_deref(), Some("docker"));

    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(&event).expect("schema-valid");
    event.validate().expect("valid event");
    drop(fixture);
}
