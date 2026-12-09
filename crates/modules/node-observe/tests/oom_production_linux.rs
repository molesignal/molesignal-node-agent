//! Linux integration test: the full production oom path on a real kernel.
//!
//! Spawns a child in a cgroup2 slice with a 1 MiB `memory.max`, lets the
//! kernel OOM-kill it, and drives `OomCollector` (probe -> normalization ->
//! event contract) end to end — asserting the production body:
//! trigger/victim actors with kernaddr-formatted css addresses and the host
//! meminfo snapshot.
//!
//! Requires root with BTF and cgroup2; skips with a printed reason
//! otherwise (never passes by pretending).
//!
//!   cargo test -p node-observe --test oom_production_linux

#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use node_observe::Collector;
use node_observe::oom::{OomCollector, OomEventSource};

/// None = environment ready; Some(reason) = skip.
fn unix_now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
}

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root (CAP_BPF / CAP_SYS_ADMIN)");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    if !PathBuf::from("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Some("cgroup2 not mounted at /sys/fs/cgroup");
    }
    None
}

#[test]
fn real_oom_produces_production_event_body() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let mut collector = OomCollector::new(
        Box::new(node_ebpf::linux::OomProbe::attach().expect("attach oom probe")),
        platform,
    );

    let (child_pid, cgroup_dir) = match spawn_oom_child_in_cgroup() {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("SKIP: cannot create cgroup2 fixture: {msg}");
            return;
        }
    };
    let _guard = CgroupCleanup(cgroup_dir);

    // The child must die by SIGKILL (the OOM killer).
    let mut status = 0;
    let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
    assert_eq!(waited, child_pid, "waitpid failed");
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
        "child exited without OOM kill: status={status}"
    );
    let killed_by = unix_now_ns();
    // Drain late on purpose: the event time must stay the kernel
    // occurrence time, not the drain.
    std::thread::sleep(Duration::from_secs(2));

    // Tick the collector until the victim's event lands (or deadline).
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut event = None;
    while Instant::now() < deadline {
        let records = collector.tick();
        for record in records {
            let node_observe::CollectedRecord::Event(e) = record else {
                continue;
            };
            if e.name == "oom" && e.body["victim"]["pid"] == child_pid {
                event = Some(e);
            }
        }
        if event.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let event = event.unwrap_or_else(|| panic!("no oom event for pid {child_pid}"));
    assert!(
        event.time_unix_nano <= killed_by && event.time_unix_nano > killed_by - 5_000_000_000,
        "oom time {} is the kill, before waitpid returned at {killed_by}",
        event.time_unix_nano
    );
    assert!(
        event.observed_time_unix_nano - event.time_unix_nano >= 1_900_000_000,
        "observed at the late drain"
    );

    // --- production body contract ---
    eprintln!(
        "oom event body: {}",
        serde_json::to_string_pretty(&event.body).unwrap()
    );

    // Actor structure: trigger and victim carry pid/comm plus a
    // kernaddr-formatted css address (16 hex digits or empty).
    for actor in ["trigger", "victim"] {
        assert!(event.body[actor]["pid"].is_u64(), "{actor} pid present");
        let comm = event.body[actor]["comm"].as_str().unwrap_or_default();
        assert!(!comm.is_empty(), "{actor} comm present");
        let css = event.body[actor]["memory_cgroup_css_addr"]
            .as_str()
            .unwrap_or_default();
        assert!(
            css.is_empty() || css.starts_with("0x") && css.len() == 18,
            "{actor} css addr in kernaddr format: {css:?}"
        );
    }
    assert_eq!(event.body["victim"]["pid"], child_pid);
    // The fixture child is its own trigger (memory.max breach).
    assert_eq!(event.body["trigger"]["pid"], child_pid);

    // ABI page snapshot.
    assert!(event.body["mem_limit_pages"].as_u64().unwrap() > 0);
    assert!(event.body["mem_usage_pages"].as_u64().unwrap() > 0);

    // Host meminfo snapshot: whitelisted keys, bytes (MemTotal > 1 GiB on
    // any test box, and reported in bytes means > 1_073_741_824).
    let meminfo = &event.body["memory_snapshot"]["host_meminfo"];
    assert!(
        meminfo.is_object(),
        "host_meminfo snapshot present: {}",
        event.body["memory_snapshot"]
    );
    let mem_total = meminfo["MemTotal"].as_u64().expect("MemTotal present");
    assert!(mem_total > 1_073_741_824, "MemTotal in bytes: {mem_total}");
    // A container-kill against a 1 MiB limit cannot exceed host MemTotal.
    assert_eq!(
        event.body["mem_limit_pages"].as_u64().unwrap() * 4096,
        1024 * 1024,
        "limit pages match the 1 MiB memory.max fixture"
    );

    // The event passes the full schema gate (the run loop's contract).
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry
        .validate_event(&event)
        .expect("schema-valid oom event");
    event.validate().expect("valid event");
}

/// A source adapter is not needed on the probe path; keep the trait import
/// honest by referencing the type in a compile-time assertion.
#[test]
fn oom_event_source_trait_is_object_safe() {
    fn _assert_object_safe(_: &dyn OomEventSource) {}
    let _ = _assert_object_safe;
}

/// Fork a child into a fresh cgroup2 slice with a 1 MiB memory.max and let
/// the kernel OOM-kill it.
fn spawn_oom_child_in_cgroup() -> Result<(i32, PathBuf), String> {
    let base = PathBuf::from("/sys/fs/cgroup");
    let dir = base.join(format!("node-agent-oom-prod-test-{}", std::process::id()));
    fs::create_dir(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    fs::write(dir.join("memory.max"), "1M").map_err(|e| format!("memory.max: {e}"))?;
    fs::write(dir.join("memory.oom.group"), "0").map_err(|e| format!("memory.oom.group: {e}"))?;

    // SAFETY: fork is used deliberately; the child path never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", std::io::Error::last_os_error()));
    }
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
    Ok((pid, dir))
}

struct CgroupCleanup(PathBuf);

impl Drop for CgroupCleanup {
    fn drop(&mut self) {
        match fs::remove_dir(&self.0) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("cgroup cleanup {}: {e}", self.0.display()),
        }
    }
}
