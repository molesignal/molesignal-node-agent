//! Linux integration tests for the oom probe.
//!
//! These require a real Linux kernel with BTF and root privileges
//! (CAP_BPF/CAP_SYS_ADMIN + perf event access). Environments that cannot
//! satisfy the preconditions skip with a printed reason — they never pass by
//! pretending. Run with:
//!
//!   cargo test -p node-ebpf --test oom_linux
//!
//! The real-OOM fixture uses a cgroup2 `memory.max` limit and kills only the
//! child it spawned inside that cgroup.

#![cfg(target_os = "linux")]

use node_ebpf::BpfProbe;
use node_ebpf::abi::OomEvent;
use node_ebpf::linux::OomProbe;
use std::fs;
use std::io::ErrorKind as IoErrorKind;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The oom kprobe is global: an OOM kill triggered by one test is seen by
/// every attached probe in the process. Serialize the tests so the
/// quiet-polling test cannot observe the fixture test's kill.
static OOM_TEST_LOCK: Mutex<()> = Mutex::new(());

/// None = environment is ready; Some(reason) = skip with this explanation.
fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root (CAP_BPF / CAP_SYS_ADMIN)");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available (/sys/kernel/btf/vmlinux missing)");
    }
    if !PathBuf::from("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Some("cgroup2 not mounted at /sys/fs/cgroup");
    }
    None
}

#[test]
fn attach_poll_detach_is_raii_and_idempotent() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let _guard = OOM_TEST_LOCK.lock().unwrap();

    let mut probe = OomProbe::attach().expect("attach oom probe");
    assert_eq!(probe.name(), "oom");

    // Polling without any OOM must be quiet and never fail.
    probe.poll(50).expect("poll");
    assert!(probe.take_events().is_empty());
    assert_eq!(probe.stats().lost_samples, 0);

    probe.detach();
    probe.detach(); // idempotent
    assert!(probe.poll(10).is_ok(), "poll after detach is a no-op");
}

#[test]
fn real_oom_fixture_produces_typed_record() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let _guard = OOM_TEST_LOCK.lock().unwrap();

    let mut probe = OomProbe::attach().expect("attach oom probe");

    let (child_pid, cgroup_dir) = match spawn_oom_child_in_cgroup() {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("SKIP: cannot create cgroup2 fixture: {msg}");
            return;
        }
    };
    let _guard = CgroupCleanup(cgroup_dir);

    // The child must die by SIGKILL (the OOM killer), not by anything else.
    let mut status = 0;
    let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
    assert_eq!(waited, child_pid, "waitpid failed");
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
        "child exited without OOM kill: status={status}"
    );

    // Poll until the oom event for the child arrives (or a hard deadline).
    // Every event is kept so a failure can show what the probe actually saw.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = None;
    let mut all_events: Vec<OomEvent> = Vec::new();
    while Instant::now() < deadline {
        probe.poll(200).expect("poll");
        let batch = probe.take_events();
        for ev in &batch {
            if ev.victim_pid == child_pid as u32 {
                seen = Some(*ev);
                break;
            }
        }
        all_events.extend(batch);
        if seen.is_some() {
            break;
        }
    }

    let ev: OomEvent = match seen {
        Some(ev) => ev,
        None => panic!(
            "no oom_kill_process event for the fixture child (pid {child_pid}); \
             probe saw {} events: {:?}; stats: {:?}",
            all_events.len(),
            all_events
                .iter()
                .map(|e| (
                    e.victim_pid,
                    e.trigger_pid,
                    e.victim_comm_str(),
                    e.trigger_comm_str()
                ))
                .collect::<Vec<_>>(),
            probe.stats(),
        ),
    };
    assert_eq!(
        ev.victim_pid, child_pid as u32,
        "victim is the fixture child"
    );
    assert!(!ev.victim_comm_str().is_empty(), "victim comm present");
    assert!(!ev.trigger_comm_str().is_empty(), "trigger comm present");
    assert!(ev.mem_limit_pages > 0, "limit pages > 0");
    assert_eq!(probe.stats().malformed_samples, 0, "no ABI-skewed samples");

    probe.detach();
}

/// Fork a child into a fresh cgroup2 slice with a 1 MiB memory.max, let it
/// allocate 64 MiB, and let the kernel OOM-kill it. Returns the child pid and
/// the cgroup directory.
fn spawn_oom_child_in_cgroup() -> Result<(i32, PathBuf), String> {
    let base = PathBuf::from("/sys/fs/cgroup");
    let dir = base.join(format!("node-agent-oom-test-{}", std::process::id()));
    fs::create_dir(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    fs::write(dir.join("memory.max"), "1M").map_err(|e| format!("memory.max: {e}"))?;
    fs::write(dir.join("memory.oom.group"), "0").map_err(|e| format!("memory.oom.group: {e}"))?;

    // SAFETY: fork is used deliberately; the child path never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // Child: join the cgroup and blow past memory.max.
        let me = unsafe { libc::getpid() }.to_string();
        if fs::write(dir.join("cgroup.procs"), me).is_err() {
            unsafe { libc::_exit(2) };
        }
        let mut hog = vec![0u8; 64 * 1024 * 1024];
        for chunk in hog.chunks_mut(4096) {
            chunk[0] = 1; // touch pages so RSS actually grows
        }
        std::hint::black_box(&hog);
        // Stay alive long enough for the OOM killer to pick us.
        unsafe { libc::pause() };
        unsafe { libc::_exit(0) };
    }
    Ok((pid, dir))
}

struct CgroupCleanup(PathBuf);

impl Drop for CgroupCleanup {
    fn drop(&mut self) {
        // Best-effort: the child is already dead, so the slice should be
        // empty; if it is not, leave it for a manual cleanup.
        match fs::remove_dir(&self.0) {
            Ok(()) => {}
            Err(e) if e.kind() == IoErrorKind::NotFound => {}
            Err(e) => eprintln!("cgroup cleanup {}: {e}", self.0.display()),
        }
    }
}
