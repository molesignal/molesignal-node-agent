use std::time::Instant;

use super::*;

fn spec(id: &str, script: &str) -> TaskSpec {
    TaskSpec {
        id: id.into(),
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        deadline: Duration::from_secs(10),
        lease_until: SystemTime::now() + Duration::from_secs(60),
        max_output_bytes: 64 * 1024,
        limits: ResourceLimits::default(),
    }
}

fn run(executor: &TaskExecutor, spec: TaskSpec) -> TaskResult {
    match executor.submit(spec).expect("submitted") {
        Submitted::Started(handle) => handle.wait(),
        Submitted::Completed(result) => result,
    }
}

fn alive(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Wait up to `timeout` for `pid` to disappear.
fn gone_within(pid: i32, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if !alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !alive(pid)
}

#[test]
fn success_and_failure_with_captured_output() {
    let ex = TaskExecutor::new(4, 16);
    let ok = run(&ex, spec("ok", "echo out; echo err >&2"));
    assert_eq!(ok.status, TaskStatus::Succeeded);
    assert_eq!(ok.stdout, b"out\n");
    assert_eq!(ok.stderr, b"err\n");
    assert!(!ok.stdout_truncated);
    let failed = run(&ex, spec("fail", "exit 3"));
    assert_eq!(failed.status, TaskStatus::Failed { exit_code: 3 });
    assert_eq!(ex.running(), 0);
}

#[test]
fn the_agent_environment_is_not_inherited() {
    let ex = TaskExecutor::new(1, 4);
    let result = run(&ex, spec("env", "echo \"home=[$HOME]\""));
    assert_eq!(result.stdout, b"home=[]\n");
}

#[test]
fn deadline_kills_the_whole_process_group() {
    let ex = TaskExecutor::new(1, 4);
    let mut s = spec("slow", "sleep 30 & echo $!; wait");
    s.deadline = Duration::from_millis(300);
    let started = Instant::now();
    let result = run(&ex, s);
    assert_eq!(result.status, TaskStatus::TimedOut);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "bounded by the deadline"
    );
    let grandchild: i32 = String::from_utf8_lossy(&result.stdout)
        .trim()
        .parse()
        .unwrap();
    assert!(
        gone_within(grandchild, Duration::from_secs(2)),
        "background sleep killed too"
    );
}

#[test]
fn cancel_stops_a_running_task() {
    let ex = TaskExecutor::new(1, 4);
    let Submitted::Started(handle) = ex.submit(spec("cancel-me", "sleep 30")).unwrap() else {
        panic!("started");
    };
    std::thread::sleep(Duration::from_millis(100));
    assert!(ex.cancel("cancel-me"));
    assert_eq!(handle.wait().status, TaskStatus::Cancelled);
    assert!(!ex.cancel("cancel-me"), "no longer running");
}

#[test]
fn duplicate_ids_are_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("runs");
    let script = format!("echo run >> {}; sleep 0.3", marker.display());
    let ex = TaskExecutor::new(4, 16);
    let Submitted::Started(handle) = ex.submit(spec("dup", &script)).unwrap() else {
        panic!("started");
    };
    assert_eq!(
        ex.submit(spec("dup", &script)).unwrap_err(),
        SubmitError::AlreadyRunning("dup".into())
    );
    let first = handle.wait();
    let Submitted::Completed(again) = ex.submit(spec("dup", &script)).unwrap() else {
        panic!("a finished id returns its cached result");
    };
    assert_eq!(again, first);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "run\n",
        "ran exactly once"
    );
}

#[test]
fn retained_results_are_bounded() {
    let ex = TaskExecutor::new(4, 2);
    for id in ["a", "b", "c"] {
        run(&ex, spec(id, "true"));
    }
    // "a" was evicted: resubmitting runs it again (Started, not Completed).
    assert!(matches!(
        ex.submit(spec("a", "true")).unwrap(),
        Submitted::Started(_)
    ));
    assert!(matches!(
        ex.submit(spec("c", "true")).unwrap(),
        Submitted::Completed(_)
    ));
}

#[test]
fn oversize_output_kills_and_truncates() {
    let ex = TaskExecutor::new(1, 4);
    let mut s = spec(
        "flood",
        "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done",
    );
    s.max_output_bytes = 1024;
    let started = Instant::now();
    let result = run(&ex, s);
    assert_eq!(result.status, TaskStatus::OutputLimit);
    assert_eq!(result.stdout.len(), 1024);
    assert!(result.stdout_truncated);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn expired_lease_busy_and_spawn_failures() {
    let ex = TaskExecutor::new(1, 4);
    let mut expired = spec("late", "true");
    expired.lease_until = SystemTime::now() - Duration::from_secs(1);
    assert_eq!(
        ex.submit(expired).unwrap_err(),
        SubmitError::LeaseExpired("late".into())
    );

    let Submitted::Started(handle) = ex.submit(spec("hold", "sleep 30")).unwrap() else {
        panic!("started");
    };
    assert_eq!(
        ex.submit(spec("other", "true")).unwrap_err(),
        SubmitError::Busy(1)
    );
    handle.cancel();
    handle.wait();

    let mut missing = spec("missing", "");
    missing.program = "/nonexistent/tool".into();
    assert!(matches!(
        run(&ex, missing).status,
        TaskStatus::SpawnFailed(_)
    ));
}

#[test]
fn cpu_limit_stops_a_spinning_tool() {
    let ex = TaskExecutor::new(1, 4);
    let mut s = spec("spin", "while :; do :; done");
    s.limits.cpu_seconds = Some(1);
    let result = run(&ex, s);
    // SIGXCPU (or SIGKILL at the hard limit) well before the deadline.
    assert!(
        matches!(result.status, TaskStatus::Killed { signal } if signal == libc::SIGXCPU || signal == libc::SIGKILL),
        "{:?}",
        result.status
    );
}

/// Agent crash: the process owning the executor dies abruptly; the
/// parent-death signal takes the tool down with it.
#[cfg(target_os = "linux")]
#[test]
fn tools_die_with_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("tool.pid");
    // SAFETY: the child only uses the executor and exits via _exit.
    let agent = unsafe { libc::fork() };
    assert!(agent >= 0);
    if agent == 0 {
        let ex = TaskExecutor::new(1, 4);
        let script = format!("echo $$ > {}; exec sleep 300", pid_file.display());
        let _ = ex.submit(spec("orphan-check", &script));
        std::thread::sleep(Duration::from_millis(500));
        unsafe { libc::_exit(0) };
    }
    let mut status = 0;
    unsafe { libc::waitpid(agent, &mut status, 0) };
    let tool: i32 = std::fs::read_to_string(&pid_file)
        .expect("tool started")
        .trim()
        .parse()
        .unwrap();
    assert!(
        gone_within(tool, Duration::from_secs(3)),
        "tool {tool} outlived the agent"
    );
}
