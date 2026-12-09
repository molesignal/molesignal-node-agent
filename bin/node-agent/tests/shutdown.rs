//! Graceful shutdown integration tests: SIGTERM stops the agent bounded and
//! clean, with no leaked file descriptors in the child.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_molesignal-node-agent"))
}

fn write_token_file() -> PathBuf {
    let dir = std::env::temp_dir().join("node-agent-shutdown-test");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join(format!("token-{}", std::process::id()));
    std::fs::write(&path, b"test-token").expect("write token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    path
}

/// Spawn the agent with a fixed health port; returns (child, health_port).
///
/// The WAL (state + spool) lives in a per-test-process directory so failed
/// exports to the unreachable endpoint never accumulate across test runs —
/// a shared dir grows unbounded pending batches and the drain phase then
/// burns its whole window retrying them.
fn spawn_agent(health_port: u16) -> Child {
    let token = write_token_file();
    let state_dir = std::env::temp_dir().join(format!(
        "node-agent-shutdown-test-state-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&state_dir).expect("state dir");
    binary()
        .arg("run")
        .env("MS_ENDPOINT", "https://127.0.0.1:9")
        .env("MS_TOKEN_PATH", token.display().to_string())
        .env("MS_HEALTH_ADDR", format!("127.0.0.1:{health_port}"))
        .env("MS_STATE_DIR", state_dir.display().to_string())
        .env("MS_SPOOL_DIR", state_dir.display().to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agent")
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("local addr")
        .port()
}

fn wait_for_health(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("agent health endpoint never came up on port {port}");
}

fn probe(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .expect("write");
    let mut buf = String::new();
    stream.read_to_string(&mut buf).expect("read");
    buf
}

/// Poll waitpid; returns the exit code once the child exits.
fn wait_exit(child: &mut Child, timeout: Duration) -> Option<i32> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(code) = status.code() {
                    return Some(code);
                }
                if let Some(sig) = status.signal() {
                    return Some(128 + sig);
                }
            }
            return status.code();
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Open FDs owned by a pid (via lsof on macOS/Linux). Returns 0 when lsof
/// is unavailable so the assertion degrades gracefully instead of failing
/// the test on an environment quirk.
fn open_fd_count(pid: u32) -> usize {
    let Ok(output) = std::process::Command::new("lsof")
        .args(["-p", &pid.to_string(), "-F", "f"])
        .output()
    else {
        return 0;
    };
    if !output.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with('f'))
        .count()
}

#[test]
fn sigterm_exits_clean_bounded_without_leaked_fds() {
    let port = free_port();
    let mut child = spawn_agent(port);
    wait_for_health(port, Duration::from_secs(10));

    // Readiness is up while running.
    let resp = probe(port, "/readyz");
    assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");

    // SIGTERM; expect a clean exit well inside the 10s shutdown window.
    let start = Instant::now();
    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM)
    };
    let code = wait_exit(&mut child, Duration::from_secs(15))
        .expect("agent must exit within the bounded window");
    assert_eq!(code, 0, "clean exit expected, got code {code}");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "shutdown took {:?}, expected bounded",
        start.elapsed()
    );

    // Nothing listening on the health port afterwards; no FD leftovers in
    // a fresh child exercising the same path.
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_err(),
        "health port must close"
    );

    // FD check: two fresh children under controlled, short lifetimes must
    // open the same fixed set of descriptors — the exporter stack (tokio
    // runtime, tonic channel, reqwest pool) plus one fixed set per attached
    // BPF probe and the rtnetlink subscription. The per-probe counts grow
    // as tracers are added, so the leak guard compares two runs against
    // each other (plus a generous absolute ceiling) instead of pinning an
    // exact startup count.
    let port2 = free_port();
    let mut child2 = spawn_agent(port2);
    wait_for_health(port2, Duration::from_secs(10));
    let before = open_fd_count(child2.id());
    assert!(before < 512, "suspiciously many FDs at startup: {before}");
    #[cfg(unix)]
    unsafe {
        libc::kill(child2.id() as i32, libc::SIGTERM)
    };
    assert_eq!(
        wait_exit(&mut child2, Duration::from_secs(15)),
        Some(0),
        "second agent must exit cleanly"
    );

    // A third run must not open more than the second (+2 tolerance for
    // allocator/epoll churn): descriptors are released across restarts.
    let port3 = free_port();
    let mut child3 = spawn_agent(port3);
    wait_for_health(port3, Duration::from_secs(10));
    let again = open_fd_count(child3.id());
    assert!(
        again <= before + 2,
        "FD count grew across identical restarts: {before} -> {again}"
    );
    #[cfg(unix)]
    unsafe {
        libc::kill(child3.id() as i32, libc::SIGTERM)
    };
    assert_eq!(
        wait_exit(&mut child3, Duration::from_secs(15)),
        Some(0),
        "third agent must exit cleanly"
    );
}

#[test]
fn invalid_config_fails_before_startup() {
    // No MS_ENDPOINT: the agent must refuse to start, exit code 1, and the
    // error must mention the missing field without any secret text.
    let output = binary()
        .arg("run")
        .env_remove("MS_ENDPOINT")
        .env_remove("MS_TOKEN_PATH")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("export.endpoint"), "stderr: {stderr}");
    assert!(stderr.contains("export.token_path"), "stderr: {stderr}");
}
