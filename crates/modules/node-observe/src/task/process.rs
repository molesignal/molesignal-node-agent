//! One supervised child process: own process group, resource limits,
//! parent-death signal, bounded output, deadline and cancellation.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::{ResourceLimits, TaskSpec, TaskStatus};

/// Captured stream with its cap.
#[derive(Debug, Default)]
pub(super) struct Captured {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

/// Read a stream up to `cap` bytes; flags `overflow` when more arrives
/// (the supervisor then kills the task).
fn capture(mut stream: impl Read, cap: usize, overflow: Arc<AtomicBool>) -> Captured {
    let mut out = Captured::default();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return out,
            Ok(n) => {
                let room = cap.saturating_sub(out.bytes.len());
                out.bytes.extend_from_slice(&buf[..n.min(room)]);
                if n > room {
                    out.truncated = true;
                    overflow.store(true, Ordering::SeqCst);
                    // Keep draining so the child never blocks on a full pipe
                    // before it is killed.
                }
            }
        }
    }
}

fn apply_limits(limits: ResourceLimits) -> std::io::Result<()> {
    let set = |resource, value: Option<u64>| -> std::io::Result<()> {
        if let Some(v) = value {
            let lim = libc::rlimit {
                rlim_cur: v as libc::rlim_t,
                rlim_max: v as libc::rlim_t,
            };
            if unsafe { libc::setrlimit(resource, &lim) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    };
    set(libc::RLIMIT_CPU, limits.cpu_seconds)?;
    set(libc::RLIMIT_AS, limits.address_space_bytes)?;
    set(libc::RLIMIT_NOFILE, limits.open_files)?;
    Ok(())
}

/// Kill the whole process group (the tool and anything it spawned).
fn kill_group(pgid: u32) {
    unsafe {
        libc::kill(-(pgid as libc::pid_t), libc::SIGKILL);
    }
}

pub(super) struct Outcome {
    pub status: TaskStatus,
    pub stdout: Captured,
    pub stderr: Captured,
    pub duration: Duration,
}

/// Run `spec` to completion under supervision.
pub(super) fn run(spec: &TaskSpec, cancel: &AtomicBool) -> Outcome {
    let started = Instant::now();
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let limits = spec.limits;
    unsafe {
        command.pre_exec(move || {
            // Own session/process group: the whole tree is killable at once.
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Die with the agent (the spawning thread lives until the
            // child is reaped), so an agent crash leaves no orphan tools.
            #[cfg(target_os = "linux")]
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            apply_limits(limits)
        });
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            return Outcome {
                status: TaskStatus::SpawnFailed(e.to_string()),
                stdout: Captured::default(),
                stderr: Captured::default(),
                duration: started.elapsed(),
            };
        }
    };
    let pgid = child.id();
    let overflow = Arc::new(AtomicBool::new(false));
    let cap = spec.max_output_bytes;
    let readers = [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    ]
    .map(|stream| {
        let overflow = overflow.clone();
        std::thread::spawn(move || {
            stream
                .map(|s| capture(s, cap, overflow))
                .unwrap_or_default()
        })
    });

    let deadline = started + spec.deadline;
    let mut verdict = None;
    let exit = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        let reason = if cancel.load(Ordering::SeqCst) {
            Some(TaskStatus::Cancelled)
        } else if overflow.load(Ordering::SeqCst) {
            Some(TaskStatus::OutputLimit)
        } else if Instant::now() >= deadline {
            Some(TaskStatus::TimedOut)
        } else {
            None
        };
        if let Some(reason) = reason {
            kill_group(pgid);
            verdict = Some(reason);
            break child.wait().ok();
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // The group may still hold grandchildren keeping the pipes open.
    kill_group(pgid);
    let [stdout, stderr] = readers.map(|r| r.join().unwrap_or_default());

    let status = verdict.unwrap_or_else(|| {
        use std::os::unix::process::ExitStatusExt;
        match exit {
            Some(s) if s.success() => TaskStatus::Succeeded,
            Some(s) => match (s.code(), s.signal()) {
                (Some(code), _) => TaskStatus::Failed { exit_code: code },
                (None, Some(signal)) => TaskStatus::Killed { signal },
                (None, None) => TaskStatus::Failed { exit_code: -1 },
            },
            None => TaskStatus::Failed { exit_code: -1 },
        }
    });
    Outcome {
        status,
        stdout,
        stderr,
        duration: started.elapsed(),
    }
}
