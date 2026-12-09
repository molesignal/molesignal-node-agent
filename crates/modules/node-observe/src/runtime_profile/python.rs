//! Python CPU profiling with py-spy:
//! one `py-spy record -d <secs> -f raw -r <hz> --subprocesses -o
//! /dev/stdout -p <pid>` per target process, started together and
//! self-terminating after the window; the raw
//! (collapsed) output is read from each child's stdout.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::java::RuntimeProfile;
use super::{RuntimeLanguage, RuntimeTools, add_collapsed};

/// Grace beyond the window before a py-spy child is killed.
const EXIT_GRACE: Duration = Duration::from_secs(15);

struct Recording {
    pid: u32,
    child: Child,
    stdout: JoinHandle<Vec<u8>>,
    stderr: JoinHandle<Vec<u8>>,
}

pub struct PythonSession {
    recordings: Vec<Recording>,
    deadline: Instant,
    profile: RuntimeProfile,
}

fn drain(mut pipe: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    })
}

impl PythonSession {
    /// Start py-spy on every process. Fails when none could be started.
    pub fn start(
        tools: &RuntimeTools,
        pids: &[u32],
        frequency_hz: u64,
        duration: Duration,
    ) -> Result<Self, String> {
        tools.check(RuntimeLanguage::Python)?;
        if !(1..=1000).contains(&frequency_hz) {
            return Err("Python profiler frequency must be between 1 and 1000 Hz".into());
        }
        let secs = duration.as_secs().max(1);
        let mut session = Self {
            recordings: Vec::new(),
            deadline: Instant::now() + Duration::from_secs(secs) + EXIT_GRACE,
            profile: RuntimeProfile {
                pids: pids.to_vec(),
                ..Default::default()
            },
        };
        for &pid in pids {
            let spawned = Command::new(tools.py_spy())
                .args(["record", "-d", &secs.to_string(), "-f", "raw", "-r"])
                .arg(frequency_hz.to_string())
                .args(["--subprocesses", "-o", "/dev/stdout", "-p"])
                .arg(pid.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
            match spawned {
                Ok(mut child) => {
                    let stdout = drain(child.stdout.take().expect("piped stdout"));
                    let stderr = drain(child.stderr.take().expect("piped stderr"));
                    session.recordings.push(Recording {
                        pid,
                        child,
                        stdout,
                        stderr,
                    });
                }
                Err(e) => session
                    .profile
                    .errors
                    .push(format!("pid {pid}: run py-spy: {e}")),
            }
        }
        if session.recordings.is_empty() {
            return Err(format!(
                "py-spy did not start: {}",
                session.profile.errors.join("; ")
            ));
        }
        Ok(session)
    }

    /// Kill every recording (cancelled run).
    pub fn abort(mut self) {
        for mut rec in std::mem::take(&mut self.recordings) {
            let _ = rec.child.kill();
            let _ = rec.child.wait();
            let _ = rec.stdout.join();
            let _ = rec.stderr.join();
        }
    }

    /// Wait for every recording (killing one past the window + grace) and
    /// fold the output. A failed process is an error of the profile; all
    /// failing is an error of the run.
    pub fn finish(mut self) -> Result<RuntimeProfile, String> {
        for mut rec in std::mem::take(&mut self.recordings) {
            let status = loop {
                match rec.child.try_wait() {
                    Ok(Some(status)) => break Some(status),
                    Ok(None) if Instant::now() < self.deadline => {
                        std::thread::sleep(Duration::from_millis(50))
                    }
                    _ => {
                        let _ = rec.child.kill();
                        let _ = rec.child.wait();
                        break None;
                    }
                }
            };
            let stdout = rec.stdout.join().unwrap_or_default();
            let stderr = rec.stderr.join().unwrap_or_default();
            match status {
                Some(s) if s.success() => {
                    let text = String::from_utf8_lossy(&stdout);
                    self.profile.total += add_collapsed(&mut self.profile.folded, rec.pid, &text);
                }
                Some(s) => self.profile.errors.push(format!(
                    "pid {}: py-spy exited with {s}: {}",
                    rec.pid,
                    String::from_utf8_lossy(&stderr).trim()
                )),
                None => self.profile.errors.push(format!(
                    "pid {}: py-spy did not exit in time; killed",
                    rec.pid
                )),
            }
        }
        if self.profile.errors.len() == self.profile.pids.len() {
            return Err(format!(
                "sampling failed: {}",
                self.profile.errors.join("; ")
            ));
        }
        Ok(self.profile)
    }
}
