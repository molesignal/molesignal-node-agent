//! Java profiling with async-profiler.
//!
//! The agent library is staged into the target's `/tmp` (seen from the host
//! as `/proc/<pid>/root/tmp`, so host and container JVMs are handled
//! alike), then `asprof start ... --loop <window> -o collapsed -f
//! /tmp/<name>-%n{K}.collapsed <pid>` makes the JVM write one collapsed
//! file per window. [`JavaSession::poll`] consumes files once their
//! size/mtime held for two polls;
//! [`JavaSession::finish`] stops with a final dump and consumes the rest.
//!
//! The library is replaced only through a new file (rename), never in
//! place: a JVM that already loaded it keeps a valid mapping. It is
//! removed afterwards only when the JVM did not map it — a loaded agent
//! stays attached, and a later run must reuse the same file (a new inode
//! would load a second profiler instance).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{RuntimeMode, RuntimeTools, add_collapsed};

/// Library path inside the target's mount namespace.
const TARGET_LIB: &str = "/tmp/molesignal-libasyncProfiler.so";
/// `asprof` start/stop bound (attach starts the JVM attach listener).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// async-profiler loop window (default aggregation interval).
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(10);
/// Polls a file's size/mtime must hold before it is consumed.
const STABLE_POLLS: u32 = 2;
/// async-profiler's message when another session is active.
const BUSY: &str = "Profiler already started";

/// The result of a runtime window.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RuntimeProfile {
    pub folded: BTreeMap<Vec<String>, u64>,
    /// Sum of the collapsed counts (samples or bytes).
    pub total: u64,
    pub pids: Vec<u32>,
    /// Per-process failures of a run that still profiled others.
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Signature(u64, i128);

pub struct JavaSession {
    tools: RuntimeTools,
    proc: PathBuf,
    mode: RuntimeMode,
    session: String,
    /// Output files per process including headroom (+2).
    file_count: u64,
    active: Vec<u32>,
    /// Each target's `/tmp`, held open from the start: a JVM that exits
    /// mid-run dumps its last window on the way out, after
    /// `/proc/<pid>/root` is gone (read through `/proc/self/fd/<fd>`).
    tmp_dirs: HashMap<u32, std::fs::File>,
    observed: HashMap<PathBuf, (Signature, u32)>,
    profile: RuntimeProfile,
}

impl JavaSession {
    /// Stage the library and start async-profiler on every process. Fails
    /// when no process could be started; processes that failed while others
    /// started are reported in the profile's errors.
    pub fn start(
        tools: RuntimeTools,
        proc: impl Into<PathBuf>,
        pids: &[u32],
        mode: RuntimeMode,
        frequency_hz: u64,
        duration: Duration,
    ) -> Result<Self, String> {
        tools.check(super::RuntimeLanguage::Java)?;
        if mode == RuntimeMode::Cpu && !(1..=1000).contains(&frequency_hz) {
            return Err("Java profiler frequency must be between 1 and 1000 Hz".into());
        }
        let window = DEFAULT_WINDOW.min(duration).max(Duration::from_secs(1));
        let windows = duration.as_secs().div_ceil(window.as_secs()).max(1);
        let mut session = Self {
            proc: proc.into(),
            mode,
            session: uuid::Uuid::now_v7().simple().to_string()[..12].to_string(),
            file_count: windows + 2,
            active: Vec::new(),
            tmp_dirs: HashMap::new(),
            observed: HashMap::new(),
            profile: RuntimeProfile {
                pids: pids.to_vec(),
                ..Default::default()
            },
            tools,
        };
        for &pid in pids {
            let started = session.stage_library(pid).and_then(|()| {
                let mut args = vec!["start".to_string(), "--libpath".into(), TARGET_LIB.into()];
                args.extend(session.event_args(frequency_hz));
                args.extend(session.output_args());
                args.extend([
                    "--loop".into(),
                    format!("{}s", window.as_secs()),
                    "-f".into(),
                    session.target_file(pid, &format!("%n{{{}}}", session.file_count)),
                    pid.to_string(),
                ]);
                session.asprof(&args).map_err(|e| {
                    if e.contains(BUSY) {
                        format!("another async-profiler session is active in the JVM: {e}")
                    } else {
                        e
                    }
                })
            });
            match started {
                Ok(()) => {
                    if let Ok(dir) = std::fs::File::open(session.host_tmp(pid)) {
                        session.tmp_dirs.insert(pid, dir);
                    }
                    session.active.push(pid);
                }
                Err(e) => {
                    session.cleanup_library(pid);
                    session.profile.errors.push(format!("pid {pid}: {e}"));
                }
            }
        }
        if session.active.is_empty() {
            return Err(format!(
                "async-profiler did not start: {}",
                session.profile.errors.join("; ")
            ));
        }
        Ok(session)
    }

    fn event_args(&self, frequency_hz: u64) -> Vec<String> {
        match self.mode {
            RuntimeMode::Cpu => vec![
                "-i".into(),
                format!("{}ms", (1000 / frequency_hz).max(1)),
                "-j".into(),
                "256".into(),
            ],
            RuntimeMode::JavaAllocation | RuntimeMode::JavaUsage => {
                let mut args: Vec<String> = ["-e", "alloc", "--alloc", "512k", "-j", "256"]
                    .map(String::from)
                    .to_vec();
                if self.mode == RuntimeMode::JavaUsage {
                    args.push("--live".into());
                }
                args
            }
        }
    }

    /// Collapsed output; memory modes count bytes, not samples.
    fn output_args(&self) -> Vec<String> {
        let mut args = vec!["-o".to_string(), "collapsed".into()];
        if self.mode != RuntimeMode::Cpu {
            args.push("--total".into());
        }
        args
    }

    fn file_stem(&self, pid: u32) -> String {
        format!(
            "molesignal-asprof-{}-{}-{pid}-",
            self.session,
            self.mode.as_str()
        )
    }

    /// An output path inside the target's mount namespace.
    fn target_file(&self, pid: u32, sequence: &str) -> String {
        format!("/tmp/{}{sequence}.collapsed", self.file_stem(pid))
    }

    /// The target's `/tmp` seen from here.
    fn host_tmp(&self, pid: u32) -> PathBuf {
        self.proc.join(pid.to_string()).join("root/tmp")
    }

    fn host_lib(&self, pid: u32) -> PathBuf {
        self.host_tmp(pid).join("molesignal-libasyncProfiler.so")
    }

    fn lib_mapped(&self, pid: u32) -> bool {
        std::fs::read_to_string(self.proc.join(pid.to_string()).join("maps"))
            .is_ok_and(|maps| maps.contains(TARGET_LIB))
    }

    fn stage_library(&self, pid: u32) -> Result<(), String> {
        let tmp = self.host_tmp(pid);
        if !tmp.is_dir() {
            return Err(format!("target /tmp not accessible at {}", tmp.display()));
        }
        let dst = self.host_lib(pid);
        let src = self.tools.async_profiler_lib();
        let src_len = std::fs::metadata(&src).map(|m| m.len()).ok();
        let current = std::fs::metadata(&dst).map(|m| m.len()).ok();
        // A loaded library is never replaced; an identical one is reused.
        if current.is_some() && (self.lib_mapped(pid) || current == src_len) {
            return Ok(());
        }
        let staging = tmp.join(format!(".molesignal-libasyncProfiler.{}", self.session));
        std::fs::copy(&src, &staging)
            .and_then(|_| std::fs::rename(&staging, &dst))
            .map_err(|e| {
                let _ = std::fs::remove_file(&staging);
                format!("stage {} into {}: {e}", src.display(), tmp.display())
            })
    }

    fn cleanup_library(&self, pid: u32) {
        if !self.lib_mapped(pid) {
            let _ = std::fs::remove_file(self.host_lib(pid));
        }
    }

    fn asprof(&self, args: &[String]) -> Result<(), String> {
        run(&self.tools.asprof(), args, COMMAND_TIMEOUT).map(|_| ())
    }

    /// Consume completed window files.
    pub fn poll(&mut self) {
        self.scan(false);
    }

    /// The target's `/tmp` for reading output: the held directory when
    /// `/proc/self/fd` resolves it (Linux), else the procfs path.
    fn output_dir(&self, pid: u32) -> PathBuf {
        #[cfg(target_os = "linux")]
        if let Some(dir) = self.tmp_dirs.get(&pid) {
            use std::os::fd::AsRawFd;
            return PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        }
        self.host_tmp(pid)
    }

    fn scan(&mut self, force: bool) {
        for pid in self.active.clone() {
            let stem = self.file_stem(pid);
            let Ok(entries) = std::fs::read_dir(self.output_dir(pid)) else {
                continue;
            };
            let mut files: Vec<(u64, PathBuf)> = entries
                .filter_map(|e| {
                    let path = e.ok()?.path();
                    let name = path.file_name()?.to_str()?;
                    let seq = name.strip_prefix(&stem)?.strip_suffix(".collapsed")?;
                    Some((seq.parse().ok()?, path))
                })
                .collect();
            files.sort();
            for (_, path) in files {
                self.observe(pid, path, force);
            }
        }
    }

    fn observe(&mut self, pid: u32, path: PathBuf, force: bool) {
        let Ok(meta) = std::fs::metadata(&path) else {
            return;
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as i128);
        let signature = Signature(meta.len(), mtime);
        let stable = match self.observed.get(&path) {
            Some((seen, n)) if *seen == signature => n + 1,
            _ => 1,
        };
        if !force && stable < STABLE_POLLS {
            self.observed.insert(path, (signature, stable));
            return;
        }
        self.observed.remove(&path);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                self.profile.total += add_collapsed(&mut self.profile.folded, pid, &text);
            }
            Err(e) => self
                .profile
                .errors
                .push(format!("pid {pid}: read {}: {e}", path.display())),
        }
        let _ = std::fs::remove_file(&path);
    }

    /// Stop every started process with a final dump, consume the remaining
    /// files and clean up.
    pub fn finish(mut self) -> RuntimeProfile {
        for pid in self.active.clone() {
            let mut args = vec!["stop".to_string(), "--libpath".into(), TARGET_LIB.into()];
            args.extend(self.output_args());
            args.extend([
                "-f".into(),
                self.target_file(pid, &self.file_count.to_string()),
                pid.to_string(),
            ]);
            if let Err(e) = self.asprof(&args) {
                self.profile.errors.push(format!("pid {pid}: stop: {e}"));
            }
        }
        self.scan(true);
        for pid in self.active.clone() {
            self.cleanup_library(pid);
        }
        self.profile
    }
}

/// Run `program args` with a timeout; stdout on success, stderr (or the
/// spawn/timeout error) otherwise.
pub fn run(program: &Path, args: &[String], timeout: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("run {}: {e}", program.display()))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{} timed out after {}s",
                    program.display(),
                    timeout.as_secs()
                ));
            }
            Err(e) => return Err(format!("wait {}: {e}", program.display())),
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait {}: {e}", program.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = if stderr.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        Err(format!(
            "{} exited with {}: {msg}",
            program.display(),
            out.status
        ))
    }
}
