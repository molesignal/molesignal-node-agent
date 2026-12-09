//! Language-runtime profiling through external profilers:
//! Java CPU / object allocation / object usage with async-profiler and
//! Python CPU with py-spy, as `perf` tool runs (`language` `java` /
//! `python`).
//!
//! The external tools are isolated behind [`RuntimeTools`] (one directory,
//! never on `PATH`): `async-profiler/bin/asprof` +
//! `async-profiler/lib/libasyncProfiler.so` and `py-spy`. Their versions are
//! reported in the run's body. Targets are a process or every matching
//! process of a container ([`discover`]: `/proc/<pid>/exe` basename starts
//! with `java` / `python`, children of a matched parent folded into it), at
//! most [`MAX_PROCESSES`].
//!
//! Both tools emit collapsed stacks (`frame;frame;... count`); every stack
//! is rooted at `process <pid>` and the window becomes one pprof
//! profile: Java CPU and Python CPU as `samples/count` + `cpu/nanoseconds`,
//! Java allocation as `alloc_space/bytes` and Java usage as
//! `inuse_space/bytes` (with async-profiler `--total` the collapsed
//! counts are bytes).

pub mod java;
pub mod python;
pub mod tool;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use host_observe::profile::ProfileType;

/// More target processes than this is refused.
pub const MAX_PROCESSES: usize = 16;

/// Profiled language runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeLanguage {
    Java,
    Python,
}

impl RuntimeLanguage {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "java" => Some(Self::Java),
            "python" => Some(Self::Python),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Java => "java",
            Self::Python => "python",
        }
    }

    /// `/proc/<pid>/exe` basename prefix of a target process.
    fn exe_prefix(self) -> &'static str {
        self.as_str()
    }
}

/// What a runtime run records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMode {
    /// Java / Python CPU sampling.
    Cpu,
    /// Java object allocation (async-profiler `alloc`).
    JavaAllocation,
    /// Java object usage (async-profiler `alloc --live`).
    JavaUsage,
}

impl RuntimeMode {
    /// Parse a spec `mode` for `language` (`""`/`oncpu`/`cpu` for both;
    /// `alloc` / `live` for Java).
    pub fn parse(language: RuntimeLanguage, mode: &str) -> Result<Self, String> {
        match (language, mode) {
            (_, "" | "oncpu" | "on_cpu" | "cpu") => Ok(Self::Cpu),
            (RuntimeLanguage::Java, "alloc" | "object_allocation") => Ok(Self::JavaAllocation),
            (RuntimeLanguage::Java, "live" | "object_usage") => Ok(Self::JavaUsage),
            (language, mode) => Err(format!(
                "invalid {} profiling mode {mode:?}; want {}",
                language.as_str(),
                match language {
                    RuntimeLanguage::Java => "\"cpu\", \"alloc\" or \"live\"",
                    RuntimeLanguage::Python => "\"cpu\"",
                }
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::JavaAllocation => "alloc",
            Self::JavaUsage => "live",
        }
    }

    pub fn profile_type(self, language: RuntimeLanguage) -> ProfileType {
        match (language, self) {
            (RuntimeLanguage::Python, _) => ProfileType::PythonCpu,
            (RuntimeLanguage::Java, Self::Cpu) => ProfileType::JavaCpu,
            (RuntimeLanguage::Java, Self::JavaAllocation) => ProfileType::JavaObjectAllocation,
            (RuntimeLanguage::Java, Self::JavaUsage) => ProfileType::JavaObjectUsage,
        }
    }

    /// Unit of the collapsed counts.
    pub fn value_unit(self) -> &'static str {
        match self {
            Self::Cpu => "samples",
            Self::JavaAllocation | Self::JavaUsage => "bytes",
        }
    }
}

/// The directory of the external profilers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTools {
    pub dir: PathBuf,
}

impl RuntimeTools {
    /// Default install location (release archive / image layout).
    pub const DEFAULT_DIR: &'static str = "/usr/lib/molesignal-node-agent/tools";

    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn asprof(&self) -> PathBuf {
        self.dir.join("async-profiler/bin/asprof")
    }

    pub fn async_profiler_lib(&self) -> PathBuf {
        self.dir.join("async-profiler/lib/libasyncProfiler.so")
    }

    pub fn py_spy(&self) -> PathBuf {
        self.dir.join("py-spy")
    }

    /// The tool files `language` needs, or which one is missing.
    pub fn check(&self, language: RuntimeLanguage) -> Result<(), String> {
        let needed: Vec<(PathBuf, bool)> = match language {
            RuntimeLanguage::Java => {
                vec![(self.asprof(), true), (self.async_profiler_lib(), false)]
            }
            RuntimeLanguage::Python => vec![(self.py_spy(), true)],
        };
        for (path, executable) in needed {
            let meta = std::fs::metadata(&path).map_err(|e| {
                format!(
                    "{} profiler tool missing: {} ({e}); install it under {}",
                    language.as_str(),
                    path.display(),
                    self.dir.display()
                )
            })?;
            if executable && !is_executable(&meta) {
                return Err(format!("{} is not executable", path.display()));
            }
        }
        Ok(())
    }

    /// `<tool> --version` first line, best effort (reported, never
    /// required).
    pub fn version(&self, language: RuntimeLanguage) -> Option<String> {
        let tool = match language {
            RuntimeLanguage::Java => self.asprof(),
            RuntimeLanguage::Python => self.py_spy(),
        };
        let out = Command::new(tool).arg("--version").output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .next()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
    }
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &std::fs::Metadata) -> bool {
    true
}

/// Where the targets of a run come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeTarget {
    Process(u32),
    /// Container id (12-hex prefix or full).
    Container(String),
}

/// Target processes of `language`: the given process (its executable must
/// match) or the matching processes of a container whose parent is not
/// itself matched (root grouping). `proc`
/// is the procfs root (`/proc`; fixtures in tests).
pub fn discover(
    proc: &Path,
    language: RuntimeLanguage,
    target: &RuntimeTarget,
) -> Result<Vec<u32>, String> {
    let lang = language.as_str();
    let pids = match target {
        RuntimeTarget::Process(pid) => {
            if !exe_matches(proc, *pid, language) {
                return Err(format!(
                    "process {pid} is not a {lang} process (its executable does not start with {lang:?})"
                ));
            }
            vec![*pid]
        }
        RuntimeTarget::Container(id) => {
            if id.len() < 12 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "container id {id:?} must be at least 12 hex characters"
                ));
            }
            let mut matched = Vec::new();
            for pid in proc_pids(proc)? {
                let cgroup = std::fs::read_to_string(proc.join(pid.to_string()).join("cgroup"))
                    .unwrap_or_default();
                if cgroup.contains(id.as_str()) && exe_matches(proc, pid, language) {
                    matched.push(pid);
                }
            }
            let set: std::collections::HashSet<u32> = matched.iter().copied().collect();
            let mut roots: Vec<u32> = matched
                .into_iter()
                .filter(|pid| parent_pid(proc, *pid).is_none_or(|ppid| !set.contains(&ppid)))
                .collect();
            roots.sort_unstable();
            if roots.is_empty() {
                return Err(format!("no {lang} process found in container {id:?}"));
            }
            roots
        }
    };
    if pids.len() > MAX_PROCESSES {
        return Err(format!(
            "{} {lang} processes match; at most {MAX_PROCESSES} can be profiled at once",
            pids.len()
        ));
    }
    Ok(pids)
}

fn proc_pids(proc: &Path) -> Result<Vec<u32>, String> {
    let entries = std::fs::read_dir(proc).map_err(|e| format!("read {}: {e}", proc.display()))?;
    Ok(entries
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect())
}

fn exe_matches(proc: &Path, pid: u32, language: RuntimeLanguage) -> bool {
    std::fs::read_link(proc.join(pid.to_string()).join("exe"))
        .ok()
        .and_then(|exe| exe.file_name().map(|n| n.to_string_lossy().into_owned()))
        .is_some_and(|name| name.starts_with(language.exe_prefix()))
}

fn parent_pid(proc: &Path, pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(proc.join(pid.to_string()).join("status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// One collapsed line `frame;frame;... count`: the stack and a positive count.
pub fn parse_collapsed_line(line: &str) -> Option<(&str, u64)> {
    let line = line.trim_end();
    let (stack, count) = line.rsplit_once(' ')?;
    let count: u64 = count.parse().ok()?;
    let stack = stack.trim();
    (!stack.is_empty() && count > 0).then_some((stack, count))
}

/// Add a collapsed text of `pid` to `folded`, rooting every stack at
/// `process <pid>` unless the tool already did (py-spy `--subprocesses`
/// names `process <pid>:"cmd"` itself). Returns the counts added.
pub fn add_collapsed(folded: &mut BTreeMap<Vec<String>, u64>, pid: u32, text: &str) -> u64 {
    let mut added = 0;
    for (stack, count) in text.lines().filter_map(parse_collapsed_line) {
        let mut frames: Vec<String> = Vec::new();
        if !stack.starts_with("process ") {
            frames.push(format!("process {pid}"));
        }
        frames.extend(
            stack
                .split(';')
                .filter(|f| !f.is_empty())
                .map(str::to_string),
        );
        *folded.entry(frames).or_default() += count;
        added += count;
    }
    added
}

/// The pprof bytes of a runtime window.
pub fn pprof(
    folded: &BTreeMap<Vec<String>, u64>,
    mode: RuntimeMode,
    frequency_hz: u64,
    start_unix_nano: i64,
    duration: Duration,
) -> Vec<u8> {
    let duration_nanos = duration.as_nanos() as i64;
    match mode {
        RuntimeMode::Cpu => {
            crate::pprof::cpu_profile(folded, frequency_hz, start_unix_nano, duration_nanos)
                .encode_bytes()
        }
        RuntimeMode::JavaAllocation | RuntimeMode::JavaUsage => {
            let (kind, default) = if mode == RuntimeMode::JavaUsage {
                (("inuse_space", "bytes"), "inuse_space")
            } else {
                (("alloc_space", "bytes"), "alloc_space")
            };
            crate::pprof::profile(
                folded
                    .iter()
                    .map(|(path, &bytes)| (path, vec![bytes as i64])),
                &[kind],
                default,
                None,
                start_unix_nano,
                duration_nanos,
            )
            .encode_bytes()
        }
    }
}

#[cfg(test)]
mod tests;
