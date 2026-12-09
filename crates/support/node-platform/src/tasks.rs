//! Task states of a container cgroup and D-state stack dumps (for the
//! `dload` AutoTracing rule).
//!
//! Counts come from walking the cgroup's task list (`tasks` in the v1 cpu
//! hierarchy, `cgroup.threads` on v2) and reading each task's state from
//! `/proc/<tid>/stat`. That is what cgroupstats' netlink counters report
//! on cgroup v1, and unlike them it also works on cgroup v2. The per-task iowait flag is not exposed by
//! procfs, so no iowait count is derived.
//!
//! Stack dump format: for every D-state process
//! (`cgroup.procs` / every `/proc` pid) with a readable
//! `/proc/<pid>/stack`, `Comm: <comm>\tPid: <pid>\n<stack>\n`, under a
//! `stacktrace of D task in cgroup|host:` title, empty when none.

use std::path::{Path, PathBuf};

use crate::PlatformError;
use crate::container::{CgroupVersion, Container};

/// Task state counts of one cgroup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskStates {
    pub running: u64,
    pub uninterruptible: u64,
    pub sleeping: u64,
    pub stopped: u64,
}

/// Where to look for D-state tasks.
#[derive(Debug, Clone, Copy)]
pub enum StackScope<'a> {
    Container(&'a Container),
    Host,
}

/// Cap on a stack dump (event bodies are size-bounded).
pub const STACK_DUMP_CAP: usize = 48 * 1024;
const TRUNCATED: &str = "\n[stack dump truncated]\n";

fn cgroup_file(root: &Path, c: &Container, v1_name: &str, v2_name: &str) -> PathBuf {
    match c.version {
        CgroupVersion::V2 => root
            .join("sys/fs/cgroup")
            .join(&c.cgroup_path)
            .join(v2_name),
        CgroupVersion::V1 => root
            .join("sys/fs/cgroup/cpu")
            .join(&c.cgroup_path)
            .join(v1_name),
    }
}

fn read_ids(path: &Path) -> Result<Vec<u32>, PlatformError> {
    let content = std::fs::read_to_string(path).map_err(|source| PlatformError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(content
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect())
}

/// State letter from `/proc/<pid>/stat` (the field after the `)` of comm).
fn task_state(root: &Path, pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(root.join(format!("proc/{pid}/stat"))).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .next()?
        .chars()
        .next()
}

/// Count the task states of a container cgroup (tasks that exit mid-walk
/// are skipped).
pub fn container_task_states(root: &Path, c: &Container) -> Result<TaskStates, PlatformError> {
    let tids = read_ids(&cgroup_file(root, c, "tasks", "cgroup.threads"))?;
    let mut states = TaskStates::default();
    for tid in tids {
        match task_state(root, tid) {
            Some('R') => states.running += 1,
            Some('D') => states.uninterruptible += 1,
            Some('S' | 'I') => states.sleeping += 1,
            Some('T' | 't') => states.stopped += 1,
            _ => {}
        }
    }
    Ok(states)
}

fn read_trim(path: PathBuf) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim_end().to_string())
}

/// D-state stacks in the dump format above (empty string: no D task with a
/// readable stack). Capped at [`STACK_DUMP_CAP`].
pub fn uninterruptible_stacks(root: &Path, scope: StackScope) -> Result<String, PlatformError> {
    let pids = match scope {
        StackScope::Container(c) => {
            read_ids(&cgroup_file(root, c, "cgroup.procs", "cgroup.procs"))?
        }
        StackScope::Host => {
            let proc_dir = root.join("proc");
            let entries = std::fs::read_dir(&proc_dir).map_err(|source| PlatformError::Read {
                path: proc_dir.clone(),
                source,
            })?;
            let mut pids: Vec<u32> = entries
                .filter_map(Result::ok)
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect();
            pids.sort_unstable();
            pids
        }
    };
    let mut body = String::new();
    for pid in pids {
        if task_state(root, pid) != Some('D') {
            continue;
        }
        let Some(stack) =
            read_trim(root.join(format!("proc/{pid}/stack"))).filter(|s| !s.is_empty())
        else {
            continue;
        };
        let comm = read_trim(root.join(format!("proc/{pid}/comm"))).unwrap_or_default();
        body.push_str(&format!("Comm: {comm}\tPid: {pid}\n{stack}\n\n"));
        if body.len() > STACK_DUMP_CAP {
            break;
        }
    }
    if body.is_empty() {
        return Ok(String::new());
    }
    let title = match scope {
        StackScope::Container(_) => "\nstacktrace of D task in cgroup:\n",
        StackScope::Host => "\nstacktrace of D task in host:\n",
    };
    let mut out = format!("{title}{body}");
    if out.len() > STACK_DUMP_CAP {
        let mut cut = STACK_DUMP_CAP;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str(TRUNCATED);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "tasks_tests.rs"]
mod tests;
