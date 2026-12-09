//! Local task executor: runs diagnostic tools (perf, stack dumps)
//! for AutoTracing and on-demand tasks without ever leaving a runaway
//! process behind.
//!
//! Guarantees per task:
//! - **idempotent ids**: a running id is rejected, a finished id returns
//!   its cached result without running again;
//! - **lease**: a task whose lease already expired is refused;
//! - **deadline / cancel**: the whole process group is SIGKILLed;
//! - **output limit**: stdout/stderr are capped; exceeding the cap kills
//!   the task (`OutputLimit`) and keeps the truncated output;
//! - **resource limits**: `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_NOFILE`
//!   applied before exec;
//! - **agent crash**: children carry `PR_SET_PDEATHSIG=SIGKILL` (Linux);
//! - **concurrency**: at most `max_concurrent` tasks run at once.

mod process;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime};

/// Per-process resource limits (`None`: inherit).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceLimits {
    pub cpu_seconds: Option<u64>,
    pub address_space_bytes: Option<u64>,
    pub open_files: Option<u64>,
}

/// What to run.
#[derive(Debug, Clone)]
pub struct TaskSpec {
    /// Idempotency key.
    pub id: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Full environment (the agent's is not inherited).
    pub env: Vec<(String, String)>,
    /// Wall-time budget from start.
    pub deadline: Duration,
    /// The task must not start after this instant.
    pub lease_until: SystemTime,
    /// Cap for each of stdout and stderr.
    pub max_output_bytes: usize,
    pub limits: ResourceLimits,
}

/// Terminal state of a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskStatus {
    Succeeded,
    Failed { exit_code: i32 },
    Killed { signal: i32 },
    TimedOut,
    Cancelled,
    OutputLimit,
    SpawnFailed(String),
}

/// Result of a finished task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskResult {
    pub id: String,
    pub status: TaskStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration: Duration,
}

/// Why a submission was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    #[error("task {0} is already running")]
    AlreadyRunning(String),
    #[error("task {0}: lease expired before start")]
    LeaseExpired(String),
    #[error("executor busy ({0} tasks running)")]
    Busy(usize),
}

/// Outcome of a submission.
#[derive(Debug)]
pub enum Submitted {
    /// Started now.
    Started(TaskHandle),
    /// Already finished earlier: the cached result (nothing re-ran).
    Completed(TaskResult),
}

#[derive(Default)]
struct Slot {
    result: Mutex<Option<TaskResult>>,
    done: Condvar,
}

/// Handle to a running task.
#[derive(Clone)]
pub struct TaskHandle {
    id: String,
    cancel: Arc<AtomicBool>,
    slot: Arc<Slot>,
}

impl std::fmt::Debug for TaskHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskHandle").field("id", &self.id).finish()
    }
}

impl TaskHandle {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Request cancellation (the process group is killed).
    pub fn cancel(&self) {
        self.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Block until the task finishes.
    pub fn wait(&self) -> TaskResult {
        let mut guard = self.slot.result.lock().unwrap();
        loop {
            if let Some(result) = guard.as_ref() {
                return result.clone();
            }
            guard = self.slot.done.wait(guard).unwrap();
        }
    }
}

struct State {
    running: HashMap<String, TaskHandle>,
    finished: HashMap<String, TaskResult>,
    order: VecDeque<String>,
}

/// The executor (cheap to clone; clones share state).
#[derive(Clone)]
pub struct TaskExecutor {
    state: Arc<Mutex<State>>,
    max_concurrent: usize,
    retained_results: usize,
}

impl TaskExecutor {
    /// `retained_results`: finished results kept for idempotent replies.
    pub fn new(max_concurrent: usize, retained_results: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                running: HashMap::new(),
                finished: HashMap::new(),
                order: VecDeque::new(),
            })),
            max_concurrent: max_concurrent.max(1),
            retained_results: retained_results.max(1),
        }
    }

    pub fn submit(&self, spec: TaskSpec) -> Result<Submitted, SubmitError> {
        let mut state = self.state.lock().unwrap();
        if let Some(result) = state.finished.get(&spec.id) {
            return Ok(Submitted::Completed(result.clone()));
        }
        if state.running.contains_key(&spec.id) {
            return Err(SubmitError::AlreadyRunning(spec.id));
        }
        if SystemTime::now() >= spec.lease_until {
            return Err(SubmitError::LeaseExpired(spec.id));
        }
        if state.running.len() >= self.max_concurrent {
            return Err(SubmitError::Busy(state.running.len()));
        }
        let handle = TaskHandle {
            id: spec.id.clone(),
            cancel: Arc::new(AtomicBool::new(false)),
            slot: Arc::new(Slot::default()),
        };
        state.running.insert(spec.id.clone(), handle.clone());
        drop(state);

        let worker = handle.clone();
        let executor = self.clone();
        // The spawning thread stays alive until the child is reaped: the
        // parent-death signal is tied to it.
        std::thread::Builder::new()
            .name(format!("task-{}", spec.id))
            .spawn(move || {
                let outcome = process::run(&spec, &worker.cancel);
                let result = TaskResult {
                    id: spec.id.clone(),
                    status: outcome.status,
                    stdout: outcome.stdout.bytes,
                    stderr: outcome.stderr.bytes,
                    stdout_truncated: outcome.stdout.truncated,
                    stderr_truncated: outcome.stderr.truncated,
                    duration: outcome.duration,
                };
                executor.finish(&spec.id, result.clone());
                *worker.slot.result.lock().unwrap() = Some(result);
                worker.slot.done.notify_all();
            })
            .expect("spawn task worker");
        Ok(Submitted::Started(handle))
    }

    fn finish(&self, id: &str, result: TaskResult) {
        let mut state = self.state.lock().unwrap();
        state.running.remove(id);
        state.finished.insert(id.to_string(), result);
        state.order.push_back(id.to_string());
        while state.order.len() > self.retained_results {
            if let Some(old) = state.order.pop_front() {
                state.finished.remove(&old);
            }
        }
    }

    /// Cancel a running task by id; false when it is not running.
    pub fn cancel(&self, id: &str) -> bool {
        match self.state.lock().unwrap().running.get(id) {
            Some(handle) => {
                handle.cancel();
                true
            }
            None => false,
        }
    }

    /// Number of tasks currently running.
    pub fn running(&self) -> usize {
        self.state.lock().unwrap().running.len()
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
