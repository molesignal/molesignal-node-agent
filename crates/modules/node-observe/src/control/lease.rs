//! Task leases (docs/control-protocol.md §7): closed task kinds, accept /
//! reject, renewals, local expiry, idempotent `(task_id, attempt)`, results
//! kept until acknowledged, reconnect reconciliation. Time is the local
//! monotonic clock; server expiry times are converted with
//! [`local_expiry`].

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::Duration;

/// The closed set of node task kinds. There is no "run a command" kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskKind {
    AutotracingRun,
    Profile,
    Tool,
}

impl TaskKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "autotracing_run" => Some(Self::AutotracingRun),
            "profile" => Some(Self::Profile),
            "tool" => Some(Self::Tool),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutotracingRun => "autotracing_run",
            Self::Profile => "profile",
            Self::Tool => "tool",
        }
    }
}

/// `(task_id, attempt)`: unique per offer; a new attempt is a retry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LeaseKey {
    pub task_id: String,
    pub attempt: u32,
}

impl LeaseKey {
    pub fn new(task_id: impl Into<String>, attempt: u32) -> Self {
        Self {
            task_id: task_id.into(),
            attempt,
        }
    }

    /// `result_id = <task_id>/<attempt>`.
    pub fn result_id(&self) -> String {
        format!("{}/{}", self.task_id, self.attempt)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseOffer {
    pub key: LeaseKey,
    /// Wire kind; unknown kinds are rejected, never guessed.
    pub kind: String,
    /// Local monotonic expiry (see [`local_expiry`]).
    pub expires: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    UnsupportedKind,
    Quota,
    Draining,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Succeeded,
    Failed,
    Cancelled,
    LeaseExpired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskResult {
    pub key: LeaseKey,
    pub status: TaskStatus,
    pub summary: String,
    pub artifact_refs: Vec<String>,
}

impl TaskResult {
    pub fn result_id(&self) -> String {
        self.key.result_id()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseAction {
    Accept(LeaseKey),
    /// Start the task (only on the first accept of a key).
    Start {
        key: LeaseKey,
        kind: TaskKind,
    },
    Reject {
        key: LeaseKey,
        reason: RejectReason,
    },
    /// Stop a running task (cancel, lease expiry, drain deadline, revoke).
    Stop(LeaseKey),
    /// Send (or resend) a stored result.
    SendResult(TaskResult),
}

#[derive(Debug, Clone)]
enum Entry {
    Running { expires: Duration },
    Finished(TaskResult),
}

/// Acknowledged keys remembered so a late duplicate offer is not rerun.
const ACKED_KEPT: usize = 1024;

/// Convert the server's `lease_expires_at` into local monotonic time using
/// the server time of the same message (clock offsets cancel out).
pub fn local_expiry(now: Duration, server_time: u64, lease_expires_at: u64) -> Duration {
    now + Duration::from_secs(lease_expires_at.saturating_sub(server_time))
}

/// Agent-side lease table.
#[derive(Debug, Clone)]
pub struct LeaseTable {
    kinds: HashSet<TaskKind>,
    max_running: usize,
    entries: BTreeMap<LeaseKey, Entry>,
    acked: VecDeque<LeaseKey>,
    acked_set: HashSet<LeaseKey>,
}

/// `Hello` reconciliation state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reconciliation {
    pub active_leases: Vec<LeaseKey>,
    pub pending_results: Vec<String>,
}

impl LeaseTable {
    /// `kinds`: the declared capabilities; `max_running`: concurrency quota.
    pub fn new(kinds: impl IntoIterator<Item = TaskKind>, max_running: usize) -> Self {
        Self {
            kinds: kinds.into_iter().collect(),
            max_running,
            entries: BTreeMap::new(),
            acked: VecDeque::new(),
            acked_set: HashSet::new(),
        }
    }

    fn running(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e, Entry::Running { .. }))
            .count()
    }

    /// No managed task running (drain completion).
    pub fn idle(&self) -> bool {
        self.running() == 0
    }

    /// `LeaseOffer`; `accepting` is `Session::accepts_leases()`.
    pub fn on_offer(
        &mut self,
        offer: LeaseOffer,
        now: Duration,
        accepting: bool,
    ) -> Vec<LeaseAction> {
        let key = offer.key;
        match self.entries.get(&key) {
            Some(Entry::Running { .. }) => return vec![LeaseAction::Accept(key)],
            Some(Entry::Finished(result)) => return vec![LeaseAction::SendResult(result.clone())],
            None if self.acked_set.contains(&key) => return Vec::new(),
            None => {}
        }
        let reject = |reason| {
            vec![LeaseAction::Reject {
                key: key.clone(),
                reason,
            }]
        };
        let Some(kind) = TaskKind::parse(&offer.kind).filter(|k| self.kinds.contains(k)) else {
            return reject(RejectReason::UnsupportedKind);
        };
        if !accepting {
            return reject(RejectReason::Draining);
        }
        if offer.expires <= now {
            return reject(RejectReason::Expired);
        }
        if self.running() >= self.max_running {
            return reject(RejectReason::Quota);
        }
        self.entries.insert(
            key.clone(),
            Entry::Running {
                expires: offer.expires,
            },
        );
        vec![
            LeaseAction::Accept(key.clone()),
            LeaseAction::Start { key, kind },
        ]
    }

    /// `HeartbeatAck.lease_renewals[]` entry.
    pub fn on_renewal(&mut self, key: &LeaseKey, expires: Duration) {
        if let Some(Entry::Running { expires: current }) = self.entries.get_mut(key) {
            *current = (*current).max(expires);
        }
    }

    /// `LeaseCancel`: stop the task; its result comes via `on_finished`.
    pub fn on_cancel(&mut self, key: &LeaseKey) -> Vec<LeaseAction> {
        match self.entries.get(key) {
            Some(Entry::Running { .. }) => vec![LeaseAction::Stop(key.clone())],
            _ => Vec::new(),
        }
    }

    /// The executor finished a task. Ignored unless it is still running
    /// (an expired lease already produced its result).
    pub fn on_finished(&mut self, result: TaskResult) -> Vec<LeaseAction> {
        match self.entries.get(&result.key) {
            Some(Entry::Running { .. }) => {
                self.entries
                    .insert(result.key.clone(), Entry::Finished(result.clone()));
                vec![LeaseAction::SendResult(result)]
            }
            _ => Vec::new(),
        }
    }

    /// `ResultAck`: forget the stored result.
    pub fn on_result_ack(&mut self, result_id: &str) {
        let Some(key) = self
            .entries
            .iter()
            .find(|(k, e)| matches!(e, Entry::Finished(_)) && k.result_id() == result_id)
            .map(|(k, _)| k.clone())
        else {
            return;
        };
        self.entries.remove(&key);
        if self.acked_set.insert(key.clone()) {
            self.acked.push_back(key);
            while self.acked.len() > ACKED_KEPT {
                if let Some(old) = self.acked.pop_front() {
                    self.acked_set.remove(&old);
                }
            }
        }
    }

    /// Local lease expiry: stop the task and report `LEASE_EXPIRED`.
    pub fn poll(&mut self, now: Duration) -> Vec<LeaseAction> {
        let expired: Vec<LeaseKey> = self
            .entries
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Running { expires } if *expires <= now))
            .map(|(k, _)| k.clone())
            .collect();
        let mut actions = Vec::new();
        for key in expired {
            let result = TaskResult {
                key: key.clone(),
                status: TaskStatus::LeaseExpired,
                summary: "lease expired before the task finished".into(),
                artifact_refs: Vec::new(),
            };
            self.entries
                .insert(key.clone(), Entry::Finished(result.clone()));
            actions.push(LeaseAction::Stop(key));
            actions.push(LeaseAction::SendResult(result));
        }
        actions
    }

    /// Drain deadline: stop every running task (results follow through
    /// `on_finished`).
    pub fn stop_running(&self) -> Vec<LeaseAction> {
        self.entries
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Running { .. }))
            .map(|(k, _)| LeaseAction::Stop(k.clone()))
            .collect()
    }

    /// Revoke: stop everything and discard unacknowledged results.
    pub fn revoke(&mut self) -> Vec<LeaseAction> {
        let actions = self.stop_running();
        self.entries.clear();
        actions
    }

    /// Unacknowledged results to resend after a reconnect.
    pub fn pending_results(&self) -> Vec<TaskResult> {
        self.entries
            .values()
            .filter_map(|e| match e {
                Entry::Finished(result) => Some(result.clone()),
                Entry::Running { .. } => None,
            })
            .collect()
    }

    /// `Hello.active_leases` / `Hello.pending_results`.
    pub fn reconciliation(&self) -> Reconciliation {
        let mut state = Reconciliation::default();
        for (key, entry) in &self.entries {
            match entry {
                Entry::Running { .. } => state.active_leases.push(key.clone()),
                Entry::Finished(_) => state.pending_results.push(key.result_id()),
            }
        }
        state
    }
}

#[cfg(test)]
#[path = "lease_tests.rs"]
mod tests;
