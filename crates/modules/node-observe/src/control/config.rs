//! Config revisions (docs/control-protocol.md §6): only newer revisions are
//! applied; an applied revision is observed for a grace window and becomes
//! last-known-good if health holds, otherwise it is rolled back. The
//! configs themselves live with the caller, keyed by revision.

use std::collections::BTreeMap;
use std::time::Duration;

/// Outcomes remembered for duplicate replies.
const OUTCOMES_KEPT: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigState {
    Applied,
    Rejected,
    RolledBack,
}

/// `ConfigStatus` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigStatus {
    pub revision: u64,
    pub state: ConfigState,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigAction {
    /// Switch to this revision's collector set at the next tick boundary.
    Apply {
        revision: u64,
    },
    /// Switch back: to a revision, or to the local (standalone) config.
    Revert {
        to: Option<u64>,
    },
    /// Persist this revision as last-known-good.
    PersistLastKnownGood {
        revision: u64,
    },
    Report(ConfigStatus),
}

#[derive(Debug, Clone)]
struct Pending {
    revision: u64,
    grace_until: Duration,
}

/// Agent-side config revision tracker.
#[derive(Debug, Clone, Default)]
pub struct ConfigTracker {
    last_known_good: Option<u64>,
    pending: Option<Pending>,
    /// Highest revision seen (applied, pending or rejected).
    seen: Option<u64>,
    /// Recent final outcomes by revision, for duplicate replies.
    outcomes: BTreeMap<u64, ConfigStatus>,
}

impl ConfigTracker {
    /// Start from the persisted last-known-good revision, if any.
    pub fn new(last_known_good: Option<u64>) -> Self {
        let mut tracker = Self {
            last_known_good,
            seen: last_known_good,
            ..Self::default()
        };
        if let Some(revision) = last_known_good {
            tracker.record(ConfigStatus {
                revision,
                state: ConfigState::Applied,
                reason: None,
            });
        }
        tracker
    }

    fn record(&mut self, status: ConfigStatus) {
        self.outcomes.insert(status.revision, status);
        while self.outcomes.len() > OUTCOMES_KEPT {
            self.outcomes.pop_first();
        }
    }

    pub fn last_known_good(&self) -> Option<u64> {
        self.last_known_good
    }

    /// The revision in effect (pending or last-known-good), for `Hello` /
    /// `Heartbeat.applied_config_revision`.
    pub fn applied_revision(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|p| p.revision)
            .or(self.last_known_good)
    }

    /// `ConfigUpdate`: `validation` is the schema check of the new config.
    pub fn on_update(
        &mut self,
        revision: u64,
        validation: Result<(), String>,
        now: Duration,
        grace: Duration,
    ) -> Vec<ConfigAction> {
        if self.seen.is_some_and(|seen| revision <= seen) {
            // Duplicate or stale: never re-applied. Answer with that
            // revision's outcome, or the current state; a revision still in
            // its grace window gets its status when the window ends.
            if self
                .pending
                .as_ref()
                .is_some_and(|p| p.revision == revision)
            {
                return Vec::new();
            }
            let known = self.outcomes.get(&revision).or_else(|| {
                let current = self.applied_revision()?;
                self.outcomes.get(&current)
            });
            return known
                .cloned()
                .map(ConfigAction::Report)
                .into_iter()
                .collect();
        }
        self.seen = Some(revision);
        if let Err(reason) = validation {
            let status = ConfigStatus {
                revision,
                state: ConfigState::Rejected,
                reason: Some(reason),
            };
            self.record(status.clone());
            return vec![ConfigAction::Report(status)];
        }
        // A newer valid revision supersedes one still in its grace window.
        self.pending = Some(Pending {
            revision,
            grace_until: now + grace,
        });
        vec![ConfigAction::Apply { revision }]
    }

    /// Grace-window evaluation: `healthy` is false when health degraded
    /// relative to the previous config.
    pub fn poll(&mut self, now: Duration, healthy: bool) -> Vec<ConfigAction> {
        let Some(pending) = self.pending.clone() else {
            return Vec::new();
        };
        if !healthy {
            self.pending = None;
            let status = ConfigStatus {
                revision: pending.revision,
                state: ConfigState::RolledBack,
                reason: Some("health degraded during the grace window".into()),
            };
            self.record(status.clone());
            return vec![
                ConfigAction::Revert {
                    to: self.last_known_good,
                },
                ConfigAction::Report(status),
            ];
        }
        if now < pending.grace_until {
            return Vec::new();
        }
        self.pending = None;
        self.last_known_good = Some(pending.revision);
        let status = ConfigStatus {
            revision: pending.revision,
            state: ConfigState::Applied,
            reason: None,
        };
        self.record(status.clone());
        vec![
            ConfigAction::PersistLastKnownGood {
                revision: pending.revision,
            },
            ConfigAction::Report(status),
        ]
    }
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
