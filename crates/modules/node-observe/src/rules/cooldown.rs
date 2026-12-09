//! Per-key trigger cooldown on a monotonic clock, persisted across
//! restarts.
//!
//! In-process, a key is ready again `interval` after its last trigger
//! (boundary inclusive). Kept in memory only, an agent restart would re-arm
//! every trigger at once; so the state is saved as wall-clock *cooldown end* times and restored as remaining
//! durations, clock-safely: an end already passed is dropped, and a
//! remaining time longer than the interval (the wall clock moved back, or
//! the interval was shortened) is clamped to one interval — a restart can
//! neither cause a trigger storm nor block a key forever.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Cooldown state for one rule.
#[derive(Debug, Clone)]
pub struct Cooldown {
    interval: Duration,
    /// key -> monotonic time from which the key may trigger again.
    until: HashMap<String, Duration>,
}

fn unix_ms(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i128,
        Err(e) => -(e.duration().as_millis() as i128),
    }
}

impl Cooldown {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            until: HashMap::new(),
        }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Whether `key` may trigger at monotonic time `now`.
    pub fn ready(&self, key: &str, now: Duration) -> bool {
        self.until.get(key).is_none_or(|until| now >= *until)
    }

    /// Time left before `key` may trigger again.
    pub fn remaining(&self, key: &str, now: Duration) -> Duration {
        self.until
            .get(key)
            .map(|until| until.saturating_sub(now))
            .unwrap_or_default()
    }

    /// Record a trigger of `key` at monotonic time `now`.
    pub fn trigger(&mut self, key: &str, now: Duration) {
        self.until.insert(key.to_string(), now + self.interval);
    }

    /// Drop keys that no longer exist (container gone).
    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.until.retain(|key, _| keep(key));
    }

    /// Persistable form: key -> cooldown end (unix ms), active keys only.
    pub fn snapshot(&self, now: Duration, wall: SystemTime) -> HashMap<String, i128> {
        let wall_ms = unix_ms(wall);
        self.until
            .iter()
            .filter(|(_, until)| **until > now)
            .map(|(key, until)| (key.clone(), wall_ms + (*until - now).as_millis() as i128))
            .collect()
    }

    /// Rebuild from a snapshot (see the module docs for clock safety).
    pub fn restore(
        interval: Duration,
        snapshot: &HashMap<String, i128>,
        now: Duration,
        wall: SystemTime,
    ) -> Self {
        let wall_ms = unix_ms(wall);
        let cap = interval.as_millis() as i128;
        let until = snapshot
            .iter()
            .filter_map(|(key, end_ms)| {
                let remaining = end_ms - wall_ms;
                (remaining > 0).then(|| {
                    let remaining = Duration::from_millis(remaining.min(cap) as u64);
                    (key.clone(), now + remaining)
                })
            })
            .collect();
        Self { interval, until }
    }

    /// Save atomically (write + rename).
    pub fn save(&self, path: &Path, now: Duration, wall: SystemTime) -> std::io::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "cooldown_until_unix_ms": self.snapshot(now, wall),
        }))
        .map_err(std::io::Error::other)?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(tmp, path)
    }

    /// Load a saved state; a missing file is an empty state, a corrupt one
    /// an error (the caller starts empty and reports it).
    pub fn load(
        path: &Path,
        interval: Duration,
        now: Duration,
        wall: SystemTime,
    ) -> Result<Self, String> {
        let body = match std::fs::read(path) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new(interval)),
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        let value: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| format!("parse {}: {e}", path.display()))?;
        let entries = value["cooldown_until_unix_ms"]
            .as_object()
            .ok_or_else(|| format!("{}: missing cooldown_until_unix_ms", path.display()))?;
        let snapshot = entries
            .iter()
            .filter_map(|(key, v)| v.as_i64().map(|ms| (key.clone(), i128::from(ms))))
            .collect();
        Ok(Self::restore(interval, &snapshot, now, wall))
    }
}

#[cfg(test)]
#[path = "cooldown_tests.rs"]
mod tests;
