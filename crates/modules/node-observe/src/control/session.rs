//! Session lifecycle (docs/control-protocol.md §3–5, 8–10): enrollment,
//! version negotiation, heartbeats, reconnect backoff, certificate
//! rotation, drain and revoke. Pure: time is passed in (`now` monotonic,
//! `wall` unix seconds for certificate validity).

use std::time::Duration;

/// `<major>.<minor>`; majors must match, minors are additive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion {
    pub major: u32,
    pub minor: u32,
}

/// The version this agent speaks.
pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

impl ProtocolVersion {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (major, minor) = s
            .split_once('.')
            .ok_or_else(|| format!("bad protocol version {s:?}"))?;
        Ok(Self {
            major: major.parse().map_err(|_| format!("bad major in {s:?}"))?,
            minor: minor.parse().map_err(|_| format!("bad minor in {s:?}"))?,
        })
    }

    pub fn compatible_with(self, other: Self) -> bool {
        self.major == other.major
    }
}

/// Session state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Unenrolled,
    /// Identity present, no live session (initial, or after a disconnect).
    Enrolled,
    Connected,
    /// Drain requested: no new leases; `Drained` sent once idle or at the
    /// deadline (stays draining afterwards).
    Draining {
        deadline: Duration,
    },
    /// The server speaks another major version: run standalone.
    Incompatible {
        server: ProtocolVersion,
    },
    /// Certificate expired without a successful rotation.
    Expired,
    /// Terminal: identity wiped, re-enrollment required.
    Revoked,
}

/// Side effects the caller performs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAction {
    SendHeartbeat {
        seq: u64,
    },
    /// Reconnect after this delay.
    Reconnect {
        after: Duration,
    },
    RotateCertificate,
    SendDrained,
    /// Revoke: cancel managed tasks and delete identity + key.
    WipeIdentity,
}

/// Agent-side session.
#[derive(Debug, Clone)]
pub struct Session {
    state: SessionState,
    node_id: Option<String>,
    /// Certificate validity, unix seconds.
    cert: Option<(u64, u64)>,
    heartbeat_interval: Duration,
    last_ack: Duration,
    next_heartbeat: Duration,
    seq: u64,
    reconnects: u32,
    rotation_requested: bool,
    drained_sent: bool,
}

/// Missed heartbeat intervals before the session counts as lost.
const MISSED_HEARTBEATS: u32 = 3;
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_CAP: Duration = Duration::from_secs(300);

/// Exponential reconnect delay with ±20 % jitter (`jitter` in [-1, 1]).
pub fn reconnect_delay(attempt: u32, jitter: f64) -> Duration {
    let base = BACKOFF_START
        .checked_mul(1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX))
        .unwrap_or(BACKOFF_CAP)
        .min(BACKOFF_CAP);
    base.mul_f64(1.0 + 0.2 * jitter.clamp(-1.0, 1.0))
}

/// Clock skew beyond which health reports a warning (§5); the local clock
/// is never changed.
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

/// `server_time` vs the local wall clock, both unix seconds.
pub fn clock_skew_exceeded(server_time: u64, wall: u64) -> bool {
    server_time.abs_diff(wall) > MAX_CLOCK_SKEW_SECS
}

impl Session {
    /// A fresh agent: with `identity` (node id, cert not_before/not_after)
    /// when one was persisted.
    pub fn new(identity: Option<(String, u64, u64)>) -> Self {
        let (state, node_id, cert) = match identity {
            Some((id, from, to)) => (SessionState::Enrolled, Some(id), Some((from, to))),
            None => (SessionState::Unenrolled, None, None),
        };
        Self {
            state,
            node_id,
            cert,
            heartbeat_interval: Duration::from_secs(30),
            last_ack: Duration::ZERO,
            next_heartbeat: Duration::ZERO,
            seq: 0,
            reconnects: 0,
            rotation_requested: false,
            drained_sent: false,
        }
    }

    pub fn state(&self) -> &SessionState {
        &self.state
    }

    pub fn node_id(&self) -> Option<&str> {
        self.node_id.as_deref()
    }

    /// New leases may be accepted only while connected and not draining.
    pub fn accepts_leases(&self) -> bool {
        self.state == SessionState::Connected
    }

    pub fn on_enrolled(&mut self, node_id: String, not_before: u64, not_after: u64) {
        if self.state == SessionState::Revoked || self.state == SessionState::Unenrolled {
            self.node_id = Some(node_id);
            self.cert = Some((not_before, not_after));
            self.state = SessionState::Enrolled;
        }
    }

    pub fn on_welcome(
        &mut self,
        server: ProtocolVersion,
        heartbeat_interval: Duration,
        now: Duration,
    ) {
        if !matches!(self.state, SessionState::Enrolled) {
            return;
        }
        if !PROTOCOL_VERSION.compatible_with(server) {
            self.state = SessionState::Incompatible { server };
            return;
        }
        self.heartbeat_interval = heartbeat_interval.max(Duration::from_secs(1));
        self.state = SessionState::Connected;
        self.last_ack = now;
        self.next_heartbeat = now;
        self.reconnects = 0;
    }

    pub fn on_heartbeat_ack(&mut self, now: Duration) {
        if matches!(
            self.state,
            SessionState::Connected | SessionState::Draining { .. }
        ) {
            self.last_ack = now;
        }
    }

    /// The stream broke (or the server closed it): back to `Enrolled` and
    /// reconnect with backoff.
    pub fn on_disconnect(&mut self, jitter: f64) -> Option<SessionAction> {
        if !matches!(
            self.state,
            SessionState::Connected | SessionState::Draining { .. } | SessionState::Enrolled
        ) {
            return None;
        }
        self.state = SessionState::Enrolled;
        let after = reconnect_delay(self.reconnects, jitter);
        self.reconnects = self.reconnects.saturating_add(1);
        Some(SessionAction::Reconnect { after })
    }

    pub fn on_rotated(&mut self, not_before: u64, not_after: u64) {
        self.cert = Some((not_before, not_after));
        self.rotation_requested = false;
        if self.state == SessionState::Expired {
            self.state = SessionState::Enrolled;
        }
    }

    pub fn on_drain(&mut self, deadline: Duration) {
        if self.state == SessionState::Connected {
            self.state = SessionState::Draining { deadline };
            self.drained_sent = false;
        }
    }

    /// Terminal from any state.
    pub fn on_revoke(&mut self) -> SessionAction {
        self.state = SessionState::Revoked;
        self.node_id = None;
        self.cert = None;
        SessionAction::WipeIdentity
    }

    /// Timers: heartbeats, lost sessions, rotation and expiry, drain
    /// completion (`tasks_idle`: no managed task running).
    pub fn poll(
        &mut self,
        now: Duration,
        wall: u64,
        tasks_idle: bool,
        jitter: f64,
    ) -> Vec<SessionAction> {
        let mut actions = Vec::new();
        if matches!(self.state, SessionState::Revoked | SessionState::Unenrolled) {
            return actions;
        }
        if let Some((from, to)) = self.cert {
            if wall >= to {
                self.state = SessionState::Expired;
                return actions;
            }
            let lifetime = to.saturating_sub(from);
            if !self.rotation_requested && to - wall < lifetime / 3 {
                self.rotation_requested = true;
                actions.push(SessionAction::RotateCertificate);
            }
        }
        if let SessionState::Draining { deadline } = self.state
            && !self.drained_sent
            && (tasks_idle || now >= deadline)
        {
            self.drained_sent = true;
            actions.push(SessionAction::SendDrained);
        }
        if matches!(
            self.state,
            SessionState::Connected | SessionState::Draining { .. }
        ) {
            if now.saturating_sub(self.last_ack) >= self.heartbeat_interval * MISSED_HEARTBEATS {
                actions.extend(self.on_disconnect(jitter));
                return actions;
            }
            if now >= self.next_heartbeat {
                self.seq += 1;
                self.next_heartbeat = now + self.heartbeat_interval;
                actions.push(SessionAction::SendHeartbeat { seq: self.seq });
            }
        }
        actions
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
