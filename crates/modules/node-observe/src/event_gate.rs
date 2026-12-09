//! Event gate: the single choke point every collected event passes
//! through before the WAL/exporter.
//!
//! Responsibilities, all bounded under an event storm:
//! - **Schema validation**: unregistered names, domain/kind drift, oversized
//!   or too-nested bodies and missing required fields are rejected whole and
//!   counted — never a partial success.
//! - **Rate limiting** (`rate_limit_per_second`): token bucket per event
//!   name, refill `rate` tokens per second, burst capacity `rate` (one
//!   second of quota), i.e. interval = 1 s, burst = rate.
//! - **Backoff suppression** (`backoff`): exponential — the
//!   window after the nth *emitted* event is `initial * 2^n` capped at `max`;
//!   the exponent resets after `last window + decay` of idle time.
//! - **Dedup/coalesce**: identical (name, body) events within the coalesce
//!   window collapse into one event carrying an `occurrences` count, keeping
//!   WAL bytes bounded when a kernel tracer reports the same anomaly in a
//!   tight loop.
//! - **Lost-sample reporting**: BPF perf-buffer loss surfaced by the oom
//!   probe (and future probes) becomes one `agent.bpf_lost_samples` health
//!   event per tick with the per-collector counters.
//!
//! Every suppressed event is counted per name; a tick that suppressed
//! anything emits one `agent.event_throttled` health event, so throttling is
//! always observable in `host-events`.

use std::collections::BTreeMap;

use host_observe::event::{HostEvent, Severity};
use host_observe::event_schema::{BackoffPolicy, EventSchemaRegistry};
use host_observe::resource::HostResource;

/// Default coalesce window for identical (name, body) events.
pub const DEFAULT_COALESCE_MS: u64 = 1_000;

/// Per-event-name runtime state (one instance per registered schema with a
/// rate limit, backoff policy or dedup).
#[derive(Debug, Clone)]
struct NameState {
    /// Token-bucket tokens (float to allow smooth refill).
    tokens: f64,
    /// Last refill instant (monotonic ms).
    last_refill_ms: u64,
    /// Backoff exponent n (number of consecutive emitted events - 1).
    backoff_n: u64,
    /// Last backoff window (ms) — used for decay detection.
    last_window_ms: u64,
    /// Last emitted/emitted-now instant for decay and coalesce windows.
    last_event_ms: u64,
    /// Coalescing state: (body json, count, window start).
    coalesce: Option<(String, u64, u64)>,
}

impl NameState {
    fn new(now_ms: u64, burst: f64) -> Self {
        Self {
            tokens: burst,
            last_refill_ms: now_ms,
            backoff_n: 0,
            last_window_ms: 0,
            last_event_ms: 0,
            coalesce: None,
        }
    }
}

/// Decision for one incoming event.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// Emit as-is.
    Emit,
    /// Coalesce into a pending identical event (delayed emission).
    Coalesce,
    /// Drop with reason (rate limited / backoff window).
    Suppress(&'static str),
}

/// Per-tick gate outcome for self-monitoring.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GateTickStats {
    /// Events emitted (including coalesced releases).
    pub emitted: usize,
    /// Events rejected by schema validation.
    pub rejected: usize,
    /// Events dropped by rate limit or backoff.
    pub suppressed: usize,
    /// Events folded into an identical pending event.
    pub coalesced: usize,
}

/// The event gate. Owns per-name runtime state and the health-event factory.
pub struct EventGate {
    schemas: EventSchemaRegistry,
    states: BTreeMap<String, NameState>,
    /// Coalesce window (identical name+body within this window collapse).
    coalesce_ms: u64,
    /// Suppression counters per event name (monotonic, for self-telemetry).
    suppressed_total: BTreeMap<String, u64>,
    rejected_total: BTreeMap<String, u64>,
    /// True when at least one event was suppressed since the last
    /// `take_health_events` (drives `agent.event_throttled`).
    throttled_this_cycle: BTreeMap<String, u64>,
}

impl std::fmt::Debug for EventGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventGate")
            .field("schemas", &self.schemas.schema_version)
            .field("names", &self.states.len())
            .finish()
    }
}

impl EventGate {
    /// Build a gate from the built-in schema registry with default policies.
    pub fn new(schemas: EventSchemaRegistry) -> Self {
        Self {
            schemas,
            states: BTreeMap::new(),
            coalesce_ms: DEFAULT_COALESCE_MS,
            suppressed_total: BTreeMap::new(),
            rejected_total: BTreeMap::new(),
            throttled_this_cycle: BTreeMap::new(),
        }
    }

    /// Override the coalesce window (tests).
    pub fn with_coalesce_ms(mut self, ms: u64) -> Self {
        self.coalesce_ms = ms;
        self
    }

    /// Run one event batch through the gate. Events are consumed and the
    /// surviving list (plus coalesce releases) is returned in order.
    pub fn apply(
        &mut self,
        events: Vec<HostEvent>,
        now_ms: u64,
    ) -> (Vec<HostEvent>, GateTickStats) {
        let mut out = Vec::with_capacity(events.len());
        let mut stats = GateTickStats::default();

        for event in events {
            match self.schemas.validate_event(&event) {
                Ok(()) => {}
                Err(_) => {
                    stats.rejected += 1;
                    *self.rejected_total.entry(event.name.clone()).or_default() += 1;
                    continue;
                }
            }
            match self.decide(&event, now_ms) {
                Decision::Emit => {
                    stats.emitted += 1;
                    out.push(event);
                }
                Decision::Coalesce => {
                    stats.coalesced += 1;
                }
                Decision::Suppress(reason) => {
                    stats.suppressed += 1;
                    *self.suppressed_total.entry(event.name.clone()).or_default() += 1;
                    *self
                        .throttled_this_cycle
                        .entry(event.name.clone())
                        .or_default() += 1;
                    let _ = reason;
                }
            }
        }
        (out, stats)
    }

    /// Rate limit + backoff + coalesce decision for one schema-valid event.
    fn decide(&mut self, event: &HostEvent, now_ms: u64) -> Decision {
        let schema = match self.schemas.get(&event.name) {
            Some(schema) => schema,
            None => return Decision::Emit, // validated above
        };
        let burst = schema.rate_limit_per_second.unwrap_or(0) as f64;
        let state = self
            .states
            .entry(event.name.clone())
            .or_insert_with(|| NameState::new(now_ms, burst));

        // --- coalesce: identical (name, body) within the window ---
        let body_json = serde_json::to_string(&event.body).unwrap_or_default();
        if let Some((pending_body, count, window_start)) = &mut state.coalesce {
            if *pending_body == body_json && now_ms.saturating_sub(*window_start) < self.coalesce_ms
            {
                *count += 1;
                return Decision::Coalesce;
            }
            // Window expired or body changed: the pending event is stale.
            state.coalesce = None;
        }

        // --- token bucket rate limit ---
        if let Some(rate) = schema.rate_limit_per_second.filter(|r| *r > 0) {
            let elapsed = now_ms.saturating_sub(state.last_refill_ms);
            state.tokens = (state.tokens + elapsed as f64 * rate as f64 / 1_000.0).min(rate as f64);
            state.last_refill_ms = now_ms;
            if state.tokens < 1.0 {
                return Decision::Suppress("rate_limited");
            }
            state.tokens -= 1.0;
        }

        // --- backoff suppression window ---
        if let Some(policy) = schema.backoff {
            // Decay: idle longer than last window + decay resets the exponent.
            if state.backoff_n > 0
                && now_ms.saturating_sub(state.last_event_ms)
                    > state.last_window_ms.saturating_add(policy.decay_ms)
            {
                state.backoff_n = 0;
            }
            if state.backoff_n > 0 {
                let since = now_ms.saturating_sub(state.last_event_ms);
                if since < state.last_window_ms {
                    return Decision::Suppress("backoff");
                }
            }
            // Emitting: advance the exponent and open a new window.
            let window = backoff_window(policy, state.backoff_n);
            state.backoff_n = state.backoff_n.saturating_add(1);
            state.last_window_ms = window;
            state.last_event_ms = now_ms;
        }

        // --- emit, opening a coalesce window for identical followers ---
        state.coalesce = Some((body_json, 1, now_ms));
        Decision::Emit
    }

    /// Release every coalesce window that expired by `now_ms` and fold the
    /// counts into a final event per name. Called with the resource context
    /// before export; pending-but-still-fresh windows stay pending (their
    /// count will land on the next release).
    fn release_coalesced(&mut self, now_ms: u64) -> Vec<HostEvent> {
        let mut released = Vec::new();
        for (name, state) in &mut self.states {
            let Some((body, count, window_start)) = state.coalesce.take() else {
                continue;
            };
            if now_ms.saturating_sub(window_start) < self.coalesce_ms {
                // Still fresh: restore for a later release.
                state.coalesce = Some((body, count, window_start));
                continue;
            }
            if count <= 1 {
                continue; // single event already emitted as-is
            }
            released.push((name.clone(), body, count));
        }
        released
            .into_iter()
            .filter_map(|(name, body, count)| self.coalesced_event(&name, &body, count))
            .collect()
    }

    /// Rebuild a coalesced summary event: same name/body plus an
    /// `occurrences` count. Schema-valid by construction (the field is
    /// additive; required fields stay).
    fn coalesced_event(&self, name: &str, body_json: &str, count: u64) -> Option<HostEvent> {
        let schema = self.schemas.get(name)?;
        let mut body: serde_json::Value = serde_json::from_str(body_json).ok()?;
        if let Some(map) = body.as_object_mut() {
            map.insert("occurrences".into(), serde_json::json!(count));
        }
        let now = 0;
        Some(HostEvent {
            schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
            id: uuid::Uuid::now_v7(),
            domain: schema.domain,
            name: name.to_string(),
            kind: schema.kind,
            severity: schema.severity,
            time_unix_nano: now,
            observed_time_unix_nano: now,
            body,
            collector_name: Some(name.to_string()),
            task_id: None,
            resource: HostResource::host_only("", "", "", "", "", ""),
        })
    }

    /// Drain health events generated since the last call:
    /// - `agent.event_throttled` when any event was suppressed;
    /// - coalesce releases (folded into surviving lists by the run loop).
    ///
    /// Health events bypass the gate's rate limiting by design: the
    /// reporting channel must never be starved by the storm it reports.
    pub fn take_health_events(
        &mut self,
        now_ms: u64,
        time_unix_nano: i64,
        resource: HostResource,
    ) -> Vec<HostEvent> {
        let mut events = self.release_coalesced(now_ms);
        let throttled = std::mem::take(&mut self.throttled_this_cycle);
        if !throttled.is_empty()
            && let Some(event) = self.health_event(
                "agent.event_throttled",
                serde_json::json!({ "throttled": throttled }),
                time_unix_nano,
                resource.clone(),
            )
        {
            events.push(event);
        }
        events
    }

    /// Build a health event from the registry schema (bypasses rate limits;
    /// the caller supplies final timestamps and resource).
    fn health_event(
        &self,
        name: &str,
        body: serde_json::Value,
        time_unix_nano: i64,
        resource: HostResource,
    ) -> Option<HostEvent> {
        let schema = self.schemas.get(name)?;
        // Health events keep their agent-level severity (Warn) but the
        // registry default is authoritative.
        let _ = Severity::Warn;
        Some(schema.health_event(body, time_unix_nano, resource))
    }

    /// Monotonic suppression counters (self-telemetry).
    pub fn suppressed_total(&self, name: &str) -> u64 {
        self.suppressed_total.get(name).copied().unwrap_or(0)
    }

    /// Monotonic rejection counters (self-telemetry).
    pub fn rejected_total(&self, name: &str) -> u64 {
        self.rejected_total.get(name).copied().unwrap_or(0)
    }
}

/// Backoff window after the nth consecutive emitted event:
/// `initial * 2^n` saturating at `max_ms`.
fn backoff_window(policy: BackoffPolicy, n: u64) -> u64 {
    let exp = n.min(62) as u32;
    let factor = 1u64.checked_shl(exp).unwrap_or(1 << 62);
    policy.initial_ms.saturating_mul(factor).min(policy.max_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::event::{EventDomain, EventKind};
    use host_observe::event_schema::EventSchemaRegistry;
    use serde_json::json;
    use uuid::Uuid;

    fn resource() -> HostResource {
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
    }

    fn oom_event() -> HostEvent {
        HostEvent {
            schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
            id: Uuid::now_v7(),
            domain: EventDomain::HostKernel,
            name: "oom".into(),
            kind: EventKind::Anomaly,
            severity: Severity::Error,
            time_unix_nano: 1_000,
            observed_time_unix_nano: 1_100,
            body: json!({
                "trigger": {
                    "memory_cgroup_css_addr": "0x0000000000000001",
                    "pid": 1,
                    "comm": "sh",
                },
                "victim": {
                    "memory_cgroup_css_addr": "0x0000000000000002",
                    "pid": 2,
                    "comm": "java",
                },
                "mem_limit_pages": 256,
                "mem_usage_pages": 300,
            }),
            collector_name: Some("oom".into()),
            task_id: None,
            resource: resource(),
        }
    }

    fn registry_with(schemas: Vec<host_observe::event_schema::EventSchema>) -> EventSchemaRegistry {
        EventSchemaRegistry::from_schemas(schemas).expect("valid registry")
    }

    #[test]
    fn schema_valid_events_pass_through_unchanged() {
        let mut gate = EventGate::new(EventSchemaRegistry::load_builtin().unwrap());
        let (out, stats) = gate.apply(vec![oom_event()], 1_000);
        assert_eq!(
            stats,
            GateTickStats {
                emitted: 1,
                rejected: 0,
                suppressed: 0,
                coalesced: 0
            }
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "oom");
    }

    #[test]
    fn schema_invalid_events_rejected_and_counted() {
        let mut gate = EventGate::new(EventSchemaRegistry::load_builtin().unwrap());
        let mut bad = oom_event();
        bad.body.as_object_mut().unwrap().remove("victim");
        let (out, stats) = gate.apply(vec![bad], 1_000);
        assert_eq!(stats.rejected, 1);
        assert!(out.is_empty());
        assert_eq!(gate.rejected_total("oom"), 1);
    }

    #[test]
    fn rate_limit_token_bucket_admits_burst_then_drops() {
        // dropwatch: 100/s in the builtin registry.
        let mut gate = EventGate::new(EventSchemaRegistry::load_builtin().unwrap());
        let mk = |i: u64| {
            let mut e = HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "dropwatch".into(),
                kind: EventKind::Anomaly,
                severity: Severity::Warn,
                time_unix_nano: 1_000 + i as i64,
                observed_time_unix_nano: 1_000 + i as i64,
                body: json!({
                    "location": format!("kfree_skb+{i}"),
                    "drop_source": "software",
                    "drop_reason": "test",
                    "comm": "t",
                    "pid": i,
                    "netdev_name": "eth0",
                    "packet_len": 64,
                    "stack": "",
                }),
                collector_name: Some("dropwatch".into()),
                task_id: None,
                resource: resource(),
            };
            e.time_unix_nano = 1_000 + (i * 10) as i64;
            e
        };
        // Burst of 101 distinct-body events in one tick: 100 admitted
        // (distinct bodies never coalesce), 1 suppressed.
        let events: Vec<_> = (0..101).map(mk).collect();
        let (out, stats) = gate.apply(events, 1_000);
        assert_eq!(stats.emitted, 100, "burst = one second of quota");
        assert_eq!(stats.suppressed, 1);
        assert_eq!(out.len(), 100);

        // Next second: tokens refilled.
        let (refilled, _) = gate.apply(vec![mk(1_000)], 2_000);
        assert_eq!(refilled.len(), 1);

        // Health event reports the suppression.
        let health = gate.take_health_events(2_000, 2_000_000_000, resource());
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].name, "agent.event_throttled");
        assert_eq!(health[0].body["throttled"]["dropwatch"], 1);
    }

    #[test]
    fn backoff_window_doubles_and_saturates() {
        let policy = BackoffPolicy {
            initial_ms: 100,
            max_ms: 400,
            decay_ms: 1_000,
        };
        assert_eq!(backoff_window(policy, 0), 100);
        assert_eq!(backoff_window(policy, 1), 200);
        assert_eq!(backoff_window(policy, 2), 400);
        assert_eq!(backoff_window(policy, 3), 400, "saturates at max");
        assert_eq!(backoff_window(policy, 40), 400, "no overflow");
    }

    #[test]
    fn backoff_suppresses_then_decays() {
        let schema = host_observe::event_schema::EventSchema {
            name: "hungtask".into(),
            domain: EventDomain::HostKernel,
            kind: EventKind::Anomaly,
            severity: Severity::Error,
            required_body_fields: vec!["pid".into()],
            body_max_bytes: None,
            body_max_depth: None,
            rate_limit_per_second: None,
            backoff: Some(BackoffPolicy {
                initial_ms: 100,
                max_ms: 400,
                decay_ms: 1_000,
            }),
        };
        let mut gate = EventGate::new(registry_with(vec![schema]));

        let mk = |pid: u64| {
            let mut e = oom_event();
            e.name = "hungtask".into();
            e.body = json!({"pid": pid});
            e
        };

        // First emits; identical bodies coalesce, so vary pid.
        let (_, s0) = gate.apply(vec![mk(1)], 1_000);
        assert_eq!(s0.emitted, 1);
        // Inside the 100ms window: suppressed.
        let (_, s1) = gate.apply(vec![mk(2)], 1_050);
        assert_eq!(s1.suppressed, 1);
        // After the window: second event emits, opening a 200ms window.
        let (_, s2) = gate.apply(vec![mk(3)], 1_200);
        assert_eq!(s2.emitted, 1);
        // Inside the doubled window: suppressed.
        let (_, s3) = gate.apply(vec![mk(4)], 1_300);
        assert_eq!(s3.suppressed, 1);
        // Idle past window + decay (200ms window ends at 1_400; decay 1_000
        // => reset after 2_400): exponent resets to 0.
        let (_, s4) = gate.apply(vec![mk(5)], 3_000);
        assert_eq!(s4.emitted, 1);
        let (_, s5) = gate.apply(vec![mk(6)], 3_050);
        assert_eq!(s5.suppressed, 1, "back to the initial 100ms window");
    }

    #[test]
    fn identical_events_coalesce_within_window() {
        let mut gate =
            EventGate::new(EventSchemaRegistry::load_builtin().unwrap()).with_coalesce_ms(1_000);
        let e1 = oom_event();
        let e2 = oom_event();
        let e3 = oom_event();

        // First emits, second and third fold into the pending window.
        let (out, s1) = gate.apply(vec![e1], 1_000);
        assert_eq!(s1.emitted, 1);
        let (out2, s2) = gate.apply(vec![e2, e3], 1_500);
        assert_eq!(s2.coalesced, 2);
        assert!(out2.is_empty());
        assert_eq!(out.len(), 1);

        // Window expired at 2_000: release folds occurrences into one event.
        let released = gate.take_health_events(2_500, 2_500_000_000, resource());
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].body["occurrences"], 3);
        assert_eq!(released[0].name, "oom");
    }

    #[test]
    fn distinct_bodies_do_not_coalesce() {
        let mut gate =
            EventGate::new(EventSchemaRegistry::load_builtin().unwrap()).with_coalesce_ms(1_000);
        let mut a = oom_event();
        a.body["victim_pid"] = json!(42);
        let mut b = oom_event();
        b.body["victim_pid"] = json!(43);
        let (out, stats) = gate.apply(vec![a, b], 1_000);
        assert_eq!(stats.emitted, 2);
        assert_eq!(stats.coalesced, 0);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn lost_samples_reported_by_collector_schema_path() {
        // The oom collector drives the loss health event itself via
        // `builtin_lost_samples_schema`; the gate only needs the schema to
        // exist and carry no rate limit (never starved).
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let schema = registry.get("agent.bpf_lost_samples").expect("schema");
        assert!(schema.rate_limit_per_second.is_none());
        assert!(schema.backoff.is_none());
        assert_eq!(schema.domain, EventDomain::HostTool);
        assert_eq!(schema.severity, Severity::Warn);
    }

    #[test]
    fn health_events_are_not_rate_limited() {
        // agent.* schemas carry no rate limit/backoff, and health events are
        // built via the schema path — verify the builtin registry policy.
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        for name in [
            "agent.spool_drop",
            "agent.event_throttled",
            "agent.bpf_lost_samples",
        ] {
            let schema = registry.get(name).expect(name);
            assert!(schema.rate_limit_per_second.is_none());
            assert!(schema.backoff.is_none());
        }
    }
}
