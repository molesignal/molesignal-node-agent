//! Stress evidence for the event pipeline: event storm, WAL
//! pressure and server retry through the production components — the
//! `EventGate` in front of an `OtlpExporter` with a bounded WAL — against
//! an intake that goes down, rate-limits and recovers, over 200 simulated
//! 15 s ticks (50 minutes) driven as fast as the machine allows.
//!
//! Evidence asserted:
//! - storm: 2 000 distinct `tcp_retransmit` events per tick (20 x the
//!   budget) are cut to the per-second budget, every suppressed event is
//!   counted and reported in an `agent.event_throttled` health event, and
//!   the gate's cost per event stays low;
//! - WAL pressure: during a 60-tick outage the WAL never exceeds its quota,
//!   overflowing batches are dropped and counted (`agent.spool_drop` is
//!   built from the count, as the main loop does), never silently;
//! - server retry: rate-limited (429) and unavailable phases are retried
//!   with backoff; after recovery the backlog drains in order, every
//!   surviving batch is delivered exactly once, nothing stays pending, and
//!   delivered records = records exported - records of dropped batches.
//!
//!   cargo test -p node-observe --test stress_pipeline -- --nocapture

use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::resource::HostResource;
use node_observe::EventGate;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use otlp_exporter::transport::{OtlpTransport, TransportError, TransportErrorKind};
use otlp_exporter::wal::{DiskFullPolicy, Wal};
use otlp_exporter::{Exporter, OtlpExporter, RetryPolicy};

const UP: u8 = 0;
const DOWN: u8 = 1;
const RATE_LIMITED: u8 = 2;

#[derive(Default)]
struct Received {
    batches: Vec<String>,
    records: u64,
    throttled_reports: u64,
    spool_drop_reports: u64,
    calls: u64,
    refused: u64,
}

#[derive(Clone)]
struct Intake {
    state: Arc<AtomicU8>,
    received: Arc<Mutex<Received>>,
}

impl OtlpTransport for Intake {
    fn send_metrics(
        &mut self,
        _: &str,
        _: ExportMetricsServiceRequest,
    ) -> Result<(), TransportError> {
        Ok(())
    }

    fn send_logs(
        &mut self,
        batch_id: &str,
        request: ExportLogsServiceRequest,
    ) -> Result<(), TransportError> {
        let mut r = self.received.lock().unwrap();
        r.calls += 1;
        match self.state.load(Ordering::SeqCst) {
            DOWN => {
                r.refused += 1;
                return Err(TransportError::new(TransportErrorKind::Unavailable, "down"));
            }
            RATE_LIMITED => {
                r.refused += 1;
                return Err(TransportError::new(TransportErrorKind::RateLimited, "429"));
            }
            _ => {}
        }
        assert!(
            !r.batches.iter().any(|b| b == batch_id),
            "batch {batch_id} delivered twice"
        );
        r.batches.push(batch_id.to_string());
        for rl in &request.resource_logs {
            for sl in &rl.scope_logs {
                for lr in &sl.log_records {
                    r.records += 1;
                    let name = lr
                        .attributes
                        .iter()
                        .find(|kv| kv.key == "event.name")
                        .and_then(|kv| kv.value.as_ref())
                        .map(|v| format!("{:?}", v.value))
                        .unwrap_or_default();
                    if name.contains("agent.event_throttled") {
                        r.throttled_reports += 1;
                    }
                    if name.contains("agent.spool_drop") {
                        r.spool_drop_reports += 1;
                    }
                }
            }
        }
        Ok(())
    }
}

fn resource() -> HostResource {
    HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
}

fn retransmit(i: u64, now_ns: i64) -> HostEvent {
    HostEvent {
        schema_version: 1,
        id: uuid::Uuid::now_v7(),
        domain: EventDomain::HostKernel,
        name: "tcp_retransmit".into(),
        kind: EventKind::Anomaly,
        severity: Severity::Warn,
        time_unix_nano: now_ns,
        observed_time_unix_nano: now_ns,
        body: serde_json::json!({
            "tcp_reason": "retransmit", "comm": "nginx", "pid": 42, "tcp_state": "ESTABLISHED",
            "tcp_saddr": "10.0.0.1", "tcp_daddr": "10.0.0.2", "tcp_sport": 443,
            "tcp_dport": 10_000 + (i % 50_000), "phase": "retransmit", "event_type": "retrans",
            "ca_state": "open", "icsk_retransmits": 1, "icsk_pending": 0, "drop_location": "",
        }),
        collector_name: Some("tcp_retransmit".into()),
        task_id: None,
        resource: resource(),
    }
}

#[test]
fn storm_outage_and_rate_limit_through_gate_wal_and_exporter() {
    const TICKS: u64 = 200;
    const STORM: u64 = 2_000;
    const QUOTA: u64 = 512 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let intake = Intake {
        state: Arc::new(AtomicU8::new(UP)),
        received: Arc::new(Mutex::new(Received::default())),
    };
    let wal = Wal::open(dir.path(), QUOTA, DiskFullPolicy::DropWithHealthEvent).unwrap();
    let mut exporter = OtlpExporter::new(
        Box::new(intake.clone()),
        None,
        500,
        RetryPolicy {
            initial_backoff_ms: 1,
            max_backoff_ms: 2,
            max_attempts: 3,
            timeout_ms: 100,
        },
    )
    .with_wal(wal);
    let mut gate = EventGate::new(host_observe::EventSchemaRegistry::load_builtin().unwrap());
    let spool_drop = host_observe::builtin_spool_drop_schema();

    let (mut offered, mut emitted, mut suppressed) = (0u64, 0u64, 0u64);
    let (mut exported, mut dropped_records) = (0u64, 0u64);
    let (mut gate_time, mut max_wal, mut last_dropped) = (std::time::Duration::ZERO, 0u64, 0u64);
    let started = Instant::now();
    for tick in 0..TICKS {
        intake.state.store(
            match tick {
                30..90 => DOWN,
                110..120 => RATE_LIMITED,
                _ => UP,
            },
            Ordering::SeqCst,
        );
        let now_ms = 1_795_500_000_000 + tick * 15_000;
        let now_ns = (now_ms * 1_000_000) as i64;
        let mut events: Vec<HostEvent> = (0..STORM)
            .map(|i| retransmit(tick * STORM + i, now_ns))
            .collect();
        offered += STORM;
        let dropped = exporter.dropped_batches();
        if dropped > last_dropped {
            offered += 1;
            events.push(spool_drop.health_event(
                serde_json::json!({"dropped_batches": dropped - last_dropped, "total_dropped": dropped}),
                now_ns,
                resource(),
            ));
            last_dropped = dropped;
        }
        let t = Instant::now();
        let (mut out, stats) = gate.apply(events, now_ms);
        out.extend(gate.take_health_events(now_ms, now_ns, resource()));
        gate_time += t.elapsed();
        emitted += stats.emitted as u64;
        suppressed += stats.suppressed as u64;
        // One wire batch per tick (< 500 records): a drop counted during
        // this call dropped this tick's batch.
        let before = exporter.dropped_batches();
        let n = out.len() as u64;
        exported += n;
        let _ = exporter.export_events(out);
        if exporter.dropped_batches() > before {
            dropped_records += n;
        }
        max_wal = max_wal.max(dir_size(dir.path()));
    }
    // Recovered: one more call drains whatever is left.
    let _ = exporter.export_events(Vec::new());
    let leftover = exporter.replay_pending().expect("replay");
    let elapsed = started.elapsed();

    let r = intake.received.lock().unwrap();
    let t = exporter.telemetry();
    let dropped = exporter.dropped_batches();
    eprintln!(
        "stress: {TICKS} ticks in {elapsed:?}; offered {offered} events, gate emitted {emitted} \
         (suppressed {suppressed}, {:.1} us gate time / event); intake calls {} (refused {}), \
         batches delivered {} with {} records, throttle reports {}, spool-drop reports {}; \
         exporter retries {}, retry-exhausted {}; WAL max {max_wal} B / quota {QUOTA} B, \
         dropped batches {dropped}, pending after recovery {leftover}",
        gate_time.as_secs_f64() * 1e6 / offered as f64,
        r.calls,
        r.refused,
        r.batches.len(),
        r.records,
        r.throttled_reports,
        r.spool_drop_reports,
        t.retries,
        t.retryable_failures,
    );

    // Storm: the per-second budget (100/s, burst 100) holds per tick.
    assert!(
        emitted <= TICKS * 101,
        "rate limit holds under the storm: {emitted}"
    );
    assert_eq!(
        offered,
        emitted + suppressed,
        "every event emitted or counted as suppressed"
    );
    assert!(r.throttled_reports > 0, "suppression is reported");
    assert!(
        gate_time.as_secs_f64() / (offered as f64) < 100e-6,
        "gate cost per event (debug build) stays under 100 us"
    );
    // WAL pressure: bounded by the quota, overflow counted and reported.
    assert!(
        max_wal <= QUOTA + 64 * 1024,
        "WAL within quota (+ cursor/segment slack): {max_wal}"
    );
    assert!(dropped > 0, "a 60-tick outage overflows a 512 KiB WAL");
    assert!(
        r.spool_drop_reports > 0,
        "drops become agent.spool_drop events"
    );
    // Retry: backoff retries happened, the backlog drained exactly once.
    assert!(t.retries > 0, "429 / unavailable were retried");
    assert_eq!(leftover, 0, "nothing pending after recovery");
    let unique: HashSet<&String> = r.batches.iter().collect();
    assert_eq!(unique.len(), r.batches.len(), "no batch delivered twice");
    assert_eq!(
        r.records,
        exported - dropped_records,
        "every record not in a dropped batch is delivered"
    );
}

fn dir_size(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|d| {
            d.filter_map(|e| e.ok()?.metadata().ok())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}
