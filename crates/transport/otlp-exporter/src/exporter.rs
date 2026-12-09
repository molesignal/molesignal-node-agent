//! Production exporter: batching, bounded retry/backoff, HTTP fallback and
//! self-telemetry on top of the transport port.
//!
//! Error semantics: 401/403/400 are permanent (`Rejected`), never
//! retried and never silently reported as success; 429/5xx/timeouts are
//! retried with exponential backoff up to `retry_max_attempts` within the
//! overall `timeout_ms` budget, then surfaced as `Retryable` for the WAL
//! layer. Connection-level gRPC failures fall back to OTLP/HTTP
//! once per attempt. The intake currently reports success as an empty
//! response without `partial_success`, so per-record rejection is not
//! observable from the agent side (recorded in ADR 0001 follow-ups).

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use host_observe::event::HostEvent;
use host_observe::metric::MetricRecord;
use host_observe::profile::ProfileArtifact;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;

use crate::otlp::{events_to_resource_logs, metrics_to_resource_metrics};
use crate::transport::{OtlpTransport, TransportError};
use crate::wal::{Wal, WalEntry};
use crate::{ExportError, Exporter};

/// Event body bytes per export batch: event bodies may reach 256 KiB
/// (`host_observe::MAX_BODY_BYTES`), so batches are bounded by bytes as well
/// as by count, staying under the common 4 MiB gRPC receive limit.
pub const EVENT_BATCH_MAX_BODY_BYTES: usize = 3 * 1024 * 1024;

/// Estimated per-event bytes besides the body (attributes, resource).
const EVENT_OVERHEAD_BYTES: usize = 1024;

/// Split events into contiguous batches of at most `max_records` events and
/// `max_bytes` estimated bytes; an event larger than `max_bytes` travels
/// alone.
pub fn event_batches(
    events: &[HostEvent],
    max_records: usize,
    max_bytes: usize,
) -> Vec<&[HostEvent]> {
    let mut batches = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (i, event) in events.iter().enumerate() {
        let size = serde_json::to_vec(&event.body).map_or(0, |b| b.len()) + EVENT_OVERHEAD_BYTES;
        let full = i > start && (i - start >= max_records.max(1) || bytes + size > max_bytes);
        if full {
            batches.push(&events[start..i]);
            start = i;
            bytes = 0;
        }
        bytes += size;
    }
    if start < events.len() {
        batches.push(&events[start..]);
    }
    batches
}

/// Retry/backoff parameters (mirrors the `MS_RETRY_*` / `MS_EXPORT_TIMEOUT_MS`
/// config fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub max_attempts: u64,
    /// Overall budget for one export call (all attempts together).
    pub timeout_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 500,
            max_backoff_ms: 60_000,
            max_attempts: 5,
            timeout_ms: 30_000,
        }
    }
}

/// Exporter self-telemetry (counters only; no latency histograms yet).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExporterTelemetry {
    /// Number of `export_*` calls (any signal).
    pub export_calls: u64,
    /// Wire batches successfully accepted by a transport.
    pub batches_sent: u64,
    /// Records carried by successfully accepted batches.
    pub records_sent: u64,
    /// Retry attempts performed (backoff sleeps taken).
    pub retries: u64,
    /// Batches delivered via the HTTP fallback instead of gRPC.
    pub http_fallbacks: u64,
    /// Permanently rejected batches (401/403/400).
    pub rejected_batches: u64,
    /// Batches that exhausted the retry budget (stay in the WAL layer).
    pub retryable_failures: u64,
    /// Profiles accepted by the profile intake.
    pub profiles_sent: u64,
    /// Profiles dropped (rejected, retries exhausted, or no HTTP transport).
    pub profiles_failed: u64,
}

/// Outcome of [`OtlpExporter::probe_auth`].
#[derive(Debug)]
pub struct AuthProbe {
    /// The answers came from the HTTP fallback (gRPC was unreachable).
    pub via_fallback: bool,
    /// Empty metrics request (`metrics.write`).
    pub metrics: Result<(), TransportError>,
    /// Empty logs request (`logs.write`).
    pub logs: Result<(), TransportError>,
}

/// Production [`Exporter`]: gRPC primary + optional HTTP fallback + optional
/// WAL. When a WAL is attached, every batch is appended (fsynced)
/// before it goes on the wire and only acked after the transport accepted it
/// or rejected it permanently; `Retryable` failures leave the batch in the
/// WAL for [`OtlpExporter::replay_pending`] after a restart.
pub struct OtlpExporter {
    // Declared first so it drops last (transports hold its Handle).
    _runtime: tokio::runtime::Runtime,
    primary: Box<dyn OtlpTransport>,
    fallback: Option<Box<dyn OtlpTransport>>,
    batch_max_records: usize,
    retry: RetryPolicy,
    wal: Option<Wal>,
    token: Option<Arc<RwLock<String>>>,
    telemetry: ExporterTelemetry,
    /// Unacked WAL batches are waiting (a send failed or a previous run left
    /// them): new batches only go to the WAL and everything is replayed in
    /// append order, so the high-water ACK cursor never skips a batch.
    backlog: bool,
    /// Why the last batch went to the backlog (reported while it lasts).
    backlog_cause: Option<String>,
}

impl OtlpExporter {
    /// Assemble from pre-built transports (tests inject fakes here).
    pub fn new(
        primary: Box<dyn OtlpTransport>,
        fallback: Option<Box<dyn OtlpTransport>>,
        batch_max_records: usize,
        retry: RetryPolicy,
    ) -> Self {
        let _runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("build exporter runtime");
        Self {
            _runtime,
            primary,
            fallback,
            batch_max_records: batch_max_records.max(1),
            retry,
            wal: None,
            token: None,
            telemetry: ExporterTelemetry::default(),
            backlog: false,
            backlog_cause: None,
        }
    }

    /// Attach the bounded WAL (spool). Batches are then durable before send
    /// and replayable via [`OtlpExporter::replay_pending`].
    pub fn with_wal(mut self, wal: Wal) -> Self {
        self.backlog = wal.has_pending();
        self.wal = Some(wal);
        self
    }

    /// Convenience: connect gRPC (primary) and HTTP (fallback) from config
    /// values. `endpoint` is the intake base URL, e.g.
    /// `https://intake.molesignal.example:4317`; `http_endpoint` is the base
    /// of the HTTP API (fallback, profiles) when it is served elsewhere —
    /// MoleSignal serves OTLP gRPC on 4317 and its HTTP API on 5080 —
    /// defaulting to `endpoint`.
    pub fn connect(
        endpoint: &str,
        http_endpoint: Option<&str>,
        token: String,
        metrics_stream: String,
        events_stream: String,
        batch_max_records: usize,
        retry: RetryPolicy,
    ) -> Result<Self, ExportError> {
        let _runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("build exporter runtime");
        let token = Arc::new(RwLock::new(token));
        let grpc = crate::grpc::GrpcTransport::connect(
            &_runtime,
            endpoint,
            token.clone(),
            metrics_stream.clone(),
            events_stream.clone(),
        )
        .map_err(|e| ExportError::Rejected {
            reason: format!("gRPC connect failed: {e}"),
        })?;
        // The HTTP fallback (and profile uploads) post to /api/v1 paths of
        // the HTTP endpoint, the gRPC endpoint unless configured.
        let base = http_base_from_endpoint(http_endpoint.unwrap_or(endpoint));
        let http =
            crate::http::HttpTransport::new(&base, token.clone(), metrics_stream, events_stream)
                .map_err(|e| ExportError::Rejected {
                    reason: format!("HTTP fallback setup failed: {e}"),
                })?;
        Ok(Self {
            _runtime,
            primary: Box::new(grpc),
            fallback: Some(Box::new(http)),
            batch_max_records: batch_max_records.max(1),
            retry,
            wal: None,
            token: Some(token),
            telemetry: ExporterTelemetry::default(),
            backlog: false,
            backlog_cause: None,
        })
    }

    /// Rotate the bearer token without restarting. The transports
    /// share the token handle, so the next send uses the new value.
    pub fn reload_token(&mut self, token: String) {
        if let Some(arc) = &self.token {
            *arc.write().expect("token lock") = token;
        }
    }

    /// Diagnostic auth probe (`doctor`): one empty metrics request and one
    /// empty logs request on the primary transport, repeated on the HTTP
    /// fallback when the primary is unreachable. No retry, no WAL; a fresh
    /// batch id per call keeps a deduplicating intake from short-cutting
    /// the probe. Empty requests carry no data.
    pub fn probe_auth(&mut self) -> AuthProbe {
        let batch_id = uuid::Uuid::now_v7().to_string();
        let probe = |transport: &mut Box<dyn OtlpTransport>| {
            (
                transport.send_metrics(&batch_id, ExportMetricsServiceRequest::default()),
                transport.send_logs(&batch_id, ExportLogsServiceRequest::default()),
            )
        };
        let (metrics, logs) = probe(&mut self.primary);
        let unreachable = |r: &Result<(), TransportError>| {
            r.as_ref()
                .err()
                .is_some_and(TransportError::is_fallback_candidate)
        };
        if unreachable(&metrics)
            && unreachable(&logs)
            && let Some(fallback) = &mut self.fallback
        {
            let (metrics, logs) = probe(fallback);
            return AuthProbe {
                via_fallback: true,
                metrics,
                logs,
            };
        }
        AuthProbe {
            via_fallback: false,
            metrics,
            logs,
        }
    }

    /// Current self-telemetry snapshot.
    pub fn telemetry(&self) -> ExporterTelemetry {
        self.telemetry
    }

    /// Batches dropped because the WAL quota was full (the caller
    /// turns a delta into a queryable health event).
    pub fn dropped_batches(&self) -> u64 {
        self.wal.as_ref().map(|w| w.dropped_batches()).unwrap_or(0)
    }

    /// Send one encoded request through primary, fallback and retry, tagging
    /// every wire call with the stable `batch_id`.
    fn send(
        &mut self,
        batch_id: &str,
        send_primary: impl Fn(&str, &mut Box<dyn OtlpTransport>) -> Result<(), TransportError>,
    ) -> Result<(), ExportError> {
        let deadline = Instant::now() + Duration::from_millis(self.retry.timeout_ms);
        let mut attempt: u64 = 0;

        loop {
            let err = match send_primary(batch_id, &mut self.primary) {
                Ok(()) => {
                    self.telemetry.batches_sent += 1;
                    return Ok(());
                }
                Err(e) => e,
            };

            if err.is_permanent() {
                self.telemetry.rejected_batches += 1;
                return Err(ExportError::Rejected {
                    reason: err.to_string(),
                });
            }

            // Connection-level gRPC failures get one HTTP attempt per round.
            if err.is_fallback_candidate()
                && let Some(fallback) = &mut self.fallback
            {
                match send_primary(batch_id, fallback) {
                    Ok(()) => {
                        self.telemetry.batches_sent += 1;
                        self.telemetry.http_fallbacks += 1;
                        return Ok(());
                    }
                    Err(fallback_err) if fallback_err.is_permanent() => {
                        self.telemetry.rejected_batches += 1;
                        return Err(ExportError::Rejected {
                            reason: fallback_err.to_string(),
                        });
                    }
                    Err(_) => {} // fall through to retry
                }
            }

            attempt += 1;
            if attempt >= self.retry.max_attempts {
                self.telemetry.retryable_failures += 1;
                return Err(ExportError::Retryable {
                    detail: format!("exhausted {attempt} attempts: {err}"),
                });
            }
            if Instant::now() >= deadline {
                self.telemetry.retryable_failures += 1;
                return Err(ExportError::Retryable {
                    detail: format!("timeout budget exhausted: {err}"),
                });
            }

            self.telemetry.retries += 1;
            let backoff = self
                .retry
                .initial_backoff_ms
                .saturating_mul(1u64 << attempt.saturating_sub(1))
                .min(self.retry.max_backoff_ms);
            std::thread::sleep(Duration::from_millis(backoff));
        }
    }

    fn export_metrics_impl(&mut self, records: Vec<MetricRecord>) -> Result<(), ExportError> {
        if records.is_empty() {
            return Ok(());
        }
        self.telemetry.export_calls += 1;
        let had_backlog = self.backlog;
        for chunk in records.chunks(self.batch_max_records) {
            let entry = WalEntry::Metrics {
                batch_id: uuid::Uuid::now_v7(),
                records: chunk.to_vec(),
            };
            let Some(wal_offset) = self.append_to_wal(&entry)? else {
                continue; // dropped under DropWithHealthEvent (counted in wal)
            };
            if self.backlog {
                continue; // queued behind older batches: replayed below
            }
            let request = ExportMetricsServiceRequest {
                resource_metrics: metrics_to_resource_metrics(chunk),
            };
            let sent = chunk.len();
            let result = self.send(&entry.batch_id().to_string(), |id, transport| {
                transport.send_metrics(id, request.clone())
            });
            self.finish_batch(wal_offset, result, sent)?;
        }
        self.drain_backlog(had_backlog)
    }

    fn export_events_impl(&mut self, events: Vec<HostEvent>) -> Result<(), ExportError> {
        if events.is_empty() {
            return Ok(());
        }
        self.telemetry.export_calls += 1;
        let had_backlog = self.backlog;
        for chunk in event_batches(&events, self.batch_max_records, EVENT_BATCH_MAX_BODY_BYTES) {
            let entry = WalEntry::Events {
                batch_id: uuid::Uuid::now_v7(),
                records: chunk.to_vec(),
            };
            let Some(wal_offset) = self.append_to_wal(&entry)? else {
                continue; // dropped under DropWithHealthEvent (counted in wal)
            };
            if self.backlog {
                continue; // queued behind older batches: replayed below
            }
            let request = ExportLogsServiceRequest {
                resource_logs: events_to_resource_logs(chunk),
            };
            let sent = chunk.len();
            let result = self.send(&entry.batch_id().to_string(), |id, transport| {
                transport.send_logs(id, request.clone())
            });
            self.finish_batch(wal_offset, result, sent)?;
        }
        self.drain_backlog(had_backlog)
    }

    /// Settle the backlog after a call's batches went to the WAL: a backlog
    /// older than this call is replayed in order (a failure from this very
    /// call already used its retries and waits for the next call). Ok once
    /// drained, Retryable while batches remain (they stay durable).
    fn drain_backlog(&mut self, had_backlog: bool) -> Result<(), ExportError> {
        if !self.backlog {
            return Ok(());
        }
        if had_backlog {
            self.replay_pending()?;
        }
        if self.backlog {
            let cause = self
                .backlog_cause
                .as_deref()
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            Err(ExportError::Retryable {
                detail: format!("intake unreachable{cause}; batches stay in the WAL for replay"),
            })
        } else {
            self.backlog_cause = None;
            Ok(())
        }
    }

    /// Append a batch to the WAL before it goes on the wire. `None` means
    /// "dropped by the disk-full policy and counted" — the caller skips it.
    fn append_to_wal(&mut self, entry: &WalEntry) -> Result<Option<u64>, ExportError> {
        let Some(wal) = &mut self.wal else {
            return Ok(Some(0)); // no WAL attached: ack is a no-op
        };
        match wal.append(entry) {
            Ok(offset) => Ok(Some(offset)),
            // DropWithHealthEvent: the drop is counted inside the WAL.
            Err(crate::wal::WalError::QuotaExceeded { .. }) => Ok(None),
            Err(e) => Err(ExportError::Retryable {
                detail: format!("WAL append failed: {e}"),
            }),
        }
    }

    /// Handle the send result: ack on success or permanent rejection (the
    /// batch is processed either way), leave the batch in the WAL on
    /// retryable failure so a replay can retry it with the same batch id.
    fn finish_batch(
        &mut self,
        wal_offset: u64,
        result: Result<(), ExportError>,
        sent: usize,
    ) -> Result<(), ExportError> {
        match result {
            Ok(()) => {
                self.telemetry.records_sent += sent as u64;
                if let Some(wal) = &mut self.wal {
                    wal.ack(wal_offset).map_err(|e| ExportError::Retryable {
                        detail: format!("WAL ack failed: {e}"),
                    })?;
                }
                Ok(())
            }
            Err(ExportError::Rejected { reason }) => {
                // Permanent: replaying cannot help; ack so the cursor can
                // advance past the dead batch (dead-letter lands later).
                if let Some(wal) = &mut self.wal {
                    let _ = wal.ack(wal_offset);
                }
                Err(ExportError::Rejected { reason })
            }
            Err(retryable) => {
                if self.wal.is_some() {
                    // The batch stays in the WAL; later batches queue behind it.
                    self.backlog = true;
                    self.backlog_cause = Some(retryable.to_string());
                    return Ok(());
                }
                Err(retryable)
            }
        }
    }

    /// Replay every WAL batch past the ACK cursor with its original batch
    /// id (a deduplicating intake drops already-committed replays). Stops
    /// at the first retryable failure and leaves the rest for the next
    /// call. Returns the number of batches processed.
    pub fn replay_pending(&mut self) -> Result<usize, ExportError> {
        // Take the pending list out of the borrow before calling back into
        // self (send touches the transports, ack touches the WAL).
        let pending = match &mut self.wal {
            Some(wal) => wal.pending().map_err(|e| ExportError::Retryable {
                detail: format!("WAL replay read failed: {e}"),
            })?,
            None => return Ok(0),
        };

        let mut processed = 0;
        self.backlog = false;
        for (offset, entry) in pending {
            let batch_id = entry.batch_id().to_string();
            let records = match &entry {
                WalEntry::Metrics { records, .. } => records.len(),
                WalEntry::Events { records, .. } => records.len(),
            };
            let result = match &entry {
                WalEntry::Metrics { records, .. } => {
                    let request = ExportMetricsServiceRequest {
                        resource_metrics: metrics_to_resource_metrics(records),
                    };
                    self.send(&batch_id, |id, transport| {
                        transport.send_metrics(id, request.clone())
                    })
                }
                WalEntry::Events { records, .. } => {
                    let request = ExportLogsServiceRequest {
                        resource_logs: events_to_resource_logs(records),
                    };
                    self.send(&batch_id, |id, transport| {
                        transport.send_logs(id, request.clone())
                    })
                }
            };
            match result {
                Ok(()) => {
                    self.wal
                        .as_mut()
                        .expect("wal attached")
                        .ack(offset)
                        .map_err(|e| ExportError::Retryable {
                            detail: format!("WAL ack failed: {e}"),
                        })?;
                    self.telemetry.records_sent += records as u64;
                    processed += 1;
                }
                Err(ExportError::Rejected { .. }) => {
                    // Processed (permanently); do not block the cursor.
                    let _ = self.wal.as_mut().expect("wal attached").ack(offset);
                    processed += 1;
                }
                Err(retryable) => {
                    // Retryable: keep this batch and the rest, stop here.
                    self.backlog = true;
                    self.backlog_cause = Some(retryable.to_string());
                    break;
                }
            }
        }
        Ok(processed)
    }
}

/// Pyroscope label values may not contain the name syntax characters.
fn label_value(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if matches!(c, ',' | '{' | '}' | '=' | '"') {
                '_'
            } else {
                c
            }
        })
        .collect()
}

/// The Pyroscope-compatible intake query of a profile: `name` is
/// `<service>.<type>{labels}` with the host / container / Kubernetes /
/// task identity as labels; `from` / `until` are the window (unix seconds).
pub fn profile_query(artifact: &ProfileArtifact) -> Vec<(String, String)> {
    let r = &artifact.resource;
    let mut labels: Vec<(&str, String)> = vec![
        ("host.id", r.host_id.clone()),
        ("host.name", r.host_name.clone()),
        ("profile.language", artifact.language.as_str().to_string()),
        ("profile.type", artifact.profile_type.as_str().to_string()),
    ];
    if let Some(c) = &r.container {
        labels.extend(c.id.clone().map(|v| ("container.id", v)));
        labels.extend(c.name.clone().map(|v| ("container.name", v)));
    }
    if let Some(k) = &r.kubernetes {
        labels.extend(k.pod_name.clone().map(|v| ("k8s.pod.name", v)));
        labels.extend(k.namespace_name.clone().map(|v| ("k8s.namespace.name", v)));
    }
    if let Some(task) = artifact.task_id {
        labels.push(("molesignal.task.id", task.to_string()));
    }
    let labels = labels
        .iter()
        .map(|(k, v)| format!("{k}={}", label_value(v)))
        .collect::<Vec<_>>()
        .join(",");
    // The intake maps the `.cpu` suffix to its CPU profile type.
    let kind = match artifact.profile_type {
        host_observe::profile::ProfileType::CpuOn => "cpu",
        other => other.as_str(),
    };
    let from = artifact.start_time_unix_nano / 1_000_000_000;
    let until = (artifact.start_time_unix_nano + artifact.duration_nanos) / 1_000_000_000;
    vec![
        (
            "name".into(),
            format!("{}.{kind}{{{labels}}}", label_value(&artifact.service_name)),
        ),
        ("format".into(), "pprof".into()),
        ("from".into(), from.to_string()),
        ("until".into(), until.max(from).to_string()),
    ]
}

impl OtlpExporter {
    /// Upload through the first transport that reaches the profile intake,
    /// with the batch retry policy. Profiles are not spooled: a profile that
    /// cannot be delivered within the retry budget is dropped and counted.
    fn export_profile_impl(
        &mut self,
        artifact: &ProfileArtifact,
        payload: &[u8],
    ) -> Result<(), ExportError> {
        artifact.validate().map_err(|e| ExportError::Rejected {
            reason: e.to_string(),
        })?;
        let query = profile_query(artifact);
        let retry = self.retry;
        let transport = if self.primary.supports_profiles() {
            &mut self.primary
        } else if let Some(fallback) = self.fallback.as_mut().filter(|f| f.supports_profiles()) {
            fallback
        } else {
            return Err(ExportError::Rejected {
                reason: "no transport reaches the profile intake (HTTP)".into(),
            });
        };
        let deadline = Instant::now() + Duration::from_millis(retry.timeout_ms);
        let mut attempt: u64 = 0;
        loop {
            let err = match transport.send_profile(&query, payload.to_vec()) {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
            if err.is_permanent() {
                return Err(ExportError::Rejected {
                    reason: err.to_string(),
                });
            }
            attempt += 1;
            if attempt >= retry.max_attempts || Instant::now() >= deadline {
                return Err(ExportError::Retryable {
                    detail: format!("profile upload: {err}"),
                });
            }
            self.telemetry.retries += 1;
            let backoff = retry
                .initial_backoff_ms
                .saturating_mul(1u64 << (attempt - 1).min(16))
                .min(retry.max_backoff_ms);
            std::thread::sleep(Duration::from_millis(backoff));
        }
    }
}

/// Derive the HTTP base URL from the configured endpoint (used for both
/// gRPC and the HTTP fallback; the intake serves /api/v1/{metrics,logs} on
/// the same host).
fn http_base_from_endpoint(endpoint: &str) -> String {
    endpoint.trim_end_matches('/').to_string()
}

impl Exporter for OtlpExporter {
    fn export_metrics(&mut self, records: Vec<MetricRecord>) -> Result<(), ExportError> {
        self.export_metrics_impl(records)
    }

    fn export_events(&mut self, events: Vec<HostEvent>) -> Result<(), ExportError> {
        self.export_events_impl(events)
    }

    fn export_profile(
        &mut self,
        artifact: &ProfileArtifact,
        payload: &[u8],
    ) -> Result<(), ExportError> {
        let result = self.export_profile_impl(artifact, payload);
        match &result {
            Ok(()) => self.telemetry.profiles_sent += 1,
            Err(_) => self.telemetry.profiles_failed += 1,
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::test_transport::ScriptedTransport;
    use crate::transport::{TransportError as TE, TransportErrorKind as TEK};
    use host_observe::resource::HostResource;

    fn resource() -> HostResource {
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
    }

    fn gauge(name: &str) -> MetricRecord {
        MetricRecord::gauge(
            name,
            "d",
            host_observe::metric::MetricValue::Int(1),
            1_000,
            resource(),
        )
    }

    fn exporter_with(
        primary: Vec<Result<(), TE>>,
        fallback: Vec<Result<(), TE>>,
        batch: usize,
    ) -> (OtlpExporter, std::sync::Arc<()>) {
        let exporter = OtlpExporter::new(
            Box::new(ScriptedTransport::new(primary)),
            Some(Box::new(ScriptedTransport::new(fallback))),
            batch,
            RetryPolicy {
                initial_backoff_ms: 1,
                max_backoff_ms: 2,
                max_attempts: 3,
                timeout_ms: 5_000,
            },
        );
        (exporter, std::sync::Arc::new(()))
    }

    #[test]
    fn success_single_batch_counts_telemetry() {
        let (mut exporter, _) = exporter_with(vec![Ok(())], vec![], 100);
        exporter
            .export_metrics(vec![gauge("m1"), gauge("m2")])
            .expect("accepted");
        let t = exporter.telemetry();
        assert_eq!(t.batches_sent, 1);
        assert_eq!(t.records_sent, 2);
        assert_eq!(t.retries, 0);
        assert_eq!(t.http_fallbacks, 0);
    }

    #[test]
    fn unauthorized_is_rejected_without_retry() {
        let (mut exporter, _) = exporter_with(
            vec![Err(TE::new(TEK::Unauthorized, "expired token"))],
            vec![],
            100,
        );
        let err = exporter
            .export_metrics(vec![gauge("m1")])
            .expect_err("must reject");
        assert!(matches!(err, ExportError::Rejected { .. }));
        let t = exporter.telemetry();
        assert_eq!(t.retries, 0, "401 is permanent: no retries");
        assert_eq!(t.rejected_batches, 1);
    }

    #[test]
    fn rate_limit_retries_then_reports_retryable() {
        let outcomes = vec![
            Err(TE::new(TEK::RateLimited, "429")),
            Err(TE::new(TEK::RateLimited, "429")),
            Err(TE::new(TEK::RateLimited, "429")),
            Err(TE::new(TEK::RateLimited, "429")),
        ];
        let (mut exporter, _) = exporter_with(outcomes, vec![], 100);
        let err = exporter
            .export_metrics(vec![gauge("m1")])
            .expect_err("retry budget exhausted");
        assert!(matches!(err, ExportError::Retryable { .. }));
        let t = exporter.telemetry();
        // 3 attempts total -> 2 backoff sleeps.
        assert_eq!(t.retries, 2);
        assert_eq!(t.retryable_failures, 1);
        assert_eq!(t.rejected_batches, 0);
    }

    #[test]
    fn server_error_recovers_on_second_attempt() {
        let (mut exporter, _) = exporter_with(
            vec![Err(TE::new(TEK::ServerError, "503")), Ok(())],
            vec![],
            100,
        );
        exporter
            .export_metrics(vec![gauge("m1")])
            .expect("recovered");
        let t = exporter.telemetry();
        assert_eq!(t.retries, 1);
        assert_eq!(t.batches_sent, 1);
    }

    #[test]
    fn connection_failure_falls_back_to_http() {
        let (mut exporter, _) = exporter_with(
            vec![Err(TE::new(TEK::Unavailable, "dns")), Ok(())],
            vec![Ok(())],
            100,
        );
        exporter
            .export_metrics(vec![gauge("m1")])
            .expect("http fallback accepted");
        let t = exporter.telemetry();
        assert_eq!(t.http_fallbacks, 1);
        assert_eq!(t.batches_sent, 1);
    }

    #[test]
    fn oversized_batch_is_split() {
        let (mut exporter, _) = exporter_with(vec![Ok(()), Ok(())], vec![], 2);
        exporter
            .export_metrics(vec![gauge("m1"), gauge("m2"), gauge("m3")])
            .expect("split into two batches");
        assert_eq!(exporter.telemetry().batches_sent, 2);
        assert_eq!(exporter.telemetry().records_sent, 3);
    }

    /// Fake intake with server-side batch dedup (the intake's protocol contract):
    /// commits each unique batch_id exactly once. A replay of an
    /// already-committed batch is accepted but its records are NOT counted
    /// again — this is the "no doubling" verification.
    struct DedupIntake {
        committed: std::collections::BTreeSet<String>,
        metric_records_committed: usize,
        event_records_committed: usize,
        /// For the first `n` calls: commit, then report a connection failure
        /// (the "server committed but the response was lost" case).
        fail_after_commit: usize,
        calls: usize,
    }

    impl DedupIntake {
        fn new(fail_after_commit: usize) -> Self {
            Self {
                committed: Default::default(),
                metric_records_committed: 0,
                event_records_committed: 0,
                fail_after_commit,
                calls: 0,
            }
        }

        fn metric_count(request: &ExportMetricsServiceRequest) -> usize {
            request
                .resource_metrics
                .iter()
                .flat_map(|rm| &rm.scope_metrics)
                .map(|sm| sm.metrics.len())
                .sum()
        }

        fn event_count(request: &ExportLogsServiceRequest) -> usize {
            request
                .resource_logs
                .iter()
                .flat_map(|rl| &rl.scope_logs)
                .map(|sl| sl.log_records.len())
                .sum()
        }
    }

    impl OtlpTransport for DedupIntake {
        fn send_metrics(
            &mut self,
            batch_id: &str,
            request: ExportMetricsServiceRequest,
        ) -> Result<(), TE> {
            self.calls += 1;
            let first = self.committed.insert(batch_id.to_string());
            if first {
                self.metric_records_committed += Self::metric_count(&request);
            }
            if self.calls <= self.fail_after_commit {
                return Err(TE::new(TEK::Unavailable, "response lost after commit"));
            }
            Ok(())
        }

        fn send_logs(
            &mut self,
            batch_id: &str,
            request: ExportLogsServiceRequest,
        ) -> Result<(), TE> {
            self.calls += 1;
            let first = self.committed.insert(batch_id.to_string());
            if first {
                self.event_records_committed += Self::event_count(&request);
            }
            if self.calls <= self.fail_after_commit {
                return Err(TE::new(TEK::Unavailable, "response lost after commit"));
            }
            Ok(())
        }
    }

    fn profile_artifact() -> ProfileArtifact {
        use host_observe::profile::*;
        let mut resource = resource();
        resource.container = Some(host_observe::resource::ContainerContext {
            id: Some("abc123".into()),
            name: Some("web,1".into()),
            runtime: Some("docker".into()),
        });
        ProfileArtifact {
            schema_version: PROFILE_SCHEMA_VERSION,
            task_id: None,
            language: ProfileLanguage::Native,
            profile_type: ProfileType::CpuOn,
            sample_frequency_hz: 99,
            start_time_unix_nano: 1_700_000_000_000_000_000,
            duration_nanos: 10_000_000_000,
            service_name: "web".into(),
            resource,
            artifact: ArtifactReference {
                format: ArtifactFormat::Pprof,
                checksum_sha256: "00".repeat(32),
                size_bytes: 3,
                object_key: None,
            },
        }
    }

    #[test]
    fn profile_query_names_the_service_type_and_identity() {
        let q = profile_query(&profile_artifact());
        let get = |k: &str| {
            q.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
                .unwrap()
        };
        assert_eq!(
            get("name"),
            "web.cpu{host.id=h,host.name=n,profile.language=native,profile.type=cpu_on,container.id=abc123,container.name=web_1}"
        );
        assert_eq!(get("format"), "pprof");
        assert_eq!((get("from"), get("until")), ("1700000000", "1700000010"));
    }

    #[test]
    fn profiles_go_through_the_http_capable_transport_with_retries() {
        let primary = ScriptedTransport::new(vec![]);
        let mut fallback =
            ScriptedTransport::new(vec![Err(TE::new(TEK::ServerError, "503")), Ok(())]);
        fallback.http_like = true;
        let mut exporter = OtlpExporter::new(
            Box::new(primary),
            Some(Box::new(fallback)),
            100,
            RetryPolicy {
                initial_backoff_ms: 1,
                max_backoff_ms: 2,
                max_attempts: 3,
                timeout_ms: 5_000,
            },
        );
        exporter
            .export_profile(&profile_artifact(), b"pprof")
            .expect("delivered on retry");
        let t = exporter.telemetry();
        assert_eq!((t.profiles_sent, t.profiles_failed, t.retries), (1, 0, 1));

        // Without an HTTP transport the profile is rejected, never silently lost.
        let (mut grpc_only, _) = exporter_with(vec![], vec![], 100);
        grpc_only.fallback = None;
        assert!(matches!(
            grpc_only.export_profile(&profile_artifact(), b"p"),
            Err(ExportError::Rejected { .. })
        ));
        assert_eq!(grpc_only.telemetry().profiles_failed, 1);

        // Permanent rejections are not retried.
        let mut forbidden = ScriptedTransport::new(vec![Err(TE::new(TEK::Forbidden, "403"))]);
        forbidden.http_like = true;
        let mut exporter = OtlpExporter::new(
            Box::new(forbidden),
            None,
            100,
            RetryPolicy {
                initial_backoff_ms: 1,
                max_backoff_ms: 2,
                max_attempts: 3,
                timeout_ms: 5_000,
            },
        );
        assert!(matches!(
            exporter.export_profile(&profile_artifact(), b"p"),
            Err(ExportError::Rejected { .. })
        ));
        assert_eq!(exporter.telemetry().retries, 0);
    }

    #[test]
    fn event_batches_are_bounded_by_count_and_bytes() {
        let small: Vec<HostEvent> = (0..5).map(|_| host_event()).collect();
        let sizes = |b: Vec<&[HostEvent]>| b.iter().map(|c| c.len()).collect::<Vec<_>>();
        assert_eq!(
            sizes(event_batches(&small, 2, EVENT_BATCH_MAX_BODY_BYTES)),
            vec![2, 2, 1],
            "count bound"
        );
        assert_eq!(
            sizes(event_batches(&small, 100, EVENT_BATCH_MAX_BODY_BYTES)),
            vec![5]
        );
        assert!(event_batches(&[], 10, 10).is_empty());

        let big = |kib: usize| HostEvent {
            body: serde_json::json!({"stack": "x".repeat(kib * 1024)}),
            ..host_event()
        };
        // 200 KiB bodies: 15 fit a 3 MiB budget.
        let large: Vec<HostEvent> = (0..40).map(|_| big(200)).collect();
        let batches = event_batches(&large, 1000, EVENT_BATCH_MAX_BODY_BYTES);
        assert_eq!(sizes(batches.clone()), vec![15, 15, 10], "byte bound");
        for b in &batches {
            let bytes: usize = b
                .iter()
                .map(|e| serde_json::to_vec(&e.body).unwrap().len())
                .sum();
            assert!(bytes <= EVENT_BATCH_MAX_BODY_BYTES);
        }
        // An event above the budget travels alone, never dropped.
        let mixed = vec![host_event(), big(4096), host_event()];
        assert_eq!(
            sizes(event_batches(&mixed, 1000, EVENT_BATCH_MAX_BODY_BYTES)),
            vec![1, 1, 1]
        );
    }

    #[test]
    fn large_events_export_in_byte_bounded_batches() {
        let (mut exporter, _) = exporter_with(vec![Ok(()), Ok(()), Ok(())], vec![], 1000);
        let events: Vec<HostEvent> = (0..40)
            .map(|_| HostEvent {
                body: serde_json::json!({"stack": "x".repeat(200 * 1024)}),
                ..host_event()
            })
            .collect();
        exporter.export_events(events).expect("accepted");
        let t = exporter.telemetry();
        assert_eq!((t.batches_sent, t.records_sent), (3, 40));
    }

    fn host_event() -> HostEvent {
        use host_observe::event::{EventDomain, EventKind, Severity};
        HostEvent {
            schema_version: 1,
            id: uuid::Uuid::now_v7(),
            domain: EventDomain::HostKernel,
            name: "oom".into(),
            kind: EventKind::Anomaly,
            severity: Severity::Error,
            time_unix_nano: 1_000,
            observed_time_unix_nano: 1_100,
            body: serde_json::json!({"victim_pid": 42}),
            collector_name: None,
            task_id: None,
            resource: resource(),
        }
    }

    /// Transport impl for a shared, inspectable intake (the dedup mock).
    impl OtlpTransport for std::sync::Arc<std::sync::Mutex<DedupIntake>> {
        fn send_metrics(
            &mut self,
            batch_id: &str,
            request: ExportMetricsServiceRequest,
        ) -> Result<(), TE> {
            self.lock().unwrap().send_metrics(batch_id, request)
        }

        fn send_logs(
            &mut self,
            batch_id: &str,
            request: ExportLogsServiceRequest,
        ) -> Result<(), TE> {
            self.lock().unwrap().send_logs(batch_id, request)
        }
    }

    fn dedup_exporters(
        intake: std::sync::Arc<std::sync::Mutex<DedupIntake>>,
        dir: &std::path::Path,
    ) -> OtlpExporter {
        let wal =
            crate::wal::Wal::open(dir, 1 << 20, crate::wal::DiskFullPolicy::Reject).expect("wal");
        OtlpExporter::new(
            Box::new(intake),
            None,
            100,
            RetryPolicy {
                initial_backoff_ms: 1,
                max_backoff_ms: 1,
                max_attempts: 2,
                timeout_ms: 2_000,
            },
        )
        .with_wal(wal)
    }

    /// In-process retry reuses the same batch id: a transport that commits
    /// then drops the response must not double the committed records when
    /// the retry arrives.
    #[test]
    fn retry_with_same_batch_id_does_not_double_records() {
        let intake = std::sync::Arc::new(std::sync::Mutex::new(DedupIntake::new(1)));
        let dir = tempfile::tempdir().expect("tempdir");
        let mut exporter = dedup_exporters(intake.clone(), dir.path());

        // First call commits 2 metrics then reports the connection failure;
        // the retry (same batch id) succeeds without re-committing.
        exporter
            .export_metrics(vec![gauge("m1"), gauge("m2")])
            .expect("retry succeeds");
        let state = intake.lock().unwrap();
        assert_eq!(state.metric_records_committed, 2, "no doubling on retry");
        assert_eq!(state.committed.len(), 1, "one unique batch");
    }

    /// The crash-window case: the batch stays in the WAL after a retryable
    /// failure, and the replay (same batch id, same intake state) must not
    /// double event counts.
    #[test]
    fn wal_replay_after_commit_does_not_double_event_count() {
        let dir = tempfile::tempdir().expect("tempdir");
        // The intake commits then drops the response exactly once; the
        // first lifetime fails retryably, the replay (call #2) succeeds.
        let intake = std::sync::Arc::new(std::sync::Mutex::new(DedupIntake::new(2)));

        // First lifetime: export fails retryably; the batch is durable.
        {
            let mut exporter = dedup_exporters(intake.clone(), dir.path());
            let err = exporter
                .export_events(vec![host_event()])
                .expect_err("fails");
            assert!(matches!(err, ExportError::Retryable { .. }));
        }

        // "Restart": same intake state (it already committed the batch),
        // fresh WAL handle.
        {
            let mut exporter = dedup_exporters(intake.clone(), dir.path());
            let replayed = exporter.replay_pending().expect("replay");
            assert_eq!(replayed, 1);
        }

        let state = intake.lock().unwrap();
        // The intake committed the event exactly once across both lifetimes:
        // the replay with the same batch id must not double the count.
        assert_eq!(
            state.event_records_committed, 1,
            "event count does not double"
        );
    }

    #[test]
    fn auth_probe_reports_each_stream_on_the_primary() {
        let (mut exporter, _) = exporter_with(
            vec![Ok(()), Err(TE::new(TEK::Forbidden, "logs.write missing"))],
            vec![],
            10,
        );
        let probe = exporter.probe_auth();
        assert!(!probe.via_fallback);
        assert!(probe.metrics.is_ok());
        assert_eq!(probe.logs.unwrap_err().kind, TEK::Forbidden);
        assert!(exporter.wal.is_none(), "the probe never touches a WAL");
    }

    #[test]
    fn auth_probe_falls_back_when_grpc_is_unreachable() {
        let (mut exporter, _) = exporter_with(
            vec![
                Err(TE::new(TEK::Unavailable, "refused")),
                Err(TE::new(TEK::Unavailable, "refused")),
            ],
            vec![
                Err(TE::new(TEK::Unauthorized, "bad token")),
                Err(TE::new(TEK::Unauthorized, "bad token")),
            ],
            10,
        );
        let probe = exporter.probe_auth();
        assert!(probe.via_fallback);
        assert_eq!(probe.metrics.unwrap_err().kind, TEK::Unauthorized);
    }

    /// An intake that is down or up (switch) and records the batches it
    /// accepted, in order, with their first event's victim_pid.
    #[derive(Clone, Default)]
    struct SwitchIntake {
        down: Arc<std::sync::atomic::AtomicBool>,
        accepted: Arc<std::sync::Mutex<Vec<(String, i64)>>>,
    }

    impl OtlpTransport for SwitchIntake {
        fn send_metrics(
            &mut self,
            _batch_id: &str,
            _request: ExportMetricsServiceRequest,
        ) -> Result<(), TE> {
            Ok(())
        }

        fn send_logs(
            &mut self,
            batch_id: &str,
            request: ExportLogsServiceRequest,
        ) -> Result<(), TE> {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(TE::new(TEK::Unavailable, "intake down"));
            }
            let body = request.resource_logs[0].scope_logs[0].log_records[0]
                .body
                .clone()
                .expect("body");
            use opentelemetry_proto::tonic::common::v1::any_value::Value;
            let pid = match body.value {
                Some(Value::KvlistValue(kv)) => kv
                    .values
                    .iter()
                    .find(|v| v.key == "victim_pid")
                    .and_then(|v| match v.value.as_ref()?.value {
                        Some(Value::IntValue(n)) => Some(n),
                        _ => None,
                    })
                    .expect("victim_pid"),
                other => panic!("unexpected body {other:?}"),
            };
            let mut accepted = self.accepted.lock().unwrap();
            if !accepted.iter().any(|(id, _)| id == batch_id) {
                accepted.push((batch_id.to_string(), pid));
            }
            Ok(())
        }
    }

    fn event_with_pid(pid: i64) -> HostEvent {
        let mut e = host_event();
        e.body = serde_json::json!({ "victim_pid": pid });
        e
    }

    fn switch_exporter(intake: &SwitchIntake, dir: &std::path::Path) -> OtlpExporter {
        let wal =
            crate::wal::Wal::open(dir, 1 << 20, crate::wal::DiskFullPolicy::Reject).expect("wal");
        OtlpExporter::new(
            Box::new(intake.clone()),
            None,
            100,
            RetryPolicy {
                initial_backoff_ms: 1,
                max_backoff_ms: 1,
                max_attempts: 2,
                timeout_ms: 1_000,
            },
        )
        .with_wal(wal)
    }

    /// An outage within one run: batches exported while the intake is down
    /// stay in the WAL and are delivered, in order and once, as soon as it
    /// is back — a later batch's ack must not skip them.
    #[test]
    fn batches_from_an_outage_are_delivered_in_order_after_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let intake = SwitchIntake::default();
        let mut exporter = switch_exporter(&intake, dir.path());
        exporter.export_events(vec![event_with_pid(1)]).expect("up");
        intake.down.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = exporter
            .export_events(vec![event_with_pid(2)])
            .expect_err("down")
            .to_string();
        assert!(
            err.contains("intake unreachable (") && err.contains("attempts"),
            "the backlog error names its cause: {err}"
        );
        assert!(exporter.export_events(vec![event_with_pid(3)]).is_err());
        intake
            .down
            .store(false, std::sync::atomic::Ordering::SeqCst);
        exporter
            .export_events(vec![event_with_pid(4)])
            .expect("recovered");
        let pids: Vec<i64> = intake
            .accepted
            .lock()
            .unwrap()
            .iter()
            .map(|(_, p)| *p)
            .collect();
        assert_eq!(
            pids,
            vec![1, 2, 3, 4],
            "outage batches delivered first, once"
        );
        assert_eq!(exporter.replay_pending().expect("replay"), 0, "WAL drained");
        drop(exporter);
        // A restart has nothing left to replay.
        let mut again = switch_exporter(&intake, dir.path());
        assert_eq!(again.replay_pending().expect("replay"), 0);
    }
}
