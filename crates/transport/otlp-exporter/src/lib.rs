//! otlp-exporter: data-plane transport port (OTLP metrics/logs, canonical
//! pprof, retry, batch, bounded local WAL).
//!
//! Collectors produce domain types only and never depend on Tonic/HTTP/disk
//! directly; this crate is a swappable adapter. Delivery is at-least-once:
//! every record gets a stable `record_id` at first generation, serialized into
//! the WAL and never regenerated on retry; the ACK cursor only advances after
//! the server explicitly accepts, and permanent errors land in dead-letter
//! state with the reason exposed.

pub mod exporter;
pub mod grpc;
pub mod http;
pub mod otlp;
pub mod transport;
pub mod wal;

pub use exporter::{AuthProbe, ExporterTelemetry, OtlpExporter, RetryPolicy, profile_query};

use host_observe::event::HostEvent;
use host_observe::metric::MetricRecord;
use host_observe::profile::ProfileArtifact;
use thiserror::Error;
use uuid::Uuid;

/// Export error, classified by recoverability for the WAL/retry layer.
#[derive(Debug, Error)]
pub enum ExportError {
    /// Transient error (network, 429, 5xx, timeout): retryable, record stays
    /// in the WAL.
    #[error("retryable export error: {detail}")]
    Retryable { detail: String },
    /// Permanent error (401/403, schema rejection, dead-letter): no retry.
    #[error("rejected export: {reason}")]
    Rejected { reason: String },
}

/// Data-plane export port. `node-observe` depends on this trait only.
pub trait Exporter: Send + Sync {
    /// Export a metric batch (`host-metrics` stream).
    fn export_metrics(&mut self, records: Vec<MetricRecord>) -> Result<(), ExportError>;

    /// Export an event batch (`host-events` stream).
    fn export_events(&mut self, events: Vec<HostEvent>) -> Result<(), ExportError>;

    /// Export a canonical pprof artifact (`payload` is the pprof bytes).
    fn export_profile(
        &mut self,
        artifact: &ProfileArtifact,
        payload: &[u8],
    ) -> Result<(), ExportError>;
}

/// Placeholder exporter: records success, performs no transport. Used for
/// assembly and contract tests; the production implementation (OTLP HTTP/gRPC
/// + WAL) is [`OtlpExporter`].
#[derive(Debug, Default)]
pub struct NoopExporter {
    /// Monotonic count of export calls, for wiring verification.
    pub export_count: u64,
    /// Size of the last exported batch (metrics/events respectively).
    pub last_batch_size: usize,
}

impl NoopExporter {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Exporter for NoopExporter {
    fn export_metrics(&mut self, records: Vec<MetricRecord>) -> Result<(), ExportError> {
        self.export_count += 1;
        self.last_batch_size = records.len();
        Ok(())
    }

    fn export_events(&mut self, events: Vec<HostEvent>) -> Result<(), ExportError> {
        self.export_count += 1;
        self.last_batch_size = events.len();
        Ok(())
    }

    fn export_profile(
        &mut self,
        _artifact: &ProfileArtifact,
        payload: &[u8],
    ) -> Result<(), ExportError> {
        self.export_count += 1;
        self.last_batch_size = payload.len();
        Ok(())
    }
}

/// Stable record id: generated once at first creation, serialized into the
/// WAL, unchanged across retries/replays.
pub type RecordId = Uuid;

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::resource::HostResource;

    fn resource() -> HostResource {
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
    }

    #[test]
    fn noop_exporter_accepts_all_signals() {
        let mut exporter = NoopExporter::new();
        let metric = MetricRecord::gauge(
            "molesignal_host_loadavg_1m",
            "loadavg",
            host_observe::metric::MetricValue::Float(0.5),
            1_000,
            resource(),
        );
        exporter.export_metrics(vec![metric]).expect("ok");
        exporter.export_events(Vec::new()).expect("empty batch ok");
        assert_eq!(exporter.export_count, 2);
    }
}
