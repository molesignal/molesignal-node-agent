//! Transport port: one wire call per encoded OTLP request, classified by
//! recoverability so the retry/fallback layer above can decide.

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use thiserror::Error;

/// Recoverability classification of a transport failure.
///
/// Maps 1:1 onto [`crate::ExportError`]: 401/403 and protocol rejections are
/// permanent; 429/5xx/timeouts/connection failures are retryable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportErrorKind {
    /// 401 — the token is missing/expired/revoked. Permanent for this token.
    Unauthorized,
    /// 403 — token lacks write permission (`metrics.write` or `logs.write`).
    Forbidden,
    /// 429 / gRPC resource_exhausted — retry with backoff.
    RateLimited,
    /// Timeout / deadline exceeded — retry with backoff.
    Timeout,
    /// Connection-level failure (DNS, refused, gRPC unavailable).
    Unavailable,
    /// 400/422 / invalid_argument — the payload itself was rejected.
    InvalidArgument,
    /// 5xx or unclassified server failure — retry with backoff.
    ServerError,
}

#[derive(Debug, Error)]
#[error("{kind:?} transport failure: {detail}")]
pub struct TransportError {
    pub kind: TransportErrorKind,
    pub detail: String,
}

impl TransportError {
    pub fn new(kind: TransportErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    /// Permanent for the current token/payload: no retry, no fallback.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self.kind,
            TransportErrorKind::Unauthorized
                | TransportErrorKind::Forbidden
                | TransportErrorKind::InvalidArgument
        )
    }

    /// Connection-level failure where an HTTP fallback could still succeed.
    pub fn is_fallback_candidate(&self) -> bool {
        matches!(
            self.kind,
            TransportErrorKind::Unavailable | TransportErrorKind::Timeout
        )
    }
}

/// One OTLP wire transport (gRPC primary, HTTP fallback — same shape, both
/// implementations classified with [`TransportError`]).
///
/// `batch_id` is the stable idempotency key for this batch (UUIDv7,
/// generated once when the batch first enters the WAL): transports attach it
/// as the `molesignal-batch-id` metadata/header so a deduplicating intake
/// can drop replays of an already-committed batch.
pub trait OtlpTransport: Send + Sync {
    fn send_metrics(
        &mut self,
        batch_id: &str,
        request: ExportMetricsServiceRequest,
    ) -> Result<(), TransportError>;

    fn send_logs(
        &mut self,
        batch_id: &str,
        request: ExportLogsServiceRequest,
    ) -> Result<(), TransportError>;

    /// The transport can reach the profile intake (HTTP only; gRPC carries
    /// OTLP metrics/logs).
    fn supports_profiles(&self) -> bool {
        false
    }

    /// Upload a pprof profile to the Pyroscope-compatible intake with the
    /// given query (`name`, `format`, `from`, `until`).
    fn send_profile(
        &mut self,
        _query: &[(String, String)],
        _body: Vec<u8>,
    ) -> Result<(), TransportError> {
        Err(TransportError::new(
            TransportErrorKind::InvalidArgument,
            "this transport cannot send profiles",
        ))
    }
}

/// Fake transport for tests: a scripted sequence of outcomes.
#[cfg(test)]
pub(crate) mod test_transport {
    use super::*;

    pub struct ScriptedTransport {
        pub outcomes: std::collections::VecDeque<Result<(), TransportError>>,
        pub metric_calls: u64,
        pub log_calls: u64,
        pub profiles: Vec<(Vec<(String, String)>, usize)>,
        pub http_like: bool,
    }

    impl ScriptedTransport {
        pub fn new(outcomes: Vec<Result<(), TransportError>>) -> Self {
            Self {
                outcomes: outcomes.into(),
                metric_calls: 0,
                log_calls: 0,
                profiles: Vec::new(),
                http_like: false,
            }
        }

        fn next(&mut self) -> Result<(), TransportError> {
            self.outcomes.pop_front().unwrap_or(Err(TransportError::new(
                TransportErrorKind::Unavailable,
                "script exhausted",
            )))
        }
    }

    impl OtlpTransport for ScriptedTransport {
        fn send_metrics(
            &mut self,
            _batch_id: &str,
            _request: ExportMetricsServiceRequest,
        ) -> Result<(), TransportError> {
            self.metric_calls += 1;
            self.next()
        }

        fn send_logs(
            &mut self,
            _batch_id: &str,
            _request: ExportLogsServiceRequest,
        ) -> Result<(), TransportError> {
            self.log_calls += 1;
            self.next()
        }

        fn supports_profiles(&self) -> bool {
            self.http_like
        }

        fn send_profile(
            &mut self,
            query: &[(String, String)],
            body: Vec<u8>,
        ) -> Result<(), TransportError> {
            self.profiles.push((query.to_vec(), body.len()));
            self.next()
        }
    }
}
