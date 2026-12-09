//! OTLP/gRPC transport (production default): standard
//! `opentelemetry.proto.collector.metrics/logs.v1` export services with
//! Bearer auth and `stream-name` metadata, matching the MoleSignal intake's
//! gRPC endpoint (4317 by default).

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_client::MetricsServiceClient;
use std::sync::{Arc, RwLock};
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;

use crate::transport::{OtlpTransport, TransportError, TransportErrorKind};

/// Connect to the intake's gRPC endpoint and return ready clients.
///
/// The bearer token and stream name are attached as metadata on every call
/// (the intake resolves the stream from `stream-name` metadata; auth is a
/// `mspat-` API token checked against `metrics.write` for metrics and
/// `logs.write` for logs).
pub struct GrpcTransport {
    metrics: MetricsServiceClient<Channel>,
    logs: LogsServiceClient<Channel>,
    token: Arc<RwLock<String>>,
    metrics_stream: String,
    events_stream: String,
    /// Handle of the exporter-owned runtime (kept alive by the exporter).
    runtime: tokio::runtime::Handle,
}

impl GrpcTransport {
    /// Connect inside the given runtime and build the transport.
    pub fn connect(
        runtime: &tokio::runtime::Runtime,
        endpoint: &str,
        token: Arc<RwLock<String>>,
        metrics_stream: String,
        events_stream: String,
    ) -> Result<Self, TransportError> {
        // connect_lazy: the channel must not fail agent startup when the
        // intake is offline; connection attempts happen in the background
        // and surface as transport errors on the first RPC (where the
        // retry/fallback layer handles them).
        let endpoint = tonic::transport::Endpoint::from_shared(endpoint.to_string())
            .map_err(|e| TransportError::new(TransportErrorKind::InvalidArgument, e.to_string()))?;
        let channel = runtime.block_on(async {
            endpoint
                .connect_timeout(std::time::Duration::from_secs(10))
                .connect_lazy()
        });

        Ok(Self {
            metrics: MetricsServiceClient::new(channel.clone()),
            logs: LogsServiceClient::new(channel),
            token,
            metrics_stream,
            events_stream,
            runtime: runtime.handle().clone(),
        })
    }

    fn metadata(
        &self,
        stream: &str,
        batch_id: &str,
    ) -> Result<Vec<(&'static str, MetadataValue<tonic::metadata::Ascii>)>, TransportError> {
        let auth = MetadataValue::try_from(format!(
            "Bearer {}",
            self.token.read().expect("token lock")
        ))
        .map_err(|e| TransportError::new(TransportErrorKind::InvalidArgument, e.to_string()))?;
        let stream = MetadataValue::try_from(stream.to_string())
            .map_err(|e| TransportError::new(TransportErrorKind::InvalidArgument, e.to_string()))?;
        let batch = MetadataValue::try_from(batch_id.to_string())
            .map_err(|e| TransportError::new(TransportErrorKind::InvalidArgument, e.to_string()))?;
        Ok(vec![
            ("authorization", auth),
            ("stream-name", stream),
            ("molesignal-batch-id", batch),
        ])
    }
}

impl OtlpTransport for GrpcTransport {
    fn send_metrics(
        &mut self,
        batch_id: &str,
        request: ExportMetricsServiceRequest,
    ) -> Result<(), TransportError> {
        let md = self.metadata(&self.metrics_stream, batch_id)?;
        self.runtime
            .block_on(async {
                let mut req = tonic::Request::new(request);
                for (key, value) in md {
                    req.metadata_mut().insert(key, value);
                }
                self.metrics.export(req).await
            })
            .map(|_| ())
            .map_err(classify_tonic)
    }

    fn send_logs(
        &mut self,
        batch_id: &str,
        request: ExportLogsServiceRequest,
    ) -> Result<(), TransportError> {
        let md = self.metadata(&self.events_stream, batch_id)?;
        self.runtime
            .block_on(async {
                let mut req = tonic::Request::new(request);
                for (key, value) in md {
                    req.metadata_mut().insert(key, value);
                }
                self.logs.export(req).await
            })
            .map(|_| ())
            .map_err(classify_tonic)
    }
}

/// Classify a tonic status into the transport error taxonomy.
/// tonic reports connection-level failures after connect (HTTP/2
/// handshake against a non-gRPC server, connection reset) as
/// `Code::Unknown` "transport error" with a `tonic::transport::Error`
/// source. Those are connection failures where the HTTP fallback can
/// still succeed, not server errors.
fn is_transport_failure(status: &tonic::Status) -> bool {
    use std::error::Error as _;
    if status.code() != tonic::Code::Unknown {
        return false;
    }
    let mut source = status.source();
    while let Some(err) = source {
        if err.downcast_ref::<tonic::transport::Error>().is_some() {
            return true;
        }
        source = err.source();
    }
    status.message() == "transport error"
}

/// The endpoint answered, but not as an OTLP gRPC service: a plain HTTP
/// server speaking h2c (tonic maps its status code, e.g. 404, and reports
/// the missing `grpc-status`), or a gRPC server without the OTLP service
/// (`Unimplemented`). The same host's HTTP intake may still serve the
/// batch, so this is a fallback case, not a server error.
fn is_not_otlp_grpc(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Unimplemented
        || status.message().contains("grpc-status header missing")
}

fn classify_tonic(status: tonic::Status) -> TransportError {
    use tonic::Code;
    if is_transport_failure(&status) || is_not_otlp_grpc(&status) {
        return TransportError::new(
            TransportErrorKind::Unavailable,
            status.message().to_string(),
        );
    }
    let kind = match status.code() {
        Code::Unauthenticated => TransportErrorKind::Unauthorized,
        Code::PermissionDenied => TransportErrorKind::Forbidden,
        Code::ResourceExhausted => TransportErrorKind::RateLimited,
        Code::DeadlineExceeded => TransportErrorKind::Timeout,
        Code::Unavailable => TransportErrorKind::Unavailable,
        Code::InvalidArgument | Code::FailedPrecondition | Code::NotFound | Code::OutOfRange => {
            TransportErrorKind::InvalidArgument
        }
        _ => TransportErrorKind::ServerError,
    };
    TransportError::new(kind, status.message().to_string())
}

#[cfg(test)]
mod classify_tests {
    use super::*;

    #[test]
    fn transport_level_unknown_is_unavailable() {
        let err = classify_tonic(tonic::Status::unknown("transport error"));
        assert_eq!(err.kind, TransportErrorKind::Unavailable);
        assert!(err.is_fallback_candidate());
    }

    /// A MoleSignal HTTP port (h2c) answers gRPC with HTTP 404: the batch
    /// must go to the HTTP fallback, not loop on gRPC retries.
    #[test]
    fn non_grpc_http_answers_fall_back() {
        let err = classify_tonic(tonic::Status::new(
            tonic::Code::Unimplemented,
            "grpc-status header missing, mapped from HTTP status code 404",
        ));
        assert!(err.is_fallback_candidate(), "{err:?}");
        let err = classify_tonic(tonic::Status::new(
            tonic::Code::Internal,
            "grpc-status header missing, mapped from HTTP status code 500",
        ));
        assert!(err.is_fallback_candidate(), "{err:?}");
        assert!(
            classify_tonic(tonic::Status::unimplemented("no MetricsService"))
                .is_fallback_candidate()
        );
    }

    #[test]
    fn server_statuses_keep_their_classes() {
        let kind = |s: tonic::Status| classify_tonic(s).kind;
        assert_eq!(
            kind(tonic::Status::unknown("boom in handler")),
            TransportErrorKind::ServerError
        );
        assert_eq!(
            kind(tonic::Status::unauthenticated("bad token")),
            TransportErrorKind::Unauthorized
        );
        assert_eq!(
            kind(tonic::Status::permission_denied("no metrics.write")),
            TransportErrorKind::Forbidden
        );
        assert_eq!(
            kind(tonic::Status::unavailable("down")),
            TransportErrorKind::Unavailable
        );
    }
}
