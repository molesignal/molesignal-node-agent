//! OTLP/HTTP transport (compatibility fallback): POST binary protobuf to
//! the intake's `/api/v1/{metrics,logs}` endpoints with Bearer auth and
//! `stream-name` header — the same protocol the intake's axum routes accept.

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use prost::Message;
use std::sync::{Arc, RwLock};

use crate::transport::{OtlpTransport, TransportError, TransportErrorKind};

const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";

pub struct HttpTransport {
    client: reqwest::blocking::Client,
    /// Base URL, e.g. `https://intake.molesignal.example`.
    base: String,
    token: Arc<RwLock<String>>,
    metrics_stream: String,
    events_stream: String,
}

impl HttpTransport {
    pub fn new(
        base: &str,
        token: Arc<RwLock<String>>,
        metrics_stream: String,
        events_stream: String,
    ) -> Result<Self, TransportError> {
        let client = reqwest::blocking::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| TransportError::new(TransportErrorKind::InvalidArgument, e.to_string()))?;
        Ok(Self {
            client,
            base: base.trim_end_matches('/').to_string(),
            token,
            metrics_stream,
            events_stream,
        })
    }

    fn post(
        &self,
        path: &str,
        stream: &str,
        batch_id: &str,
        body: Vec<u8>,
    ) -> Result<(), TransportError> {
        let response = self
            .client
            .post(format!("{}{}", self.base, path))
            .header(
                "authorization",
                format!("Bearer {}", self.token.read().expect("token lock")),
            )
            .header("stream-name", stream)
            .header("molesignal-batch-id", batch_id)
            .header("content-type", CONTENT_TYPE_PROTOBUF)
            .body(body)
            .send()
            .map_err(classify_reqwest)?;

        classify_status(response.status())
    }
}

impl OtlpTransport for HttpTransport {
    fn send_metrics(
        &mut self,
        batch_id: &str,
        request: ExportMetricsServiceRequest,
    ) -> Result<(), TransportError> {
        let body = request.encode_to_vec();
        self.post("/api/v1/metrics", &self.metrics_stream, batch_id, body)
    }

    fn send_logs(
        &mut self,
        batch_id: &str,
        request: ExportLogsServiceRequest,
    ) -> Result<(), TransportError> {
        let body = request.encode_to_vec();
        self.post("/api/v1/logs", &self.events_stream, batch_id, body)
    }

    fn supports_profiles(&self) -> bool {
        true
    }

    fn send_profile(
        &mut self,
        query: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<(), TransportError> {
        let response = self
            .client
            .post(format!("{}/api/v1/profiles/intake", self.base))
            .query(query)
            .header(
                "authorization",
                format!("Bearer {}", self.token.read().expect("token lock")),
            )
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .map_err(classify_reqwest)?;
        classify_status(response.status())
    }
}

/// Map an HTTP status to the transport outcome.
fn classify_status(status: reqwest::StatusCode) -> Result<(), TransportError> {
    if status.is_success() {
        return Ok(());
    }
    let detail = format!("intake responded HTTP {status}");
    let kind = match status.as_u16() {
        401 => TransportErrorKind::Unauthorized,
        403 => TransportErrorKind::Forbidden,
        429 => TransportErrorKind::RateLimited,
        400 | 422 => TransportErrorKind::InvalidArgument,
        408 | 504 => TransportErrorKind::Timeout,
        _ if status.is_server_error() => TransportErrorKind::ServerError,
        _ => TransportErrorKind::InvalidArgument,
    };
    Err(TransportError::new(kind, detail))
}

fn classify_reqwest(e: reqwest::Error) -> TransportError {
    let kind = if e.is_timeout() {
        TransportErrorKind::Timeout
    } else if e.is_connect() {
        TransportErrorKind::Unavailable
    } else {
        TransportErrorKind::ServerError
    };
    TransportError::new(kind, e.to_string())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::*;

    /// One-shot intake: captures the raw request and answers `status`.
    fn intake(status: &'static str) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = conn.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    if buf.len() >= end + 4 + len || n == 0 {
                        break;
                    }
                }
            }
            conn.write_all(
                format!("HTTP/1.1 {status}\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}")
                    .as_bytes(),
            )
            .unwrap();
            buf
        });
        (base, handle)
    }

    fn transport(base: &str) -> HttpTransport {
        HttpTransport::new(
            base,
            Arc::new(RwLock::new("mspat-test".into())),
            "m".into(),
            "e".into(),
        )
        .unwrap()
    }

    #[test]
    fn profiles_post_to_the_pyroscope_intake_with_bearer_auth() {
        let (base, server) = intake("202 Accepted");
        let mut t = transport(&base);
        assert!(t.supports_profiles());
        let query = vec![
            ("name".to_string(), "web.cpu{host.id=h}".to_string()),
            ("format".to_string(), "pprof".to_string()),
        ];
        t.send_profile(&query, b"\x0a\x02pp".to_vec())
            .expect("accepted");
        let raw = server.join().unwrap();
        let text = String::from_utf8_lossy(&raw);
        let request_line = text.lines().next().unwrap();
        assert!(
            request_line.starts_with(
                "POST /api/v1/profiles/intake?name=web.cpu%7Bhost.id%3Dh%7D&format=pprof "
            ),
            "{request_line}"
        );
        assert!(
            text.to_ascii_lowercase()
                .contains("authorization: bearer mspat-test")
        );
        assert!(raw.ends_with(b"\x0a\x02pp"), "the pprof bytes are the body");
    }

    #[test]
    fn profile_rejections_map_to_permanent_errors() {
        let (base, server) = intake("403 Forbidden");
        let err = transport(&base)
            .send_profile(&[], b"x".to_vec())
            .unwrap_err();
        server.join().unwrap();
        assert_eq!(err.kind, TransportErrorKind::Forbidden);
        assert!(err.is_permanent());
    }
}
