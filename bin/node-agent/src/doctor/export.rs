//! Export checks: endpoint reachability, token file and a real auth probe
//! (empty OTLP metrics + logs requests with the configured token). The
//! token value never enters a detail string; `run_checks` additionally
//! scrubs it from every detail as a last line of defence.

use std::net::TcpStream;
use std::time::{Duration, Instant};

use otlp_exporter::transport::{TransportError, TransportErrorKind};

use super::{Check, Status, redact};
use crate::config::AgentConfig;

/// Prefix of MoleSignal API tokens (public format, not a secret).
const TOKEN_PREFIX: &str = "mspat-";
/// Upper bound on the auth probe's wire timeout.
const PROBE_TIMEOUT_MS: u64 = 10_000;

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

/// TCP reachability of the endpoint; true when reachable.
pub(super) fn endpoint(config: &AgentConfig, checks: &mut Vec<Check>) -> bool {
    use std::net::ToSocketAddrs;

    let url = match url::Url::parse(&config.export.endpoint) {
        Ok(url) => url,
        Err(err) => {
            checks.push(check(
                "endpoint",
                Status::Fail,
                format!("invalid endpoint URL: {err}"),
            ));
            return false;
        }
    };
    let Some(host) = url.host_str() else {
        checks.push(check("endpoint", Status::Fail, "endpoint URL has no host"));
        return false;
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        checks.push(check(
            "endpoint",
            Status::Fail,
            format!("cannot resolve {host}:{port}"),
        ));
        return false;
    };
    let mut last_error = None;
    let start = Instant::now();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(_) => {
                checks.push(check(
                    "endpoint",
                    Status::Pass,
                    format!("{host}:{port} reachable in {:?}", start.elapsed()),
                ));
                return true;
            }
            Err(err) => last_error = Some(err),
        }
    }
    checks.push(check(
        "endpoint",
        Status::Fail,
        format!(
            "cannot connect to {host}:{port}: {}",
            last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no addresses".into())
        ),
    ));
    false
}

/// Token file: present, regular, private, non-empty, well-formed. Returns
/// the token (trimmed, like the agent reads it) when usable.
pub(super) fn token(config: &AgentConfig, checks: &mut Vec<Check>) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    let path = config.export.token_path.as_path();
    let meta = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => {
            checks.push(check(
                "token",
                Status::Fail,
                format!("{} is not a regular file", redact(path)),
            ));
            return None;
        }
        Err(err) => {
            checks.push(check(
                "token",
                Status::Fail,
                format!("cannot stat {}: {err}", redact(path)),
            ));
            return None;
        }
    };
    let token = match std::fs::read_to_string(path) {
        Ok(content) => content.trim().to_string(),
        Err(err) => {
            checks.push(check(
                "token",
                Status::Fail,
                format!("cannot read {}: {err}", redact(path)),
            ));
            return None;
        }
    };
    if token.is_empty() {
        checks.push(check(
            "token",
            Status::Fail,
            format!("{} is empty", redact(path)),
        ));
        return None;
    }
    let mode = meta.permissions().mode() & 0o777;
    let mut problems = Vec::new();
    if mode & 0o077 != 0 {
        problems.push(format!(
            "readable by group/others (mode {mode:#o}, expected 0600)"
        ));
    }
    if !token.starts_with(TOKEN_PREFIX) {
        problems.push(format!(
            "does not look like a MoleSignal API token ({TOKEN_PREFIX}…)"
        ));
    }
    if token.chars().any(char::is_whitespace) {
        problems.push("contains embedded whitespace".into());
    }
    if problems.is_empty() {
        checks.push(check(
            "token",
            Status::Pass,
            format!(
                "{} (mode {mode:#o}, {} chars)",
                redact(path),
                token.chars().count()
            ),
        ));
    } else {
        checks.push(check(
            "token",
            Status::Warn,
            format!("{}: {}", redact(path), problems.join("; ")),
        ));
    }
    Some(token)
}

/// Verdict of one probed stream.
fn verdict(stream: &str, scope: &str, result: &Result<(), TransportError>) -> (Status, String) {
    let Err(err) = result else {
        return (Status::Pass, format!("{stream} accepted"));
    };
    match err.kind {
        TransportErrorKind::Unauthorized => (
            Status::Fail,
            format!("{stream}: token rejected (401: missing, expired or revoked)"),
        ),
        TransportErrorKind::Forbidden => (
            Status::Fail,
            format!("{stream}: token lacks `{scope}` (403)"),
        ),
        // The request passed authentication and failed payload validation.
        TransportErrorKind::InvalidArgument => (
            Status::Pass,
            format!("{stream} authenticated (empty probe rejected as payload)"),
        ),
        TransportErrorKind::RateLimited => (
            Status::Warn,
            format!("{stream}: rate limited, auth not verified"),
        ),
        TransportErrorKind::Timeout | TransportErrorKind::Unavailable => (
            Status::Warn,
            format!(
                "{stream}: intake unreachable, auth not verified ({})",
                err.detail
            ),
        ),
        TransportErrorKind::ServerError => (
            Status::Warn,
            format!("{stream}: server error, auth not verified ({})", err.detail),
        ),
    }
}

/// Real auth probe through the agent's own transports (gRPC, HTTP
/// fallback): an empty metrics and an empty logs request with the token.
pub(super) fn auth(config: &AgentConfig, token: &str, checks: &mut Vec<Check>) {
    let retry = otlp_exporter::RetryPolicy {
        initial_backoff_ms: 1,
        max_backoff_ms: 1,
        max_attempts: 1,
        timeout_ms: config.export.timeout_ms.min(PROBE_TIMEOUT_MS),
    };
    let mut exporter = match otlp_exporter::OtlpExporter::connect(
        &config.export.endpoint,
        config.export.http_endpoint.as_deref(),
        token.to_string(),
        config.export.stream_name.clone(),
        config.export.events_stream_name.clone(),
        1,
        retry,
    ) {
        Ok(exporter) => exporter,
        Err(err) => {
            checks.push(check(
                "auth",
                Status::Fail,
                format!("exporter setup failed: {err}"),
            ));
            return;
        }
    };
    let probe = exporter.probe_auth();
    let verdicts = [
        verdict(
            &format!("metrics stream {:?}", config.export.stream_name),
            "metrics.write",
            &probe.metrics,
        ),
        verdict(
            &format!("events stream {:?}", config.export.events_stream_name),
            "logs.write",
            &probe.logs,
        ),
    ];
    let status = verdicts
        .iter()
        .map(|(s, _)| *s)
        .max_by_key(|s| match s {
            Status::Fail => 3,
            Status::Warn => 2,
            _ => 1,
        })
        .unwrap_or(Status::Pass);
    let via = if probe.via_fallback {
        "HTTP fallback"
    } else {
        "gRPC"
    };
    let details: Vec<&str> = verdicts.iter().map(|(_, d)| d.as_str()).collect();
    checks.push(check(
        "auth",
        status,
        format!("via {via}: {}", details.join("; ")),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_classify_auth_failures() {
        let err = |kind| Err(TransportError::new(kind, "detail"));
        assert_eq!(verdict("m", "metrics.write", &Ok(())).0, Status::Pass);
        let (s, d) = verdict("m", "metrics.write", &err(TransportErrorKind::Unauthorized));
        assert_eq!(s, Status::Fail);
        assert!(d.contains("401"));
        let (s, d) = verdict("l", "logs.write", &err(TransportErrorKind::Forbidden));
        assert_eq!(s, Status::Fail);
        assert!(d.contains("`logs.write`"));
        assert_eq!(
            verdict("m", "x", &err(TransportErrorKind::InvalidArgument)).0,
            Status::Pass,
            "authenticated, payload rejected"
        );
        assert_eq!(
            verdict("m", "x", &err(TransportErrorKind::Unavailable)).0,
            Status::Warn
        );
        assert_eq!(
            verdict("m", "x", &err(TransportErrorKind::RateLimited)).0,
            Status::Warn
        );
    }

    fn config_with_token(content: &str, mode: u32) -> (tempfile::TempDir, AgentConfig) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut config = AgentConfig::default();
        config.export.token_path = crate::config::SensitivePath::new(path);
        (dir, config)
    }

    #[test]
    fn token_content_checks_never_print_the_token() {
        let secret = "mspat-s3cr3t-v4lu3";
        let (_d, config) = config_with_token(&format!("{secret}\n"), 0o600);
        let mut checks = Vec::new();
        assert_eq!(token(&config, &mut checks).as_deref(), Some(secret));
        assert_eq!(checks[0].status, Status::Pass, "{}", checks[0].detail);
        assert!(!checks[0].detail.contains("s3cr3t"));

        let (_d, config) = config_with_token("not-a-token", 0o644);
        let mut checks = Vec::new();
        token(&config, &mut checks);
        assert_eq!(checks[0].status, Status::Warn);
        assert!(checks[0].detail.contains("mode 0o644"));
        assert!(checks[0].detail.contains("mspat-"));
        assert!(!checks[0].detail.contains("not-a-token"));

        let (_d, config) = config_with_token("  \n", 0o600);
        let mut checks = Vec::new();
        assert!(token(&config, &mut checks).is_none());
        assert_eq!(checks[0].status, Status::Fail);
    }
}
