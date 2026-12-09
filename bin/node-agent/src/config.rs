//! Typed agent configuration from `MS_*` env vars plus built-in
//! defaults, strictly validated before startup.
//!
//! No config file is supported (env-only standalone config). Validation
//! rejects malformed endpoints, token paths, spool quotas and collector
//! names up front, plus contradictory rules (negative values, overflow, a
//! name in both allow and deny). Secrets never appear in logs or error
//! text.

use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

/// Reserved for future managed-mode config revisions; env-only standalone
/// config is always at this level.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

const ENV_PREFIX: &str = "MS_";

/// String that must never be logged or printed (bearer token content).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Path that may be sensitive; logs show only the file name, never the full
/// path components.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SensitivePath(PathBuf);

impl SensitivePath {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl fmt::Debug for SensitivePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.file_name() {
            Some(name) => write!(f, "…/{}", name.to_string_lossy()),
            None => write!(f, "…"),
        }
    }
}

/// Disk-full behaviour for the local spool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskFullPolicy {
    /// Drop records, count them and emit a health event (never silent).
    DropWithHealthEvent,
    /// Block producers until space is available.
    Reject,
}

impl std::str::FromStr for DiskFullPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "drop_with_health_event" => Ok(Self::DropWithHealthEvent),
            "reject" => Ok(Self::Reject),
            _ => Err(format!(
                "must be `drop_with_health_event` or `reject` (got {s:?})"
            )),
        }
    }
}

/// Global agent settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSection {
    pub log_level: String,
    /// `text` or `json` output.
    pub log_format: String,
    /// Loopback listen address for health/readiness.
    pub health_addr: String,
    /// State directory (WAL, identity, spool) — mode 0700 enforced by doctor.
    pub state_dir: PathBuf,
    /// Bounded shutdown window in milliseconds.
    pub shutdown_timeout_ms: u64,
}

/// Export configuration (OTLP endpoint, auth token, batching, retry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSection {
    /// OTLP HTTP/gRPC intake endpoint, `http(s)://`.
    pub endpoint: String,
    /// HTTP API base for the HTTP fallback and profile uploads when it is
    /// not the gRPC endpoint (`MS_HTTP_ENDPOINT`; MoleSignal: OTLP gRPC on
    /// 4317, HTTP on 5080). `None`: `endpoint`.
    pub http_endpoint: Option<String>,
    /// Path to the bearer token file (must exist, mode 0600).
    pub token_path: SensitivePath,
    /// Metric stream name (`host-metrics`).
    pub stream_name: String,
    /// Event stream name (`host-events`); events route to their own stream.
    pub events_stream_name: String,
    pub timeout_ms: u64,
    pub batch_max_records: u64,
    pub retry_initial_backoff_ms: u64,
    pub retry_max_backoff_ms: u64,
    pub retry_max_attempts: u64,
}

/// Local spool (bounded segment WAL) settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolSection {
    pub dir: PathBuf,
    /// Total spool budget in bytes (hard bound on disk usage).
    pub quota_bytes: u64,
    /// Single segment size; must not exceed the quota.
    pub segment_bytes: u64,
    pub max_retention_hours: u64,
    pub disk_full_policy: DiskFullPolicy,
}

/// Collector allowlist/denylist. Empty `allow` means "all defaults".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectorsSection {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

/// Root agent configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentConfig {
    pub agent: AgentSection,
    pub export: ExportSection,
    pub spool: SpoolSection,
    pub collectors: CollectorsSection,
    pub collector_options: crate::config_options::CollectorOptionsSection,
    /// Managed mode (`MS_CONTROL_*`); off unless an endpoint is set.
    pub managed: crate::managed::ManagedSection,
}

impl Default for AgentSection {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            log_format: "text".into(),
            health_addr: "127.0.0.1:9102".into(),
            state_dir: PathBuf::from("/var/lib/molesignal-node-agent"),
            shutdown_timeout_ms: 10_000,
        }
    }
}

impl Default for ExportSection {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            http_endpoint: None,
            token_path: SensitivePath(PathBuf::new()),
            stream_name: "host-metrics".into(),
            events_stream_name: "host-events".into(),
            timeout_ms: 30_000,
            batch_max_records: 1_000,
            retry_initial_backoff_ms: 500,
            retry_max_backoff_ms: 60_000,
            retry_max_attempts: 5,
        }
    }
}

impl Default for SpoolSection {
    fn default() -> Self {
        Self {
            dir: PathBuf::new(),
            quota_bytes: 1 << 30,        // 1 GiB
            segment_bytes: 16 << 20,     // 16 MiB
            max_retention_hours: 24 * 7, // 1 week
            disk_full_policy: DiskFullPolicy::DropWithHealthEvent,
        }
    }
}

/// A single configuration problem with an actionable hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Config field, e.g. `export.endpoint`.
    pub field: String,
    pub message: String,
}

impl ConfigError {
    pub(crate) fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ConfigError {}

impl AgentConfig {
    /// Load from the process env and validate. Fails on any problem — the
    /// agent never starts with an invalid configuration.
    pub fn load() -> Result<AgentConfig, Vec<ConfigError>> {
        Self::load_with_env(&|key| env::var(key).ok())
    }

    /// Load for local collection only (`snapshot`): export settings
    /// (endpoint, token) may be absent; everything else is validated.
    pub fn load_for_collection() -> Result<AgentConfig, Vec<ConfigError>> {
        Self::load_for_collection_with_env(&|key| env::var(key).ok())
    }

    fn load_for_collection_with_env(
        getenv: &dyn Fn(&str) -> Option<String>,
    ) -> Result<AgentConfig, Vec<ConfigError>> {
        match Self::load_with_env(getenv) {
            Ok(config) => Ok(config),
            Err(errors) => {
                let blocking: Vec<ConfigError> = errors
                    .into_iter()
                    .filter(|e| !e.field.starts_with("export"))
                    .collect();
                if blocking.is_empty() {
                    let mut config = AgentConfig::default();
                    // Re-apply the overrides; only export problems remain.
                    let _ = config.apply_env_overrides(getenv);
                    Ok(config)
                } else {
                    Err(blocking)
                }
            }
        }
    }

    fn load_with_env(
        getenv: &dyn Fn(&str) -> Option<String>,
    ) -> Result<AgentConfig, Vec<ConfigError>> {
        let mut config = AgentConfig::default();
        let mut errors = config.apply_env_overrides(getenv);
        if let Err(validation) = config.validate() {
            errors.extend(validation);
        }
        if errors.is_empty() {
            Ok(config)
        } else {
            Err(errors)
        }
    }

    /// Apply `MS_*` env overrides. Unparseable values become errors —
    /// the raw env value is never logged.
    fn apply_env_overrides(&mut self, getenv: &dyn Fn(&str) -> Option<String>) -> Vec<ConfigError> {
        let mut errors = Vec::new();
        let get = |name: &str| getenv(&format!("{ENV_PREFIX}{name}"));

        if let Some(v) = get("LOG_LEVEL") {
            self.agent.log_level = v;
        }
        if let Some(v) = get("LOG_FORMAT") {
            self.agent.log_format = v;
        }
        if let Some(v) = get("HEALTH_ADDR") {
            self.agent.health_addr = v;
        }
        if let Some(v) = get("STATE_DIR") {
            self.agent.state_dir = PathBuf::from(v);
        }
        if let Some(v) = get("SHUTDOWN_TIMEOUT_MS") {
            match v.parse::<u64>() {
                Ok(n) => self.agent.shutdown_timeout_ms = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_SHUTDOWN_TIMEOUT_MS",
                    format!("not a u64: {v:?}"),
                )),
            }
        }

        if let Some(v) = get("ENDPOINT") {
            self.export.endpoint = v;
        }
        if let Some(v) = get("HTTP_ENDPOINT") {
            self.export.http_endpoint = (!v.is_empty()).then_some(v);
        }
        if let Some(v) = get("TOKEN_PATH") {
            self.export.token_path = SensitivePath(PathBuf::from(v));
        }
        if let Some(v) = get("STREAM_NAME") {
            self.export.stream_name = v;
        }
        if let Some(v) = get("STREAM_EVENTS") {
            self.export.events_stream_name = v;
        }
        if let Some(v) = get("EXPORT_TIMEOUT_MS") {
            match v.parse::<u64>() {
                Ok(n) => self.export.timeout_ms = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_EXPORT_TIMEOUT_MS",
                    format!("not a u64: {v:?}"),
                )),
            }
        }
        if let Some(v) = get("BATCH_MAX_RECORDS") {
            match v.parse::<u64>() {
                Ok(n) => self.export.batch_max_records = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_BATCH_MAX_RECORDS",
                    format!("not a u64: {v:?}"),
                )),
            }
        }
        if let Some(v) = get("RETRY_INITIAL_BACKOFF_MS") {
            match v.parse::<u64>() {
                Ok(n) => self.export.retry_initial_backoff_ms = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_RETRY_INITIAL_BACKOFF_MS",
                    format!("not a u64: {v:?}"),
                )),
            }
        }
        if let Some(v) = get("RETRY_MAX_BACKOFF_MS") {
            match v.parse::<u64>() {
                Ok(n) => self.export.retry_max_backoff_ms = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_RETRY_MAX_BACKOFF_MS",
                    format!("not a u64: {v:?}"),
                )),
            }
        }
        if let Some(v) = get("RETRY_MAX_ATTEMPTS") {
            match v.parse::<u64>() {
                Ok(n) => self.export.retry_max_attempts = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_RETRY_MAX_ATTEMPTS",
                    format!("not a u64: {v:?}"),
                )),
            }
        }

        if let Some(v) = get("SPOOL_DIR") {
            self.spool.dir = PathBuf::from(v);
        }
        if let Some(v) = get("SPOOL_QUOTA_BYTES") {
            match v.parse::<u64>() {
                Ok(n) => self.spool.quota_bytes = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_SPOOL_QUOTA_BYTES",
                    format!("not a u64: {v:?}"),
                )),
            }
        }
        if let Some(v) = get("SPOOL_SEGMENT_BYTES") {
            match v.parse::<u64>() {
                Ok(n) => self.spool.segment_bytes = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_SPOOL_SEGMENT_BYTES",
                    format!("not a u64: {v:?}"),
                )),
            }
        }
        if let Some(v) = get("SPOOL_MAX_RETENTION_HOURS") {
            match v.parse::<u64>() {
                Ok(n) => self.spool.max_retention_hours = n,
                Err(_) => errors.push(ConfigError::new(
                    "MS_SPOOL_MAX_RETENTION_HOURS",
                    format!("not a u64: {v:?}"),
                )),
            }
        }
        if let Some(v) = get("SPOOL_DISK_FULL_POLICY") {
            match v.parse::<DiskFullPolicy>() {
                Ok(p) => self.spool.disk_full_policy = p,
                Err(_) => errors.push(ConfigError::new(
                    "MS_SPOOL_DISK_FULL_POLICY",
                    "must be `drop_with_health_event` or `reject`",
                )),
            }
        }

        self.collector_options.apply_env(&get, &mut errors);
        self.managed.apply_env(&get, &mut errors);

        // Comma-separated collector lists.
        if let Some(v) = get("COLLECTORS_ALLOW") {
            self.collectors.allow = split_list(&v);
        }
        if let Some(v) = get("COLLECTORS_DENY") {
            self.collectors.deny = split_list(&v);
        }

        errors
    }

    /// Strict semantic validation; collects every problem found.
    pub fn validate(&self) -> Result<(), Vec<ConfigError>> {
        let mut errors = Vec::new();
        self.collector_options.validate(&mut errors);
        self.managed.validate(&mut errors);

        // agent
        if !matches!(
            self.agent.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            errors.push(ConfigError::new(
                "agent.log_level",
                "must be one of trace/debug/info/warn/error",
            ));
        }
        if !matches!(self.agent.log_format.as_str(), "text" | "json") {
            errors.push(ConfigError::new(
                "agent.log_format",
                "must be `text` or `json`",
            ));
        }
        if !valid_listen_addr(&self.agent.health_addr) {
            errors.push(ConfigError::new(
                "agent.health_addr",
                format!(
                    "must be a loopback host:port (got {:?}); health endpoints only bind on loopback",
                    self.agent.health_addr
                ),
            ));
        }
        if self.agent.state_dir.as_os_str().is_empty() {
            errors.push(ConfigError::new("agent.state_dir", "must not be empty"));
        }
        if self.agent.shutdown_timeout_ms == 0 {
            errors.push(ConfigError::new(
                "agent.shutdown_timeout_ms",
                "must be > 0 (bounded shutdown window)",
            ));
        }

        // export
        if self.export.endpoint.is_empty() {
            errors.push(ConfigError::new(
                "export.endpoint",
                "required (set MS_ENDPOINT, e.g. https://intake.molesignal.example)",
            ));
        } else {
            match Url::parse(&self.export.endpoint) {
                Ok(url) if matches!(url.scheme(), "http" | "https") && url.host_str().is_some() => {
                }
                _ => errors.push(ConfigError::new(
                    "export.endpoint",
                    format!(
                        "invalid http(s) URL (got {:?})",
                        redact_endpoint(&self.export.endpoint)
                    ),
                )),
            }
        }
        if let Some(http) = &self.export.http_endpoint {
            match Url::parse(http) {
                Ok(url) if matches!(url.scheme(), "http" | "https") && url.host_str().is_some() => {
                }
                _ => errors.push(ConfigError::new(
                    "export.http_endpoint",
                    format!("invalid http(s) URL (got {:?})", redact_endpoint(http)),
                )),
            }
        }
        if self.export.token_path.as_path().as_os_str().is_empty() {
            errors.push(ConfigError::new(
                "export.token_path",
                "required: set MS_TOKEN_PATH to the bearer token file",
            ));
        } else {
            check_token_file(
                self.export.token_path.as_path(),
                "export.token_path",
                &mut errors,
            );
        }
        if !valid_ident(&self.export.stream_name) {
            errors.push(ConfigError::new(
                "export.stream_name",
                format!(
                    "must be a lowercase identifier (got {:?})",
                    self.export.stream_name
                ),
            ));
        }
        if self.export.timeout_ms == 0 {
            errors.push(ConfigError::new("export.timeout_ms", "must be > 0"));
        }
        if self.export.batch_max_records == 0 || self.export.batch_max_records > 100_000 {
            errors.push(ConfigError::new(
                "export.batch_max_records",
                "must be in 1..=100000",
            ));
        }
        if self.export.retry_initial_backoff_ms == 0 {
            errors.push(ConfigError::new(
                "export.retry_initial_backoff_ms",
                "must be > 0",
            ));
        }
        if self.export.retry_max_backoff_ms == 0 {
            errors.push(ConfigError::new(
                "export.retry_max_backoff_ms",
                "must be > 0",
            ));
        }
        if self.export.retry_max_backoff_ms < self.export.retry_initial_backoff_ms {
            errors.push(ConfigError::new(
                "export.retry_max_backoff_ms",
                "must not be smaller than retry_initial_backoff_ms",
            ));
        }
        if self.export.retry_max_attempts == 0 || self.export.retry_max_attempts > 100 {
            errors.push(ConfigError::new(
                "export.retry_max_attempts",
                "must be in 1..=100",
            ));
        }

        // spool
        if self.spool.quota_bytes == 0 {
            errors.push(ConfigError::new("spool.quota_bytes", "must be > 0"));
        }
        if self.spool.segment_bytes == 0 {
            errors.push(ConfigError::new("spool.segment_bytes", "must be > 0"));
        }
        if self.spool.segment_bytes > self.spool.quota_bytes {
            errors.push(ConfigError::new(
                "spool.segment_bytes",
                "must not exceed spool.quota_bytes",
            ));
        }
        if self.spool.max_retention_hours == 0 {
            errors.push(ConfigError::new("spool.max_retention_hours", "must be > 0"));
        }

        // collectors: identifier shape, no allow/deny overlap
        let mut names = self
            .collectors
            .allow
            .iter()
            .chain(self.collectors.deny.iter());
        if let Some(bad) = names.find(|n| !valid_collector_name(n)) {
            errors.push(ConfigError::new(
                "collectors",
                format!("invalid collector name {bad:?} (lowercase letters, digits, `_`, `-`)"),
            ));
        }
        if let Some(name) = overlap(&self.collectors.allow, &self.collectors.deny) {
            errors.push(ConfigError::new(
                "collectors",
                format!("{name:?} appears in both allow and deny"),
            ));
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

/// token_path must exist and be a regular file with mode 0600 (owner only).
#[cfg(unix)]
fn check_token_file(path: &Path, field: &str, errors: &mut Vec<ConfigError>) {
    use std::os::unix::fs::PermissionsExt;

    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                errors.push(ConfigError::new(
                    field,
                    format!(
                        "must be readable by owner only (mode {:#o}, expected 0600); run `chmod 600 {}`",
                        mode & 0o777,
                        redact_path(path)
                    ),
                ));
            }
        }
        Ok(_) => errors.push(ConfigError::new(
            field,
            format!("{} is not a regular file", redact_path(path)),
        )),
        Err(err) => errors.push(ConfigError::new(
            field,
            format!("cannot stat {}: {err}", redact_path(path)),
        )),
    }
}

#[cfg(not(unix))]
fn check_token_file(_path: &Path, _field: &str, _errors: &mut Vec<ConfigError>) {}

/// Only loopback addresses are accepted for health/readiness.
fn valid_listen_addr(addr: &str) -> bool {
    let (host, port) = match addr.rsplit_once(':') {
        Some((host, port)) => (host, port),
        None => return false,
    };
    let host_ok = host == "localhost" || host == "127.0.0.1" || host == "::1";
    host_ok && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// `[a-z][a-z0-9_-]{0,63}` identifier for streams and collector names.
fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes().iter().enumerate().all(|(i, c)| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || (*c == b'-' && i > 0)
        })
}

fn valid_collector_name(s: &str) -> bool {
    valid_ident(s) && s.as_bytes().first().is_some_and(|c| c.is_ascii_lowercase())
}

fn overlap(allow: &[String], deny: &[String]) -> Option<String> {
    allow.iter().find(|a| deny.iter().any(|d| d == *a)).cloned()
}

/// Strip credentials out of an endpoint before it appears in an error.
pub(crate) fn redact_endpoint(endpoint: &str) -> String {
    match Url::parse(endpoint) {
        Ok(mut url) => {
            if url.username() != "" || url.password().is_some() {
                let _ = url.set_username("");
                let _ = url.set_password(None);
                url.to_string()
            } else {
                endpoint.to_string()
            }
        }
        Err(_) => endpoint.to_string(),
    }
}

/// Show only the file name of a sensitive path in error text.
fn redact_path(path: &Path) -> String {
    match path.file_name() {
        Some(name) => format!("…/{}", name.to_string_lossy()),
        None => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Base env map with all required values set.
    fn valid_env() -> Vec<(String, String)> {
        vec![
            (
                "MS_ENDPOINT".into(),
                "https://intake.molesignal.example:4318".into(),
            ),
            ("MS_TOKEN_PATH".into(), token_file().display().to_string()),
        ]
    }

    fn token_file() -> PathBuf {
        // Unique file per call: tests run in parallel and chmod one token
        // file must not affect the others.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join("node-agent-config-test");
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(format!(
            "token-{}",
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::write(&path, "test-token").expect("write token");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        path
    }

    fn load_env(overrides: Vec<(&str, &str)>) -> Result<AgentConfig, Vec<ConfigError>> {
        let env = valid_env()
            .into_iter()
            .chain(
                overrides
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string())),
            )
            .collect::<std::collections::HashMap<_, _>>();
        let getenv = |key: &str| env.get(key).cloned();
        AgentConfig::load_with_env(&getenv)
    }

    #[test]
    fn valid_env_loads() {
        let config = load_env(vec![]).expect("valid env config");
        assert_eq!(
            config.export.endpoint,
            "https://intake.molesignal.example:4318"
        );
        assert_eq!(config.export.stream_name, "host-metrics"); // default
    }

    #[test]
    fn missing_required_fields_fail() {
        let errors = AgentConfig::load_with_env(&|_: &str| None::<String>).expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "export.endpoint"));
        assert!(errors.iter().any(|e| e.field == "export.token_path"));
    }

    #[test]
    fn collection_only_load_tolerates_missing_export_settings() {
        let config = AgentConfig::load_for_collection_with_env(&|_: &str| None::<String>)
            .expect("no endpoint / token needed for local collection");
        assert!(config.collectors.allow.is_empty());
        let env =
            |key: &str| (key == "MS_COLLECTORS_ALLOW").then(|| "loadavg,cpu_util".to_string());
        let config =
            AgentConfig::load_for_collection_with_env(&env).expect("collector filter applies");
        assert_eq!(
            config.collectors.allow,
            vec!["loadavg".to_string(), "cpu_util".to_string()]
        );
        let bad = |key: &str| (key == "MS_SHUTDOWN_TIMEOUT_MS").then(|| "soon".to_string());
        assert!(
            AgentConfig::load_for_collection_with_env(&bad).is_err(),
            "non-export problems still fail"
        );
    }

    #[test]
    fn invalid_endpoint_fails() {
        let errors = load_env(vec![("MS_ENDPOINT", "not a url")]).expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "export.endpoint"));
    }

    #[test]
    fn non_http_endpoint_fails() {
        let errors = load_env(vec![("MS_ENDPOINT", "ftp://files.example")]).expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "export.endpoint"));
    }

    #[test]
    fn http_endpoint_is_optional_and_validated() {
        let errors =
            load_env(vec![("MS_HTTP_ENDPOINT", "grpc://intake:4317")]).expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "export.http_endpoint"));
        let config = load_env(vec![("MS_HTTP_ENDPOINT", "http://intake:5080")]).expect("valid");
        assert_eq!(
            config.export.http_endpoint.as_deref(),
            Some("http://intake:5080")
        );
        assert_eq!(load_env(vec![]).expect("valid").export.http_endpoint, None);
    }

    #[test]
    fn invalid_token_path_fails() {
        let errors = load_env(vec![(
            "MS_TOKEN_PATH",
            "/nonexistent/definitely/missing/token",
        )])
        .expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "export.token_path"));
    }

    #[test]
    fn token_permissions_too_open_fail() {
        // Pin the token path explicitly: load_env's helper would create a
        // fresh 0600 file we did not chmod.
        let path = token_file();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let errors = load_env(vec![("MS_TOKEN_PATH", path.display().to_string().as_str())])
            .expect_err("must fail");
        assert!(
            errors.iter().any(|e| e.field == "export.token_path"),
            "expected permission error, got {errors:?}"
        );
    }

    #[test]
    fn invalid_spool_quota_fails() {
        let errors = load_env(vec![("MS_SPOOL_QUOTA_BYTES", "0")]).expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "spool.quota_bytes"));

        let errors = load_env(vec![
            ("MS_SPOOL_QUOTA_BYTES", "1024"),
            ("MS_SPOOL_SEGMENT_BYTES", "2048"),
        ])
        .expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "spool.segment_bytes"));
    }

    #[test]
    fn unparseable_env_value_fails() {
        let errors = load_env(vec![("MS_SPOOL_QUOTA_BYTES", "huge")]).expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "MS_SPOOL_QUOTA_BYTES"));
    }

    #[test]
    fn invalid_collector_name_fails() {
        let errors = load_env(vec![("MS_COLLECTORS_DENY", "Bad Name")]).expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "collectors"));
    }

    #[test]
    fn allow_deny_overlap_fails() {
        let errors = load_env(vec![
            ("MS_COLLECTORS_ALLOW", "oom,loadavg"),
            ("MS_COLLECTORS_DENY", "oom"),
        ])
        .expect_err("must fail");
        assert!(errors.iter().any(|e| e.field == "collectors"));
    }

    #[test]
    fn retry_backoff_contradiction_fails() {
        let errors = load_env(vec![
            ("MS_RETRY_INITIAL_BACKOFF_MS", "60000"),
            ("MS_RETRY_MAX_BACKOFF_MS", "500"),
        ])
        .expect_err("must fail");
        assert!(
            errors
                .iter()
                .any(|e| e.field == "export.retry_max_backoff_ms")
        );
    }

    #[test]
    fn collector_list_parsing() {
        let config = load_env(vec![
            ("MS_COLLECTORS_ALLOW", "cpu_util, loadavg"),
            ("MS_COLLECTORS_DENY", "oom"),
        ])
        .expect("valid");
        assert_eq!(config.collectors.allow, vec!["cpu_util", "loadavg"]);
        assert_eq!(config.collectors.deny, vec!["oom"]);
    }

    #[test]
    fn endpoint_credentials_are_redacted() {
        assert_eq!(
            redact_endpoint("https://user:pass@intake.example"),
            "https://intake.example/"
        );
    }

    #[test]
    fn secret_and_path_never_printed() {
        assert_eq!(
            format!("{:?}", SecretString("hunter2".into())),
            "[REDACTED]"
        );
        assert_eq!(
            format!(
                "{:?}",
                SensitivePath(PathBuf::from("/var/lib/secret-dir/token"))
            ),
            "…/token"
        );
    }

    #[test]
    fn split_list_skips_empty_parts() {
        assert_eq!(split_list(" a,,b ,"), vec!["a", "b"]);
    }
}
