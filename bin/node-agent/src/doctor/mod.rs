//! `doctor` command: diagnose the runtime environment.
//!
//! Locates kernel / BTF / privilege / mount / cgroup / container-runtime /
//! endpoint / auth / disk / clock problems, each with the capability it
//! breaks. FAIL means the agent cannot run or export; WARN means some
//! collectors or metadata degrade. Output never contains secrets: the
//! token value is never formatted, sensitive paths show only their file
//! name, and every detail is scrubbed of the token before it is returned.

mod export;
mod host;
mod local;

use std::fmt;
use std::net::SocketAddr;
use std::path::Path;

use crate::config::{AgentConfig, ConfigError};

/// Check outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
    /// Not applicable on this platform/build.
    Unsupported,
    /// Skipped because an earlier check failed (no cascade).
    Skip,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Unsupported => "UNSUPPORTED",
            Status::Skip => "SKIP",
        };
        f.write_str(s)
    }
}

/// One diagnosed item.
#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

/// kubelet read-only endpoint probed by the runtime check.
const KUBELET_READONLY: &str = "127.0.0.1:10255";

/// Run every check against the real host.
pub fn run_checks(config: Result<AgentConfig, Vec<ConfigError>>) -> Vec<Check> {
    run_checks_with(Path::new("/"), KUBELET_READONLY.parse().ok(), config)
}

/// Run every check with host paths under `root` (fixtures) and an optional
/// kubelet address. Config-dependent checks are skipped after reporting
/// config problems; dependent checks are skipped, not cascaded.
pub fn run_checks_with(
    root: &Path,
    kubelet: Option<SocketAddr>,
    config: Result<AgentConfig, Vec<ConfigError>>,
) -> Vec<Check> {
    let mut checks = Vec::new();
    let config = match config {
        Ok(config) => Some(config),
        Err(errors) => {
            for err in errors {
                checks.push(Check {
                    name: "config",
                    status: Status::Fail,
                    detail: err.to_string(),
                });
            }
            None
        }
    };

    platform(&mut checks);
    if cfg!(target_os = "linux") || root != Path::new("/") {
        host::kernel(root, &mut checks);
        host::privileges(root, &mut checks);
        host::btf(root, &mut checks);
        host::ksym(root, &mut checks);
        host::mount_points(root, &mut checks);
        let facts = host::cgroup(root, &mut checks);
        host::runtime(root, &facts, kubelet, &mut checks);
    } else {
        for name in [
            "kernel",
            "privileges",
            "btf",
            "ksym",
            "mounts",
            "cgroup",
            "runtime",
        ] {
            checks.push(Check {
                name,
                status: Status::Unsupported,
                detail: "Linux-only check".into(),
            });
        }
    }

    let mut token = None;
    if let Some(config) = &config {
        let reachable = export::endpoint(config, &mut checks);
        token = export::token(config, &mut checks);
        match (&token, reachable) {
            (Some(t), true) => export::auth(config, t, &mut checks),
            _ => checks.push(Check {
                name: "auth",
                status: Status::Skip,
                detail: "needs a reachable endpoint and a usable token".into(),
            }),
        }
        local::state_dir(config, &mut checks);
        local::spool_headroom(config, &mut checks);
    }
    local::clock(&mut checks);

    if let Some(token) = token.filter(|t| t.len() >= 4) {
        for check in &mut checks {
            if check.detail.contains(&token) {
                check.detail = check.detail.replace(&token, "[REDACTED]");
            }
        }
    }
    checks
}

fn platform(checks: &mut Vec<Check>) {
    if cfg!(target_os = "linux") {
        checks.push(Check {
            name: "platform",
            status: Status::Pass,
            detail: format!("linux {}", std::env::consts::ARCH),
        });
    } else {
        checks.push(Check {
            name: "platform",
            status: Status::Unsupported,
            detail: format!(
                "agent targets Linux; current platform is {}",
                std::env::consts::OS
            ),
        });
    }
}

/// Show only the file name of a sensitive path.
fn redact(path: &Path) -> String {
    match path.file_name() {
        Some(name) => format!("…/{}", name.to_string_lossy()),
        None => path.display().to_string(),
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;

    fn check_names(checks: &[Check]) -> Vec<&'static str> {
        checks.iter().map(|c| c.name).collect()
    }

    #[test]
    fn invalid_config_reports_problems_and_skips_dependents() {
        let checks = run_checks(Err(vec![ConfigError::new("export.endpoint", "bad")]));
        let names = check_names(&checks);
        assert!(names.contains(&"config"));
        assert!(names.contains(&"platform"));
        assert!(names.contains(&"kernel"));
        assert!(names.contains(&"clock"));
        assert!(!names.contains(&"endpoint"));
        assert!(!names.contains(&"token"));
        assert!(!names.contains(&"auth"));
    }

    #[test]
    fn every_gate_area_is_covered() {
        let dir = tempfile::tempdir().unwrap();
        let checks = run_checks_with(dir.path(), None, Ok(AgentConfig::default()));
        let names = check_names(&checks);
        for area in [
            "platform",
            "kernel",
            "privileges",
            "btf",
            "ksym",
            "mounts",
            "cgroup",
            "runtime",
            "endpoint",
            "token",
            "auth",
            "state_dir",
            "spool",
            "clock",
        ] {
            assert!(names.contains(&area), "missing {area}: {names:?}");
        }
    }

    /// End to end: an endpoint with credentials in the URL, a token with a
    /// distinctive value, a broken host tree — no detail may leak either.
    #[test]
    fn no_secret_reaches_any_detail() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("secrets/agent.token");
        std::fs::create_dir_all(token_path.parent().unwrap()).unwrap();
        std::fs::write(&token_path, "mspat-T0P-S3CR3T-VALUE\n").unwrap();
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut config = AgentConfig::default();
        // Port 9 (discard) is closed on test hosts: unreachable endpoint.
        config.export.endpoint = "https://agent:URLPASSWORD@127.0.0.1:9/?key=QUERYSECRET".into();
        config.export.token_path = crate::config::SensitivePath::new(token_path);
        config.agent.state_dir = dir.path().join("state");

        let checks = run_checks_with(dir.path(), None, Ok(config));
        let token = checks.iter().find(|c| c.name == "token").unwrap();
        assert_eq!(token.status, Status::Warn, "0644 token: {}", token.detail);
        for check in &checks {
            for secret in ["T0P-S3CR3T", "URLPASSWORD", "QUERYSECRET", "secrets/"] {
                assert!(
                    !check.detail.contains(secret),
                    "{} leaks {secret}: {}",
                    check.name,
                    check.detail
                );
            }
        }
        let auth = checks.iter().find(|c| c.name == "auth").unwrap();
        assert_eq!(
            auth.status,
            Status::Skip,
            "unreachable endpoint: {}",
            auth.detail
        );
    }

    #[test]
    fn human_bytes_formatting() {
        assert_eq!(human_bytes(0), "0.0 B");
        assert_eq!(human_bytes(1 << 30), "1.0 GiB");
        assert_eq!(human_bytes((1 << 30) + (100 << 20)), "1.1 GiB");
    }
}
