//! CLI integration tests: `version`/`capabilities` run; `validate-config`
//! and `run` enforce the env config contract (invalid config fails before
//! startup, never panicking).

use std::path::PathBuf;
use std::process::Command;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_molesignal-node-agent"))
}

fn write_token_file() -> PathBuf {
    let dir = std::env::temp_dir().join("node-agent-cli-test");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join(format!("token-{}", std::process::id()));
    std::fs::write(&path, b"test-token").expect("write token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    path
}

/// Command with a fully valid env config.
fn valid_env_cmd() -> Command {
    let mut cmd = binary();
    cmd.env("MS_ENDPOINT", "https://intake.molesignal.example:4318")
        .env("MS_TOKEN_PATH", write_token_file().display().to_string());
    cmd
}

#[test]
fn version_prints_name_and_version() {
    let output = binary().arg("version").output().expect("spawn");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let line = stdout.lines().next().expect("at least one line");
    assert!(line.starts_with("molesignal-node-agent "));
    // A release build reports the product version it was built with.
    assert_eq!(
        line,
        format!("molesignal-node-agent {}", node_platform::AGENT_VERSION)
    );
}

#[test]
fn capabilities_prints_manifest_json() {
    let output = binary().arg("capabilities").output().expect("spawn");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let manifest: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON manifest");
    assert_eq!(manifest["schema_version"], 1);
    // The built-in manifest lists every capability (metrics, events,
    // AutoTracing, tools, profiles, SDKs) — not an empty skeleton.
    let caps = manifest["capabilities"]
        .as_array()
        .expect("capabilities array");
    // 25 metric collectors + 12 event tracers + 5 AutoTracing rules + 2 tools
    // + 3 profile modes + 2 platform SDKs.
    assert_eq!(caps.len(), 50);
    let names: Vec<&str> = caps.iter().filter_map(|c| c["name"].as_str()).collect();
    for expected in [
        "loadavg",
        "oom",
        "cpuidle",
        "tcpshark",
        "profile_python",
        "ascend_sdk",
    ] {
        assert!(
            names.contains(&expected),
            "manifest must contain {expected}"
        );
    }
}

#[test]
fn run_without_config_fails_before_startup() {
    let output = binary()
        .arg("run")
        .env_remove("MS_ENDPOINT")
        .env_remove("MS_TOKEN_PATH")
        .output()
        .expect("spawn");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(stderr.contains("invalid configuration"), "stderr: {stderr}");
    assert!(stderr.contains("export.endpoint"), "stderr: {stderr}");
    assert!(stderr.contains("export.token_path"), "stderr: {stderr}");
}

#[test]
fn validate_config_ok_prints_non_secret_summary() {
    let output = valid_env_cmd()
        .arg("validate-config")
        .output()
        .expect("spawn");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(stdout.contains("configuration OK"), "stdout: {stdout}");
    assert!(stdout.contains("host-metrics"), "stdout: {stdout}");
    // Summary must not contain the token content nor the full token path.
    assert!(!stdout.contains("test-token"), "stdout: {stdout}");
    assert!(!stdout.contains("node-agent-cli-test"), "stdout: {stdout}");
}

#[test]
fn validate_config_invalid_reports_all_problems() {
    let output = binary()
        .arg("validate-config")
        .env("MS_ENDPOINT", "not-a-url")
        .env("MS_TOKEN_PATH", "/nonexistent/definitely/missing/token")
        .output()
        .expect("spawn");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(stderr.contains("export.endpoint"), "stderr: {stderr}");
    assert!(stderr.contains("export.token_path"), "stderr: {stderr}");
}

#[test]
fn doctor_runs_with_invalid_config_and_reports_problems() {
    let output = binary()
        .arg("doctor")
        .env_remove("MS_ENDPOINT")
        .env_remove("MS_TOKEN_PATH")
        .output()
        .expect("spawn");
    // Doctor diagnoses even when config is broken; it reports and fails.
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(stdout.contains("config"), "stdout: {stdout}");
    assert!(stdout.contains("FAIL"), "stdout: {stdout}");
    assert!(stdout.contains("platform"), "stdout: {stdout}");
}

#[test]
fn tool_rejects_conflicting_flags_before_attaching() {
    let output = binary()
        .args([
            "tool",
            "dropwatch",
            "--device",
            "eth0",
            "--device-excluded",
            "lo",
        ])
        .output()
        .expect("spawn");
    assert!(!output.status.success());
    let output = binary()
        .args(["tool", "tcpshark", "--filter", "tcp and ("])
        .output()
        .expect("spawn");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid filter"));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn tool_reports_missing_ebpf_off_linux() {
    let output = binary()
        .args(["tool", "dropwatch", "--duration", "1"])
        .output()
        .expect("spawn");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs Linux"));
}

/// `snapshot --events` runs without export config and prints only
/// `{"tick", "metric"}` / `{"tick", "event"}` NDJSON lines.
#[test]
fn snapshot_with_events_prints_tagged_ndjson() {
    let output = binary()
        .args([
            "snapshot",
            "--ticks",
            "1",
            "--interval-secs",
            "0",
            "--events",
        ])
        .env("MS_COLLECTORS_ALLOW", "loadavg,oom")
        .output()
        .expect("spawn");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let v: serde_json::Value = serde_json::from_str(line).expect("NDJSON");
        assert_eq!(v["tick"], 0);
        assert!(
            v.get("metric").is_some() || v.get("event").is_some(),
            "{line}"
        );
    }
}
