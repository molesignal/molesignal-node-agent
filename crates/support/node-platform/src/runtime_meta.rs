//! Container runtime metadata resolver: enrich a container id with its
//! mutable name and Kubernetes identity.
//!
//! Two best-effort sources, both optional and failure-isolating (an
//! unreachable runtime yields an empty map and the caller keeps `None`
//! names):
//! - Docker (`/var/run/docker.sock` -> `GET /containers/json`) for standalone
//!   containers.
//! - kubelet (`GET /pods` on the read-only port) for Kubernetes pods.
//!
//! Only `name`/`pod_name`/`namespace`/`pod_uid` are extracted; the heavier
//! metadata (init pid, netns, labels, css) belongs to
//! the event/network attribution work and is out of scope here.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde::Deserialize;

/// Mutable container metadata keyed by the full 64-hex runtime id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerMeta {
    pub name: Option<String>,
    pub pod_name: Option<String>,
    pub namespace: Option<String>,
    pub pod_uid: Option<String>,
}

/// Minimal HTTP/1.1 GET over any stream (unix socket or TCP). Sends
/// `Connection: close` and reads to EOF, then decodes a chunked body when the
/// server uses `Transfer-Encoding: chunked` (the Docker API does).
fn http_get<S: Read + Write>(stream: &mut S, path: &str) -> Result<String, String> {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;

    let (headers, body) = split_http(&buf)?;
    let status = headers
        .split(|b| *b == b'\n')
        .next()
        .ok_or_else(|| "missing HTTP status line".to_string())?;
    let status = String::from_utf8_lossy(status);
    if !status.contains(" 200 ") {
        return Err(format!("HTTP {status}"));
    }

    let body = if header_has(headers, "transfer-encoding", "chunked") {
        decode_chunked(body).map_err(|e| e.to_string())?
    } else {
        body.to_vec()
    };
    String::from_utf8(body).map_err(|e| e.to_string())
}

/// Split an HTTP response into `(headers, body)` at the first `\r\n\r\n`.
fn split_http(buf: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let idx = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (no header/body boundary)".to_string())?;
    Ok((&buf[..idx], &buf[idx + 4..]))
}

/// Case-insensitive check that a header value contains `value`.
fn header_has(headers: &[u8], name: &str, value: &str) -> bool {
    let lower = String::from_utf8_lossy(headers).to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let value = value.to_ascii_lowercase();
    lower.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(k, v)| k.trim() == name && v.to_ascii_lowercase().contains(&value))
    })
}

/// Decode a chunked transfer-encoding body into its payload bytes.
fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "chunk size line missing CRLF".to_string())?;
        let size_str = std::str::from_utf8(&rest[..line_end])
            .map_err(|e| e.to_string())?
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|e| e.to_string())?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("short chunked body".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

#[derive(Deserialize)]
struct DockerContainer {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Names", default)]
    names: Vec<String>,
}

/// Parse a Docker `GET /containers/json` body into `id -> name` metadata.
fn parse_docker(body: &str) -> HashMap<String, ContainerMeta> {
    let containers: Vec<DockerContainer> = match serde_json::from_str(body) {
        Ok(c) => c,
        Err(_) => return HashMap::new(),
    };
    containers
        .into_iter()
        .filter_map(|c| {
            let name = c
                .names
                .into_iter()
                .find(|n| !n.is_empty())
                .map(|n| n.trim_start_matches('/').to_string());
            (!c.id.is_empty()).then(|| {
                (
                    c.id,
                    ContainerMeta {
                        name,
                        ..Default::default()
                    },
                )
            })
        })
        .collect()
}

/// Query the local Docker socket for container names. Any failure (socket
/// absent, non-200, bad JSON) degrades to an empty map.
fn docker_meta() -> HashMap<String, ContainerMeta> {
    let mut stream = match UnixStream::connect("/var/run/docker.sock") {
        Ok(s) => s,
        Err(_) => return HashMap::new(),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let body = match http_get(&mut stream, "/containers/json") {
        Ok(b) => b,
        Err(_) => return HashMap::new(),
    };
    parse_docker(&body)
}

/// kubelet read-only port. The authorized port (10250, mTLS) is out of scope
/// for this slice.
const KUBELET_READONLY_PORT: u16 = 10255;

#[derive(Deserialize)]
struct PodList {
    #[serde(default)]
    items: Vec<Pod>,
}

#[derive(Deserialize)]
struct Pod {
    metadata: Metadata,
    spec: PodSpec,
    status: PodStatus,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    namespace: String,
    uid: String,
}

#[derive(Deserialize)]
struct PodSpec {
    #[serde(default)]
    containers: Vec<ContainerSpec>,
}

#[derive(Deserialize)]
struct ContainerSpec {
    name: String,
}

#[derive(Deserialize)]
struct PodStatus {
    #[serde(default)]
    #[serde(rename = "containerStatuses")]
    container_statuses: Vec<ContainerStatus>,
}

#[derive(Deserialize)]
struct ContainerStatus {
    name: String,
    #[serde(rename = "containerID")]
    container_id: String,
}

/// Parse a kubelet `GET /pods` body into `container_id -> metadata`.
fn parse_kubelet(body: &str) -> HashMap<String, ContainerMeta> {
    let pods: PodList = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(_) => return HashMap::new(),
    };
    let mut map = HashMap::new();
    for pod in pods.items {
        let mut names = HashMap::new();
        for container in &pod.spec.containers {
            names.insert(container.name.as_str(), container.name.clone());
        }
        for status in pod.status.container_statuses {
            // Container id carries a runtime prefix: `docker://<id>` /
            // `containerd://<id>`.
            let id = status
                .container_id
                .split("://")
                .nth(1)
                .unwrap_or(&status.container_id)
                .to_string();
            if id.is_empty() {
                continue;
            }
            map.insert(
                id,
                ContainerMeta {
                    name: names.get(status.name.as_str()).cloned(),
                    pod_name: Some(pod.metadata.name.clone()),
                    namespace: Some(pod.metadata.namespace.clone()),
                    pod_uid: Some(pod.metadata.uid.clone()),
                },
            );
        }
    }
    map
}

/// Query the kubelet read-only pod list. Any failure degrades to an empty
/// map (kubelet absent is normal on standalone Docker hosts).
fn kubelet_meta() -> HashMap<String, ContainerMeta> {
    let mut stream = match TcpStream::connect(("127.0.0.1", KUBELET_READONLY_PORT)) {
        Ok(s) => s,
        Err(_) => return HashMap::new(),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let body = match http_get(&mut stream, "/pods") {
        Ok(b) => b,
        Err(_) => return HashMap::new(),
    };
    parse_kubelet(&body)
}

/// Resolve metadata from all sources; kubelet wins over Docker for the same
/// container id because it carries the richer Kubernetes identity.
pub fn resolve_container_meta() -> HashMap<String, ContainerMeta> {
    let mut map = docker_meta();
    for (id, meta) in kubelet_meta() {
        map.insert(id, meta);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_container_names() {
        let body = r#"[
            {"Id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd","Names":["/nginx"]},
            {"Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Names":["/redis","/other"]}
        ]"#;
        let meta = parse_docker(body);
        assert_eq!(meta.len(), 2);
        assert_eq!(
            meta.get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .and_then(|m| m.name.as_deref()),
            Some("redis")
        );
        assert_eq!(
            meta.get("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd")
                .and_then(|m| m.name.as_deref()),
            Some("nginx")
        );
    }

    #[test]
    fn docker_malformed_body_yields_empty() {
        assert!(parse_docker("not json").is_empty());
    }

    #[test]
    fn parses_kubelet_pod_metadata() {
        let body = r#"{
            "items": [{
                "metadata": {"name":"app-abc","namespace":"default","uid":"uid-123"},
                "spec": {"containers":[{"name":"app"}]},
                "status": {"containerStatuses":[{"name":"app","containerID":"containerd://0123456789abcdef"}]}
            }]
        }"#;
        let meta = parse_kubelet(body);
        assert_eq!(meta.len(), 1);
        let m = meta.get("0123456789abcdef").expect("container");
        assert_eq!(m.name.as_deref(), Some("app"));
        assert_eq!(m.pod_name.as_deref(), Some("app-abc"));
        assert_eq!(m.namespace.as_deref(), Some("default"));
        assert_eq!(m.pod_uid.as_deref(), Some("uid-123"));
    }

    #[test]
    fn kubelet_malformed_body_yields_empty() {
        assert!(parse_kubelet("not json").is_empty());
    }

    #[test]
    fn decodes_chunked_body() {
        let body = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(body).expect("decode"), b"Wikipedia");
    }

    #[test]
    fn rejects_malformed_chunked() {
        assert!(decode_chunked(b"zz\r\n").is_err());
        // Declared size larger than the remaining payload.
        assert!(decode_chunked(b"5\r\nabc\r\n").is_err());
    }

    #[test]
    fn header_has_matches_case_insensitively() {
        let headers = b"Transfer-Encoding: chunked\r\nContent-Type: application/json\r\n";
        assert!(header_has(headers, "transfer-encoding", "chunked"));
        assert!(!header_has(headers, "transfer-encoding", "gzip"));
    }
}
