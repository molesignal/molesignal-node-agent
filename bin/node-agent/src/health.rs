//! Loopback health/readiness HTTP endpoints.
//!
//! Binds loopback only (config validation enforces the address). `GET
//! /healthz` returns 200 while the process is alive; `GET /readyz` returns
//! 200 while ready and 503 once shutdown starts. No auth and no remote
//! access by design — the endpoints exist for local probes only.
//!
//! Threading: one accept loop thread, short-lived connections handled
//! inline with a read timeout so the thread always terminates. The
//! listener is non-blocking (so `stop` is honoured); accepted streams are
//! switched back to blocking explicitly, because BSD/macOS sockets inherit
//! O_NONBLOCK from the listener and the read timeout would never apply.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

/// Loopback health/readiness server.
pub struct HealthServer {
    addr: SocketAddr,
    ready: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

impl HealthServer {
    /// Bind the listener (fails fast on address conflicts) and start the
    /// accept loop. The agent is reported not-ready until `set_ready(true)`.
    pub fn start(addr: &str) -> Result<HealthServer, anyhow::Error> {
        let listener = TcpListener::bind(addr)
            .map_err(|err| anyhow::anyhow!("cannot bind health endpoint {addr}: {err}"))?;
        listener.set_nonblocking(true)?;
        let local = listener.local_addr()?;

        let ready = Arc::new(AtomicBool::new(false));
        let stopping = Arc::new(AtomicBool::new(false));
        let ready_handle = Arc::clone(&ready);
        let stopping_handle = Arc::clone(&stopping);

        let handle = thread::Builder::new()
            .name("health-http".into())
            .spawn(move || accept_loop(listener, ready_handle, stopping_handle))
            .map_err(|err| anyhow::anyhow!("cannot start health thread: {err}"))?;

        Ok(HealthServer {
            addr: local,
            ready,
            stopping,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Report readiness (set false at the start of shutdown so probes see
    /// 503 before the listener closes).
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// Stop the accept loop and join the thread. Bounded: every connection
    /// has a read timeout, and the loop polls `stopping`, so this returns
    /// within roughly one read-timeout of `stop`.
    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Client side of the endpoints: GET `path` on `addr` and succeed only on
/// HTTP 200 (the `health-check` command used by container probes).
pub fn check(addr: &str, path: &str, timeout: std::time::Duration) -> Result<(), String> {
    use std::net::ToSocketAddrs;
    let target = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("resolve {addr}: no address"))?;
    let mut stream = std::net::TcpStream::connect_timeout(&target, timeout)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .map_err(|e| format!("send: {e}"))?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| format!("read: {e}"))?;
    let status = response.lines().next().unwrap_or_default();
    if status.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(format!("unhealthy: {status}"))
    }
}

fn accept_loop(listener: TcpListener, ready: Arc<AtomicBool>, stopping: Arc<AtomicBool>) {
    for stream in listener.incoming() {
        if stopping.load(Ordering::Acquire) {
            return;
        }
        match stream {
            Ok(mut stream) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let path = read_request_path(&mut stream);
                let response = respond(path.as_deref(), ready.load(Ordering::Acquire));
                let _ = stream.write_all(response.as_bytes());
            }
            Err(_) if stopping.load(Ordering::Acquire) => return,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(POLL_INTERVAL);
            }
            Err(_) => {
                thread::sleep(POLL_INTERVAL);
            }
        }
    }
}

/// Read the request head (HTTP/1.1 from a loopback probe) up to its blank
/// line, across as many reads as it takes (bounded: 2 KiB, EOF or the read
/// timeout), and return the path (`None`: unreadable request). Consuming
/// the whole head matters: closing a socket with unread request bytes
/// sends RST instead of FIN, and the client loses the response.
fn read_request_path(stream: &mut impl Read) -> Option<String> {
    let mut buf = [0u8; 2048];
    let mut len = 0;
    while len < buf.len() && !buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let head = std::str::from_utf8(&buf[..len]).ok()?;
    let line = head.split("\r\n").next()?;
    line.split_whitespace().nth(1).map(str::to_string)
}

fn respond(path: Option<&str>, ready: bool) -> String {
    let (status, body) = match path {
        Some("/healthz") => ("200 OK", "ok\n"),
        Some("/readyz") if ready => ("200 OK", "ready\n"),
        Some("/readyz") => ("503 Service Unavailable", "not ready\n"),
        Some(_) => ("404 Not Found", "not found\n"),
        None => ("400 Bad Request", "bad request\n"),
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responds_per_readiness_state() {
        assert!(respond(Some("/healthz"), false).starts_with("HTTP/1.1 200"));
        assert!(respond(Some("/readyz"), true).starts_with("HTTP/1.1 200"));
        assert!(respond(Some("/readyz"), false).starts_with("HTTP/1.1 503"));
        assert!(respond(Some("/other"), true).starts_with("HTTP/1.1 404"));
        assert!(respond(None, true).starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn parse_request_path() {
        let mut bytes = b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".as_slice();
        assert_eq!(read_request_path(&mut bytes).as_deref(), Some("/readyz"));
    }

    #[test]
    fn server_lifecycle_over_tcp() {
        let mut server = HealthServer::start("127.0.0.1:0").expect("bind");
        server.set_ready(true);

        let resp = probe(server.addr(), "/readyz");
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");

        // Not-ready path before set_ready(true) took effect.
        let mut second = HealthServer::start("127.0.0.1:0").expect("bind");
        let resp = probe(second.addr(), "/readyz");
        assert!(resp.starts_with("HTTP/1.1 503"), "got: {resp}");

        // Shutdown: probe fails cleanly (connection refused) after stop.
        second.set_ready(false);
        second.stop();
        assert!(std::net::TcpStream::connect(second.addr()).is_err());

        server.stop();
    }

    #[test]
    fn check_reports_readiness_and_unreachability() {
        let mut server = HealthServer::start("127.0.0.1:0").expect("bind");
        let addr = server.addr().to_string();
        let timeout = std::time::Duration::from_secs(2);
        assert!(check(&addr, "/healthz", timeout).is_ok(), "alive");
        let err = check(&addr, "/readyz", timeout).unwrap_err();
        assert!(err.contains("503"), "{err}");
        server.set_ready(true);
        assert!(check(&addr, "/readyz", timeout).is_ok());
        server.stop();
        assert!(
            check(&addr, "/readyz", timeout)
                .unwrap_err()
                .contains("connect")
        );
    }

    /// A client that connects, then sends its request only after the
    /// server has accepted (and, before the fix, already given up reading
    /// a non-blocking stream inherited from the listener on BSD/macOS).
    #[test]
    fn slow_client_still_gets_its_answer() {
        let mut server = HealthServer::start("127.0.0.1:0").expect("bind");
        server.set_ready(true);
        let mut stream = std::net::TcpStream::connect(server.addr()).expect("connect");
        std::thread::sleep(std::time::Duration::from_millis(200));
        stream
            .write_all(b"GET /readyz HTTP/1.1\r\n")
            .expect("write line");
        std::thread::sleep(std::time::Duration::from_millis(100));
        stream
            .write_all(b"Host: localhost\r\n\r\n")
            .expect("write headers");
        let mut buf = String::new();
        stream.read_to_string(&mut buf).expect("read");
        assert!(buf.starts_with("HTTP/1.1 200"), "got: {buf}");
        server.stop();
    }

    /// The request line split across segments is still parsed.
    #[test]
    fn request_line_split_across_reads() {
        struct Chunks(Vec<&'static [u8]>);
        impl Read for Chunks {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.0.first() {
                    None => Ok(0),
                    Some(chunk) => {
                        let n = chunk.len().min(buf.len());
                        buf[..n].copy_from_slice(&chunk[..n]);
                        self.0.remove(0);
                        Ok(n)
                    }
                }
            }
        }
        let mut stream = Chunks(vec![b"GET /rea", b"dyz HTTP/1.1\r\nHost: x\r\n\r\n"]);
        assert_eq!(read_request_path(&mut stream).as_deref(), Some("/readyz"));
    }

    fn probe(addr: SocketAddr, path: &str) -> String {
        use std::io::Read;
        let mut stream = std::net::TcpStream::connect(addr).expect("connect");
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .expect("write");
        let mut buf = String::new();
        stream.read_to_string(&mut buf).expect("read");
        buf
    }
}
