//! Linux integration test for the `net_rx_latency` tracer.
//!
//! Attaches the three stage hooks on a real kernel and manufactures a
//! genuine RX_STAGE_USERCOPY breach: a loopback TCP receiver accepts the
//! data, then sleeps past the 115 ms default threshold before reading, so
//! the skb sits in the socket receive queue and `skb_copy_datagram_iovec`
//! sees `now - skb->tstamp` well above the threshold. This exercises the
//! system-wide skb receive timestamp (SO_TIMESTAMPING socket), the
//! clock-domain classifier with the patched mono->wall offset, and the
//! patched `.rodata` thresholds end to end.
//!
//! The flow runs twice: once inside a scratch network namespace (kept by
//! the default `ExcludedHostNetnamespace = true` filter, like a container
//! workload) and once in the host namespace (seen by the probe, dropped
//! by the collector). Requires root with BTF and `ip`; skips with a
//! printed reason otherwise.
//!
//!   cargo test -p node-observe --test net_rx_latency_linux

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use node_ebpf::abi::{NetRxLatencyEvent, NetRxLatencyProbeStats};
use node_observe::net_rx_latency::{NetRxLatencyCollector, NetRxLatencySource, host_netns_inum};
use node_observe::{CollectedRecord, Collector};

/// Receiver-side delay; comfortably above the 115 ms usercopy threshold.
const READ_DELAY: Duration = Duration::from_millis(300);

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    None
}

fn run(cmd: &str, args: &[&str]) -> bool {
    std::process::Command::new(cmd)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Scratch network namespace, removed on drop.
struct Netns {
    name: String,
}

impl Netns {
    fn create() -> Option<Self> {
        let name = format!("nrxl-test-{}", std::process::id());
        let _ = run("ip", &["netns", "del", &name]);
        if !run("ip", &["netns", "add", &name]) {
            return None;
        }
        let ns = Self { name };
        if !run("ip", &["-n", &ns.name, "link", "set", "lo", "up"]) {
            return None;
        }
        Some(ns)
    }

    fn path(&self) -> String {
        format!("/run/netns/{}", self.name)
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        let _ = run("ip", &["netns", "del", &self.name]);
    }
}

/// The calling thread's network-namespace inum.
fn thread_netns_inum() -> u32 {
    let link = std::fs::read_link("/proc/thread-self/ns/net").expect("read netns link");
    let s = link.to_string_lossy().to_string();
    s.split(['[', ']'])
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("parse netns inum")
}

/// Outcome of one delayed-read loopback flow.
struct Flow {
    netns_inum: u32,
    listen_port: u16,
}

/// Run one loopback TCP flow on a named thread (the thread name becomes
/// the reader's comm), optionally inside `netns`. The receiver waits
/// `READ_DELAY` after the data is queued before reading it.
fn delayed_read_flow(thread_name: &str, netns: Option<String>) -> Flow {
    std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            if let Some(path) = netns {
                let ns = std::fs::File::open(&path).expect("open netns");
                // setns(CLONE_NEWNET) switches only this thread.
                let rc = unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) };
                assert_eq!(rc, 0, "setns: {}", std::io::Error::last_os_error());
            }
            let netns_inum = thread_netns_inum();
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let listen_port = listener.local_addr().unwrap().port();
            let mut client = TcpStream::connect(("127.0.0.1", listen_port)).expect("connect");
            let (mut server, _) = listener.accept().expect("accept");
            client.write_all(&[0x5a; 4096]).expect("write");
            client.flush().expect("flush");
            // Leave the skb queued past the usercopy threshold.
            std::thread::sleep(READ_DELAY);
            let mut buf = [0u8; 8192];
            let mut got = 0;
            while got < 4096 {
                let n = server.read(&mut buf).expect("read");
                assert!(n > 0, "unexpected EOF");
                got += n;
            }
            Flow {
                netns_inum,
                listen_port,
            }
        })
        .expect("spawn flow thread")
        .join()
        .expect("flow thread")
}

/// Probe wrapper that records every raw event before the collector's
/// netns filter sees it.
struct Tee {
    probe: node_ebpf::linux::NetRxLatencyProbe,
    raw: Arc<Mutex<Vec<NetRxLatencyEvent>>>,
}

impl NetRxLatencySource for Tee {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }
    fn take_events(&mut self) -> Vec<NetRxLatencyEvent> {
        let events = self.probe.take_events();
        self.raw.lock().unwrap().extend(events.iter().copied());
        events
    }
    fn stats(&self) -> NetRxLatencyProbeStats {
        self.probe.stats()
    }
}

#[test]
fn net_rx_latency_reports_real_usercopy_latency() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let Some(netns) = Netns::create() else {
        eprintln!("SKIP: cannot create a network namespace with `ip netns`");
        return;
    };

    // Real attach: SO_TIMESTAMPING socket, .rodata patch, three hooks.
    let probe =
        node_ebpf::linux::NetRxLatencyProbe::attach(node_ebpf::linux::RxLatThresholds::default())
            .expect("attach net_rx_latency probe");
    let raw = Arc::new(Mutex::new(Vec::new()));
    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    // Default construction: default thresholds + host-netns exclusion.
    let mut collector = NetRxLatencyCollector::new(
        Box::new(Tee {
            probe,
            raw: Arc::clone(&raw),
        }),
        platform,
    );

    let container_flow = delayed_read_flow("nrxl-ctr", Some(netns.path()));
    let host_flow = delayed_read_flow("nrxl-host", None);
    let host_inum = host_netns_inum();
    assert_ne!(host_inum, 0, "host netns inum readable as root");
    assert_eq!(host_flow.netns_inum, host_inum);
    assert_ne!(container_flow.netns_inum, host_inum);

    let pid = u64::from(std::process::id());
    let is_flow = |e: &NetRxLatencyEvent, flow: &Flow| {
        e.tgid_pid >> 32 == pid
            && e.netns_inum == flow.netns_inum
            && (u16::from_be(e.tcp_sport) == flow.listen_port
                || u16::from_be(e.tcp_dport) == flow.listen_port)
    };

    // Drain until both flows show up in the raw stream (or deadline).
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut events = Vec::new();
    loop {
        for record in collector.tick() {
            if let CollectedRecord::Event(e) = record
                && e.name == "net_rx_latency"
            {
                events.push(e);
            }
        }
        let seen = raw.lock().unwrap();
        let both = seen.iter().any(|e| is_flow(e, &container_flow))
            && seen.iter().any(|e| is_flow(e, &host_flow));
        drop(seen);
        if both || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // The probe saw the host-namespace flow ...
    let raw = raw.lock().unwrap();
    assert!(
        raw.iter().any(|e| is_flow(e, &host_flow)),
        "probe saw no usercopy breach for the host-netns flow"
    );
    // ... and the collector dropped every host-netns event (host netns
    // excluded by default).
    assert!(
        events
            .iter()
            .all(|e| e.body["net_namespace_inum"].as_u64() != Some(u64::from(host_inum))),
        "host-netns events must be excluded by default"
    );

    let event = events
        .iter()
        .find(|e| {
            e.body["pid"].as_u64() == Some(pid)
                && e.body["net_namespace_inum"].as_u64()
                    == Some(u64::from(container_flow.netns_inum))
        })
        .expect("usercopy event for the namespaced flow");
    eprintln!(
        "net_rx_latency event: comm={} pid={} stage={} lat_ms={} threshold={} \
         dev={} netns={} {}:{} -> {}:{} state={} seq={} pkt_len={}",
        event.body["comm"],
        event.body["pid"],
        event.body["lat_stage"],
        event.body["lat_ms"],
        event.body["lat_thresholds"],
        event.body["netdev_name"],
        event.body["net_namespace_inum"],
        event.body["tcp_saddr"],
        event.body["tcp_sport"],
        event.body["tcp_daddr"],
        event.body["tcp_dport"],
        event.body["tcp_state"],
        event.body["tcp_seq"],
        event.body["pkt_len"],
    );

    assert_eq!(event.body["lat_stage"], "RX_STAGE_USERCOPY");
    assert_eq!(event.body["comm"], "nrxl-ctr");
    assert_eq!(event.body["lat_thresholds"], 115);
    // Measured latency covers the receiver delay; an upper bound guards
    // against a wrong clock-domain offset (which would produce absurd
    // values instead of ~300 ms).
    let lat_ms = event.body["lat_ms"].as_f64().unwrap();
    assert!(
        (115.0..5_000.0).contains(&lat_ms),
        "lat_ms {lat_ms} outside the expected window"
    );
    assert_eq!(event.body["tcp_saddr"], "127.0.0.1");
    assert_eq!(event.body["tcp_daddr"], "127.0.0.1");
    assert_eq!(
        event.body["tcp_dport"].as_u64(),
        Some(u64::from(container_flow.listen_port)),
        "data segment is addressed to the listener"
    );
    assert_eq!(event.body["tcp_state"], "ESTABLISHED");
    assert!(event.body["pkt_len"].as_u64().unwrap() > 0);

    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    for e in &events {
        registry.validate_event(e).expect("schema-valid");
        e.validate().expect("valid event");
    }
}
