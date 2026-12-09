//! Linux integration test: dropwatch packet filter, decoded layers and
//! the 4-tuple drop correlation with tcp_retransmit, on a real kernel.
//!
//! A temporary nftables table drops TCP to `127.0.0.1:<port>` in the
//! input hook and ICMP to `127.0.0.2` in the output hook (real drops: the
//! kernel frees them with `SKB_DROP_REASON_NETFILTER_DROP`). The SYN is
//! sent successfully and lost on loopback ingress, so the sender
//! retransmits it ~1 s later and fires `tcp_retransmit_skb` (an
//! output-hook drop would fail the transmit itself, and the kernel traces
//! only successful retransmits; a blackhole route rejects the connect
//! with EINVAL before any packet exists). Pings produce ICMP drops.
//!   - dropwatch with the filter `tcp and dst port <port>` reports only the
//!     SYN drops, with decoded `layers` (IPv4/TCP, SYN, ports), and counts
//!     the ICMP drops as filtered;
//!   - the SYN retransmit correlates with the recorded drop of the same
//!     connection: `drop_location = host_software`.
//!
//! Requires root with BTF and `nft`/`ping`; skips with a printed reason.
//!
//!   cargo test -p node-observe --test dropwatch_filter_linux

#![cfg(target_os = "linux")]

use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use node_observe::dropwatch::DropwatchCollector;
use node_observe::packet::filter::PacketFilter;
use node_observe::tcp_retransmit::{DropCorrelationCache, TcpRetransmitCollector};
use node_observe::{CollectedRecord, Collector};

const PORT: u16 = 39555;

fn ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    None
}

const NFT_TABLE: &str = "molesignal_dropwatch_test";

/// Removes the test nftables table on drop.
struct NftCleanup;

impl Drop for NftCleanup {
    fn drop(&mut self) {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", NFT_TABLE])
            .output();
    }
}

fn nft(script: &str) -> bool {
    use std::io::Write;
    let Ok(mut child) = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let _ = child.stdin.take().unwrap().write_all(script.as_bytes());
    child.wait().map(|s| s.success()).unwrap_or(false)
}

#[test]
fn filter_layers_and_drop_correlation_on_real_drops() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let cache = Arc::new(DropCorrelationCache::new());
    let mut dropwatch = DropwatchCollector::with_correlation(
        Box::new(node_ebpf::linux::DropwatchProbe::attach().expect("attach dropwatch")),
        platform.clone(),
        cache.clone(),
    )
    .with_filter(PacketFilter::compile(&format!("tcp and dst port {PORT}")).unwrap());
    let mut retransmit = TcpRetransmitCollector::new(
        Box::new(node_ebpf::linux::TcpRetransmitProbe::attach().expect("attach tcp_retransmit")),
        platform,
        cache,
    );

    let _nft = NftCleanup;
    let added = nft(&format!(
        "table inet {NFT_TABLE} {{\n\
           chain in {{\n\
             type filter hook input priority 0; policy accept;\n\
             ip daddr 127.0.0.1 tcp dport {PORT} drop\n\
           }}\n\
           chain out {{\n\
             type filter hook output priority 0; policy accept;\n\
             ip daddr 127.0.0.2 icmp type echo-request drop\n\
           }}\n\
         }}\n"
    ));
    if !added {
        eprintln!("SKIP: cannot install the nftables drop rules");
        return;
    }

    // ICMP drops (must be filtered) ...
    let _ = std::process::Command::new("ping")
        .args(["-c", "3", "-i", "0.2", "-W", "1", "127.0.0.2"])
        .output();
    // ... and a TCP connect whose SYNs are dropped and retransmitted.
    let target: SocketAddr = format!("127.0.0.1:{PORT}").parse().unwrap();
    let connect = std::thread::spawn(move || {
        let _ = TcpStream::connect_timeout(&target, Duration::from_millis(3500));
    });

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut drops = Vec::new();
    let mut retransmits = Vec::new();
    while Instant::now() < deadline {
        // dropwatch first: a retransmit can only correlate with drops
        // already recorded.
        for record in dropwatch.tick() {
            if let CollectedRecord::Event(e) = record
                && e.name == "dropwatch"
            {
                drops.push(e);
            }
        }
        for record in retransmit.tick() {
            if let CollectedRecord::Event(e) = record
                && e.name == "tcp_retransmit"
                && e.body["tcp_dport"] == PORT
            {
                retransmits.push(e);
            }
        }
        if !drops.is_empty() && !retransmits.is_empty() && dropwatch.filtered() > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = connect.join();

    assert!(!drops.is_empty(), "SYN drops pass the filter");
    for e in &drops {
        let layers = &e.body["layers"];
        assert_eq!(layers["label"], "IPv4/TCP", "only TCP passes: {layers}");
        assert_eq!(layers["ipv4"]["daddr"], "127.0.0.1");
        assert_eq!(layers["tcp"]["dport"], PORT);
        assert_eq!(layers["tcp"]["flags"], "SYN");
    }
    eprintln!(
        "first passing drop: reason={} layers={}",
        drops[0].body["drop_reason"], drops[0].body["layers"]
    );
    assert!(
        dropwatch.filtered() > 0,
        "the ICMP drops are rejected by the filter"
    );

    assert!(!retransmits.is_empty(), "the dropped SYN is retransmitted");
    let r = &retransmits[0];
    eprintln!(
        "retransmit: type={} phase={} reason={} drop_location={}",
        r.body["event_type"], r.body["phase"], r.body["tcp_reason"], r.body["drop_location"]
    );
    assert_eq!(r.body["tcp_state"], "SYN_SENT");
    assert_eq!(
        r.body["drop_location"], "host_software",
        "correlated with the recorded drop of the same connection"
    );

    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    for e in drops.iter().chain(&retransmits) {
        registry.validate_event(e).expect("schema-valid");
    }
}

const UDP_PORT: u16 = 39556;
const NFT_UDP_TABLE: &str = "molesignal_dropwatch_admission";

struct NftUdpCleanup;

impl Drop for NftUdpCleanup {
    fn drop(&mut self) {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", NFT_UDP_TABLE])
            .output();
    }
}

/// Send `n` UDP datagrams that the output hook drops.
fn udp_burst(n: usize) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..n {
        let _ = socket.send_to(b"soak", ("127.0.0.1", UDP_PORT));
    }
}

/// Drain the probe's events for `window`, returning (events, probe stats).
fn drain(
    probe: &mut node_ebpf::linux::DropwatchProbe,
    window: Duration,
) -> (
    Vec<node_ebpf::abi::DropwatchPacketEvent>,
    node_ebpf::abi::DropwatchProbeStats,
) {
    let end = Instant::now() + window;
    let mut events = Vec::new();
    while Instant::now() < end {
        node_ebpf::BpfProbe::poll(probe).expect("poll");
        events.extend(probe.take_events());
    }
    (events, probe.stats())
}

#[test]
fn bpf_admission_prefilters_and_rate_limits() {
    if let Some(reason) = ready() {
        eprintln!("SKIP: {reason}");
        return;
    }
    let _nft = NftUdpCleanup;
    if !nft(&format!(
        "table inet {NFT_UDP_TABLE} {{\n\
           chain out {{\n\
             type filter hook output priority 0; policy accept;\n\
             ip daddr 127.0.0.1 udp dport {UDP_PORT} drop\n\
           }}\n\
         }}\n"
    )) {
        eprintln!("SKIP: cannot install the nftables drop rule");
        return;
    }
    let is_udp_test_drop = |e: &node_ebpf::abi::DropwatchPacketEvent| {
        node_observe::packet::parse(&e.pkt_hdr)
            .and_then(|p| p.udp)
            .is_some_and(|u| u.dport == UDP_PORT)
    };

    // TCP-only admission: none of the UDP drops reaches the perf buffer.
    let mut tcp_only =
        node_ebpf::linux::DropwatchProbe::attach_with(node_ebpf::linux::DropwatchAdmission {
            l4_proto: 6,
            max_events_per_second: 0,
        })
        .expect("attach tcp-only dropwatch");
    udp_burst(200);
    let (events, _) = drain(&mut tcp_only, Duration::from_secs(2));
    let udp_seen = events.iter().filter(|e| is_udp_test_drop(e)).count();
    eprintln!(
        "tcp-only admission: {} events, {udp_seen} test UDP drops",
        events.len()
    );
    assert_eq!(udp_seen, 0, "non-TCP drops are filtered in BPF");
    drop(tcp_only);

    // UDP admission at 20/s: a 500-drop burst is cut down and counted.
    let mut limited =
        node_ebpf::linux::DropwatchProbe::attach_with(node_ebpf::linux::DropwatchAdmission {
            l4_proto: 17,
            max_events_per_second: 20,
        })
        .expect("attach rate-limited dropwatch");
    udp_burst(500);
    let (events, stats) = drain(&mut limited, Duration::from_secs(2));
    let udp_seen = events.iter().filter(|e| is_udp_test_drop(e)).count();
    eprintln!(
        "rate-limited admission: {udp_seen} test UDP drops reported, {} suppressed, {} lost",
        stats.bpf_rate_limited, stats.lost_samples
    );
    assert!(udp_seen > 0, "admitted drops still arrive");
    assert!(
        udp_seen <= 60,
        "at most a few 1 s windows of 20: {udp_seen}"
    );
    assert!(
        stats.bpf_rate_limited >= 400,
        "suppressed drops are counted"
    );
    assert_eq!(stats.lost_samples, 0, "nothing is lost in the perf buffer");
}
