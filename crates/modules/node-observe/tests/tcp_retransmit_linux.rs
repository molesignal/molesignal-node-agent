//! Linux integration test for the `tcp_retransmit` tracer.
//!
//! Attaches the three hooks on a real kernel, then manufactures genuine
//! retransmissions: `tc netem` drops 30% of loopback packets while a
//! large local transfer runs, forcing RTO and fast retransmits. Asserts
//! the emitted events carry real connection fields (addresses, ports,
//! sequence numbers), a known classification (phase/reason), and pass
//! the schema gate.
//!
//! Restores the qdisc on exit. Requires root with BTF and `tc`; skips
//! with a printed reason otherwise.
//!
//!   cargo test -p node-observe --test tcp_retransmit_linux

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use node_observe::tcp_retransmit::{
    DropCorrelationCache, TcpRetransmitCollector, TcpRetransmitSource,
};
use node_observe::{CollectedRecord, Collector};

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    None
}

struct QdiscCleanup;

impl Drop for QdiscCleanup {
    fn drop(&mut self) {
        let _ = std::process::Command::new("tc")
            .args(["qdisc", "del", "dev", "lo", "root"])
            .output();
    }
}

fn run(cmd: &str, args: &[&str]) -> bool {
    std::process::Command::new(cmd)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn tcp_retransmit_captures_real_retransmissions() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Real kernel attach (both tracepoints; TLP kprobe optional).
    let probe =
        node_ebpf::linux::TcpRetransmitProbe::attach().expect("attach tcp_retransmit probe");
    let wrapper = Wrapper { probe };

    // 30% packet loss on loopback forces retransmissions.
    let _qdisc = QdiscCleanup;
    if !run(
        "tc",
        &["qdisc", "add", "dev", "lo", "root", "netem", "loss", "30%"],
    ) {
        eprintln!("SKIP: cannot configure tc netem on lo");
        return;
    }

    // A local transfer: netcat-ish via bash /dev/tcp with bulk data, or
    // curl against the local docker-proxy port if something listens.
    // Simplest reliable bulk: iperf-less dd over /dev/tcp to a listener.
    let listener = std::process::Command::new("bash")
        .arg("-c")
        .arg("exec 3<>/dev/tcp/127.0.0.1/39111 & { nc -l -p 39111 >/dev/null & } 2>/dev/null; sleep 0.2; true")
        .output();
    let _ = listener;
    // dd bulk transfer in the background; retransmissions occur on the
    // lossy loopback regardless of whether the reader drains.
    let transfer = std::process::Command::new("bash")
        .arg("-c")
        .arg(
            "for i in $(seq 1 200); do \
                 exec 3<>/dev/tcp/127.0.0.1/39112 2>/dev/null && \
                 head -c 100000 /dev/zero >&3 && exec 3<&-; \
             done",
        )
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let _ = std::process::Command::new("bash")
        .arg("-c")
        .arg("nc -l -p 39112 >/dev/null 2>&1 & nc -l -p 39111 >/dev/null 2>&1 & sleep 6")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();

    // Drain ticks until retransmit events arrive (or deadline).
    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let mut collector = TcpRetransmitCollector::new(
        Box::new(wrapper),
        platform,
        Arc::new(DropCorrelationCache::new()),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut events = Vec::new();
    while Instant::now() < deadline {
        for record in collector.tick() {
            if let CollectedRecord::Event(e) = record
                && e.name == "tcp_retransmit"
            {
                events.push(e);
            }
        }
        if events.len() >= 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    if let Ok(mut transfer) = transfer {
        let _ = transfer.kill();
    }

    assert!(
        !events.is_empty(),
        "expected retransmit events under 30% loopback loss"
    );
    let event = &events[0];
    eprintln!(
        "tcp_retransmit event: type={} reason={} phase={} {}:{} -> {}:{} seq={} state={}",
        event.body["event_type"],
        event.body["tcp_reason"],
        event.body["phase"],
        event.body["tcp_saddr"],
        event.body["tcp_sport"],
        event.body["tcp_daddr"],
        event.body["tcp_dport"],
        event.body["tcp_seq"],
        event.body["tcp_state"],
    );

    assert_eq!(event.body["event_type"], "tcp_retransmit_skb");
    assert_eq!(event.body["tcp_saddr"], "127.0.0.1");
    assert_eq!(event.body["tcp_daddr"], "127.0.0.1");
    assert!(event.body["tcp_sport"].is_u64());
    assert!(event.body["tcp_dport"].is_u64());
    assert!(event.body["tcp_seq"].is_u64());
    // Classification is one of the known reasons.
    let reason = event.body["tcp_reason"].as_str().unwrap();
    assert!(
        [
            "RTO",
            "fast_retransmit",
            "reorder_prone_fast",
            "TLP",
            "unknown"
        ]
        .contains(&reason),
        "unknown reason: {reason}"
    );
    let phase = event.body["phase"].as_str().unwrap();
    assert!(["connect", "data", "close"].contains(&phase));
    assert_eq!(event.body["drop_location"], "network_or_host_hardware");

    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    for e in &events {
        registry.validate_event(e).expect("schema-valid");
        e.validate().expect("valid event");
    }
}

struct Wrapper {
    probe: node_ebpf::linux::TcpRetransmitProbe,
}

impl TcpRetransmitSource for Wrapper {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }
    fn take_events(&mut self) -> Vec<node_ebpf::abi::TcpRetransmitEvent> {
        self.probe.take_events()
    }
    fn stats(&self) -> node_ebpf::abi::TcpRetransmitProbeStats {
        self.probe.stats()
    }
}
