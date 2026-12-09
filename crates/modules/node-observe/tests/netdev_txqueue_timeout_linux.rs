//! Linux integration test for the `netdev_txqueue_timeout` probe.
//!
//! Attaches the tracepoint probe on a real kernel (load + verifier +
//! attach) and drives the collector end to end with a fabricated ABI
//! record through the normalization contract — a real TX timeout needs a
//! stalled transmit queue, which no test should manufacture on a shared
//! box. Requires root with BTF; skips with a printed reason otherwise.
//!
//!   cargo test -p node-observe --test netdev_txqueue_timeout_linux

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use node_ebpf::abi::NetdevTxqueueTimeoutEvent;
use node_observe::netdev_txqueue_timeout::{NetdevTxqueueTimeoutCollector, TxqueueTimeoutSource};
use node_observe::{CollectedRecord, Collector};

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root (CAP_BPF / CAP_SYS_ADMIN)");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    if !PathBuf::from("/sys/kernel/tracing/events/net/net_dev_xmit_timeout").exists() {
        return Some("tracepoint net/net_dev_xmit_timeout not available");
    }
    None
}

#[test]
fn probe_attaches_and_collector_normalizes_fabricated_records() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // 1. Real kernel attach: load + verifier + tracepoint attach.
    let probe = node_ebpf::linux::NetdevTxqueueTimeoutProbe::attach()
        .expect("attach netdev_txqueue_timeout probe");
    let mut wrapped = ProbeWrapper {
        probe,
        injected: Vec::new(),
    };

    // 2. A quiet poll on a real socket must not fail.
    wrapped.poll().expect("poll");

    // 3. Drive the collector with a fabricated record (the real timeout
    //    path needs a stalled tx queue; the normalization contract is
    //    identical).
    let mut name = [0u8; 16];
    name[..4].copy_from_slice(b"eth0");
    let mut driver = [0u8; 16];
    driver[..5].copy_from_slice(b"ixgbe");
    wrapped.injected.push(NetdevTxqueueTimeoutEvent {
        queue_index: 7,
        name,
        driver,
        ktime_ns: 0,
    });

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let mut collector = NetdevTxqueueTimeoutCollector::new(Box::new(wrapped), platform);
    let records = collector.tick();
    assert_eq!(records.len(), 1);
    let CollectedRecord::Event(event) = &records[0] else {
        panic!("emits events");
    };
    assert_eq!(event.name, "netdev_txqueue_timeout");
    assert_eq!(event.body["queue_index"], 7);
    assert_eq!(event.body["device_name"], "eth0");
    assert_eq!(event.body["driver_name"], "ixgbe");

    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(event).expect("schema-valid");
    event.validate().expect("valid event");
}

/// Wraps the real probe; fabricated records are drained alongside the
/// real ones (none in the test window).
struct ProbeWrapper {
    probe: node_ebpf::linux::NetdevTxqueueTimeoutProbe,
    injected: Vec<NetdevTxqueueTimeoutEvent>,
}

impl TxqueueTimeoutSource for ProbeWrapper {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }

    fn take_events(&mut self) -> Vec<NetdevTxqueueTimeoutEvent> {
        let mut events = self.probe.take_events();
        events.append(&mut self.injected);
        events
    }

    fn stats(&self) -> node_ebpf::abi::NetdevTxqueueTimeoutProbeStats {
        self.probe.stats()
    }
}
