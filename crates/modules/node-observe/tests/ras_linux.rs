//! Linux integration test for the `ras` probe.
//!
//! Attaches the probe on a real kernel (load + verifier + per-section
//! attach) and drives the collector with fabricated records through the
//! full decoding path. A real hardware error obviously cannot be
//! manufactured; the tracepoint attach proves the kernel accepts the
//! programs and the decode contract is covered by the unit fixtures.
//!
//! Kernels without the `ras` tracepoint subsystem skip with a printed
//! reason (the run loop reports Unsupported there).
//!
//!   cargo test -p node-observe --test ras_linux

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use node_ebpf::abi::{RAS_EVENT_INFO_SIZE, RasEvent};
use node_observe::ras::{RasCollector, RasSource};
use node_observe::{CollectedRecord, Collector};

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    if !node_ebpf::linux::RasProbe::kernel_supports_ras() {
        return Some("ras tracepoint subsystem absent (stripped kernel)");
    }
    None
}

#[test]
fn ras_probe_attaches_and_collector_decodes_fabricated_events() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Real kernel attach: load + verifier + every section for this arch.
    let probe = node_ebpf::linux::RasProbe::attach().expect("attach ras probe");
    let mut wrapped = Wrapper {
        probe,
        injected: vec![mce_event(), edac_event()],
    };

    // A quiet poll on the real socket must not fail.
    wrapped.poll().expect("poll");

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let mut collector = RasCollector::new(Box::new(wrapped), platform);
    let records = collector.tick();

    let events: Vec<_> = records
        .iter()
        .filter_map(|r| match r {
            CollectedRecord::Event(e) => Some(e),
            _ => None,
        })
        .collect();
    assert_eq!(events.len(), 2, "mce + edac events");
    assert_eq!(events[0].body["event"], "MCE");
    assert_eq!(events[0].body["type"], "UncorrectedRecoverable");
    assert_eq!(events[1].body["event"], "EDAC");
    assert_eq!(events[1].body["type"], "Corrected");

    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    for e in &events {
        registry.validate_event(e).expect("schema-valid");
        e.validate().expect("valid event");
    }

    // Per-type counters.
    let metric_names: Vec<String> = records
        .iter()
        .filter_map(|r| match r {
            CollectedRecord::Metric(m) => Some(m.name.clone()),
            _ => None,
        })
        .collect();
    assert!(metric_names.contains(&"molesignal_host_ras_hw_err_total".to_string()));
}

struct Wrapper {
    probe: node_ebpf::linux::RasProbe,
    injected: Vec<RasEvent>,
}

impl RasSource for Wrapper {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }
    fn take_events(&mut self) -> Vec<RasEvent> {
        let mut events = self.probe.take_events();
        events.append(&mut self.injected);
        events
    }
    fn stats(&self) -> node_ebpf::abi::RasProbeStats {
        self.probe.stats()
    }
}

/// MCE record with the UC (uncorrected) status bit.
fn mce_event() -> RasEvent {
    let mut ev = RasEvent {
        type_: 0,
        pad0: 0,
        timestamp: 1_700_000_000_000_000_000,
        info: [0u8; RAS_EVENT_INFO_SIZE],
    };
    ev.info[24..32].copy_from_slice(&(1u64 << 61).to_le_bytes());
    ev
}

/// EDAC mc_event: corrected, with a label in the dynamic area.
fn edac_event() -> RasEvent {
    let mut ev = RasEvent {
        type_: 1,
        pad0: 0,
        timestamp: 1_700_000_000_000_000_001,
        info: [0u8; RAS_EVENT_INFO_SIZE],
    };
    // label at absolute offset 60 (start of the dynamic area).
    ev.info[16..20].copy_from_slice(&(60u32 | (4 << 16)).to_le_bytes());
    ev.info[60..64].copy_from_slice(b"mc#0");
    ev
}
