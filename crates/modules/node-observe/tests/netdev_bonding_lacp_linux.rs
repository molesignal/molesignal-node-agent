//! Linux integration test for the `netdev_bonding_lacp` probe.
//!
//! Two paths:
//! - **With bonding support** (root, `modprobe bonding` succeeds): create a
//!   mode-4 bond, attach the kprobe (load + verifier + attach against the
//!   bonding module), drive the collector with a fabricated notification
//!   through the normalization contract (a real LACP disable needs a
//!   partner switch), and clean up.
//! - **Without bonding**: the attach must fail with
//!   `AttachTargetMissing`, which the run loop maps to Unsupported.
//!
//!   cargo test -p node-observe --test netdev_bonding_lacp_linux

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use node_ebpf::abi::NetdevBondingLacpEvent;
use node_observe::netdev_bonding_lacp::{LacpSource, NetdevBondingLacpCollector};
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

struct BondCleanup;

impl Drop for BondCleanup {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip")
            .args(["link", "del", "mslacp0"])
            .output();
    }
}

#[test]
fn lacp_probe_attach_or_clean_unsupported() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Best effort: load the bonding module and create a mode-4 bond so the
    // kprobe target exists.
    let _ = std::process::Command::new("modprobe")
        .arg("bonding")
        .output();
    let bond = std::process::Command::new("ip")
        .args(["link", "add", "mslacp0", "type", "bond", "mode", "802.3ad"])
        .output();
    let bond_created = bond.map(|o| o.status.success()).unwrap_or(false);
    if !bond_created {
        // No bonding support on this host: the attach must be classified
        // as a missing target (Unsupported), never a crash.
        match node_ebpf::linux::NetdevBondingLacpProbe::attach() {
            Err(node_ebpf::BpfError::AttachTargetMissing { .. }) => {
                eprintln!("OK: no bonding module; attach classified as AttachTargetMissing");
            }
            Err(other) => {
                panic!("expected AttachTargetMissing without bonding, got: {other}")
            }
            Ok(_) => panic!("attach must not succeed without a bonding module"),
        }
        return;
    }
    let _cleanup = BondCleanup;

    // Real kernel attach against the loaded bonding module.
    let probe = node_ebpf::linux::NetdevBondingLacpProbe::attach()
        .expect("attach netdev_bonding_lacp probe");

    // Drive the collector with a fabricated notification through the same
    // normalization path a real disable would take.
    let wrapped = Wrapper {
        probe,
        injected: vec![NetdevBondingLacpEvent::default()],
    };
    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let mut collector = NetdevBondingLacpCollector::new(Box::new(wrapped), platform);
    let records = collector.tick();
    // One lacp event + the cumulative counter (dump may be empty for a
    // bond with no ports, but it exists).
    let event = records
        .iter()
        .find_map(|r| match r {
            CollectedRecord::Event(e) => Some(e),
            _ => None,
        })
        .expect("lacp event");
    assert_eq!(event.name, "lacp");
    assert!(event.body["content"].is_string());
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(event).expect("schema-valid");
}

struct Wrapper {
    probe: node_ebpf::linux::NetdevBondingLacpProbe,
    injected: Vec<NetdevBondingLacpEvent>,
}

impl LacpSource for Wrapper {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }
    fn take_events(&mut self) -> Vec<NetdevBondingLacpEvent> {
        let mut events = self.probe.take_events();
        events.append(&mut self.injected);
        events
    }
    fn stats(&self) -> node_ebpf::abi::NetdevBondingLacpProbeStats {
        self.probe.stats()
    }
}
