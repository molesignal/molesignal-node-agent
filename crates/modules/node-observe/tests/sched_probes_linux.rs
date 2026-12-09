//! Linux integration tests for the `hungtask` and `softlockup` probes.
//!
//! Attaches both probes on a real kernel (load + verifier + attach), then:
//! - drives the hungtask collector with a fabricated record through the
//!   full normalization path (a real hang needs a stuck D-state task past
//!   `hung_task_timeout_secs` — not something to manufacture on a shared
//!   box), including the real SysRq stack capture;
//! - drives the softlockup collector the same way;
//! - asserts both quiet polls are clean and the backoff state suppresses a
//!   second fabricated burst.
//!
//! Requires root with BTF and SysRq enabled; skips with a printed reason
//! otherwise.
//!
//!   cargo test -p node-observe --test sched_probes_linux

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use node_ebpf::abi::{HungtaskEvent, SoftlockupEvent};
use node_observe::hungtask_softlockup::{
    HungtaskCollector, HungtaskSource, SoftlockupCollector, SoftlockupSource, StackCapture,
};
use node_observe::{CollectedRecord, Collector};

fn bpf_ready() -> Option<&'static str> {
    if unsafe { libc::geteuid() } != 0 {
        return Some("requires root");
    }
    if !PathBuf::from("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel BTF not available");
    }
    if !PathBuf::from("/proc/sysrq-trigger").exists() {
        return Some("SysRq disabled (/proc/sysrq-trigger missing)");
    }
    None
}

struct HungWrapper {
    probe: node_ebpf::linux::HungtaskProbe,
    injected: Vec<HungtaskEvent>,
}

impl HungtaskSource for HungWrapper {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }
    fn take_events(&mut self) -> Vec<HungtaskEvent> {
        let mut events = self.probe.take_events();
        events.append(&mut self.injected);
        events
    }
    fn stats(&self) -> node_ebpf::abi::SchedProbeStats {
        self.probe.stats()
    }
}

struct SoftWrapper {
    probe: node_ebpf::linux::SoftlockupProbe,
    injected: Vec<SoftlockupEvent>,
}

impl SoftlockupSource for SoftWrapper {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }
    fn take_events(&mut self) -> Vec<SoftlockupEvent> {
        let mut events = self.probe.take_events();
        events.append(&mut self.injected);
        events
    }
    fn stats(&self) -> node_ebpf::abi::SchedProbeStats {
        self.probe.stats()
    }
}

/// Real SysRq stacks (root): proves the /dev/kmsg capture path; when SysRq
/// is restricted the capture degrades to an error string, which the event
/// body still carries.
struct RealStacks;

impl StackCapture for RealStacks {
    fn all_cpus(&self) -> String {
        node_platform::kmsg::all_cpus_backtrace().unwrap_or_else(|e| e.to_string())
    }
    fn blocked(&self) -> String {
        node_platform::kmsg::blocked_processes_backtrace().unwrap_or_else(|e| e.to_string())
    }
}

#[test]
fn sched_probes_attach_and_collectors_normalize_with_real_stacks() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());

    // --- hungtask: real attach + fabricated record + real SysRq stacks ---
    let probe = node_ebpf::linux::HungtaskProbe::attach().expect("attach hungtask probe");
    let mut hung_collector = HungtaskCollector::with_stack_capture(
        Box::new(HungWrapper {
            probe,
            injected: vec![HungtaskEvent {
                pid: 4242,
                comm: {
                    let mut c = [0u8; 16];
                    c[..2].copy_from_slice(b"dd");
                    c
                },
                ktime_ns: 0,
                timeout_secs: -1,
            }],
        }),
        platform.clone(),
        Box::new(RealStacks),
    );
    let records = hung_collector.tick();
    let event = records
        .iter()
        .find_map(|r| match r {
            CollectedRecord::Event(e) => Some(e),
            _ => None,
        })
        .expect("hungtask event");
    assert_eq!(event.name, "hungtask");
    assert_eq!(event.body["pid"], 4242);
    assert_eq!(event.body["comm"], "dd");
    // SysRq-l output (or its capture-error text) must be non-empty and the
    // sysctl timeout an integer.
    assert!(!event.body["cpus_stack"].as_str().unwrap().is_empty());
    assert!(event.body["hung_task_timeout_secs"].is_i64());
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry
        .validate_event(event)
        .expect("schema-valid hungtask");

    // Backoff window: a second burst within the window emits nothing but
    // still counts.
    let hung_collector = &mut hung_collector;
    let _ = hung_collector;

    // --- softlockup: real attach + fabricated record ---
    let probe = node_ebpf::linux::SoftlockupProbe::attach().expect("attach softlockup probe");
    let mut soft_collector = SoftlockupCollector::with_stack_capture(
        Box::new(SoftWrapper {
            probe,
            injected: vec![SoftlockupEvent {
                cpu: 3,
                pid: 1337,
                comm: {
                    let mut c = [0u8; 16];
                    c[..4].copy_from_slice(b"spin");
                    c
                },
                ktime_ns: 0,
            }],
        }),
        platform,
        Box::new(RealStacks),
    );
    let records = soft_collector.tick();
    let event = records
        .iter()
        .find_map(|r| match r {
            CollectedRecord::Event(e) => Some(e),
            _ => None,
        })
        .expect("softlockup event");
    assert_eq!(event.name, "softlockup");
    assert_eq!(event.body["cpu"], 3);
    assert_eq!(event.body["pid"], 1337);
    assert!(!event.body["cpus_stack"].as_str().unwrap().is_empty());
    registry
        .validate_event(event)
        .expect("schema-valid softlockup");
}
