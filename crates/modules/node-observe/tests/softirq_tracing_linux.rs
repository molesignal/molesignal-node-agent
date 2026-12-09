//! Linux integration test for the `softirq_tracing` probe.
//!
//! Attaches the three hooks on a real kernel (load + verifier + the
//! required attach order), then verifies:
//! - a quiet poll produces no events (the tick machine runs but a healthy
//!   machine has no >10 ms softirq-off stalls);
//! - the collector path with a fabricated record produces a schema-valid
//!   event whose stack is symbolized against the real `/proc/kallsyms`
//!   (the ksym table must resolve a real kernel text address, e.g. the
//!   address of a known symbol found via the table itself).
//!
//! Requires root with BTF; skips with a printed reason otherwise.
//!
//!   cargo test -p node-observe --test softirq_tracing_linux

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;

use node_ebpf::abi::SoftirqTracingEvent;
use node_observe::softirq_tracing::{SoftirqTracingCollector, SoftirqTracingSource};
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

#[test]
fn softirq_tracing_attaches_quiet_and_symbolizes_real_addresses() {
    if let Some(reason) = bpf_ready() {
        eprintln!("SKIP: {reason}");
        return;
    }

    // Real kernel attach in the required order.
    let probe =
        node_ebpf::linux::SoftirqTracingProbe::attach().expect("attach softirq_tracing probe");
    let mut wrapper = Wrapper {
        probe,
        injected: Vec::new(),
    };

    // A healthy machine has no softirq-off stalls: quiet ticks produce
    // nothing (poll the real perf buffer a few times).
    for _ in 0..3 {
        wrapper.poll().expect("poll");
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(wrapper.take_events().is_empty(), "no stalls expected");
    }

    // Fabricate a stall report whose stack contains real kernel text
    // addresses: resolve a few known symbols through the ksym table.
    let vfs_read = node_platform::ksym::ksym_search_addr("vfs_read")
        .or_else(|_| node_platform::ksym::ksym_search_addr("__x64_sys_read"))
        .expect("a known kernel symbol");
    let mut event = SoftirqTracingEvent {
        stack: [0u64; 127],
        stack_size: 16,
        now: 1_000_000_000,
        stall_time: 25_000_000,
        comm: {
            let mut c = [0u8; 16];
            c[..11].copy_from_slice(b"stress_task");
            c
        },
        pid: 4242,
        cpu: 3,
    };
    event.stack[0] = vfs_read + 0x10;
    event.stack[1] = vfs_read;
    wrapper.injected.push(event);

    let platform = Arc::new(node_platform::LinuxProcfsPlatform::new());
    let mut collector = SoftirqTracingCollector::new(Box::new(wrapper), platform);
    let records = collector.tick();
    assert_eq!(records.len(), 1);
    let CollectedRecord::Event(event) = &records[0] else {
        panic!("event");
    };
    assert_eq!(event.name, "softirq_tracing");
    assert_eq!(event.body["comm"], "stress_task");
    assert_eq!(event.body["offtime"], 25_000_000);

    // The stack must be symbolized against the real kallsyms: the frame
    // format is `name/+offset [kernel]` (or a module tag).
    let stack = event.body["stack"].as_str().expect("stack string");
    eprintln!("symbolized stack: {stack}");
    assert!(stack.starts_with("stack:\n"), "stack prefix: {stack:?}");
    let frames: Vec<&str> = stack.lines().skip(1).collect();
    assert_eq!(frames.len(), 2);
    assert!(
        frames[0].starts_with("vfs_read/+16") || frames[0].starts_with("__x64_sys_read/+16"),
        "innermost frame resolves to the real symbol: {}",
        frames[0]
    );

    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(event).expect("schema-valid");
    event.validate().expect("valid event");
}

struct Wrapper {
    probe: node_ebpf::linux::SoftirqTracingProbe,
    injected: Vec<SoftirqTracingEvent>,
}

impl SoftirqTracingSource for Wrapper {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(&mut self.probe)
    }
    fn take_events(&mut self) -> Vec<SoftirqTracingEvent> {
        let mut events = self.probe.take_events();
        events.append(&mut self.injected);
        events
    }
    fn stats(&self) -> node_ebpf::abi::SoftirqTracingProbeStats {
        self.probe.stats()
    }
}
