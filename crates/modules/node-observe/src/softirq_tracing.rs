//! `softirq_tracing` event tracer: softirq-disabled stalls with
//! kernel stack symbolization.
//!
//! Semantics:
//! - events from `ksoftirqd` and `swapper` threads are noise and are
//!   dropped (comm prefix checks);
//! - the kernel stack addresses are symbolized through `/proc/kallsyms`
//!   (`node_platform::ksym`) capped at `KSYM_STACK_MAX_DEPTH`, and
//!   the body's `stack` field is formatted as `stack:\\n<frames>`;
//! - the configured threshold (default 10 ms) is reported in the body.

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{SoftirqTracingEvent, SoftirqTracingProbeStats};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Default softirq-disabled threshold: 10 ms, in nanoseconds.
pub const DEFAULT_SOFTIRQ_THRESHOLD_NS: u64 = 10_000_000;

/// Narrow BPF port consumed by the collector.
pub trait SoftirqTracingSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<SoftirqTracingEvent>;
    fn stats(&self) -> SoftirqTracingProbeStats;
}

#[cfg(target_os = "linux")]
impl SoftirqTracingSource for node_ebpf::linux::SoftirqTracingProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<SoftirqTracingEvent> {
        node_ebpf::linux::SoftirqTracingProbe::take_events(self)
    }
    fn stats(&self) -> SoftirqTracingProbeStats {
        node_ebpf::linux::SoftirqTracingProbe::stats(self)
    }
}

/// Kernel-stack symbolizer port (injectable for tests).
pub trait StackSymbolizer: Send + Sync {
    /// Resolve raw stack addresses into frame strings (innermost first),
    /// capped at `max_depth`.
    fn resolve(&self, stack: &[u64], max_depth: usize) -> Vec<String>;
}

/// Production symbolizer: /proc/kallsyms via `node_platform::ksym`.
pub struct KsymSymbolizer;

impl StackSymbolizer for KsymSymbolizer {
    fn resolve(&self, stack: &[u64], max_depth: usize) -> Vec<String> {
        node_platform::ksym::ksym_stack_strs(stack, max_depth)
    }
}

/// Noise filter: ksoftirqd and swapper threads do not indicate a real
/// softirq-off stall (comm prefix checks).
pub fn is_noise(comm: &str) -> bool {
    comm.starts_with("ksoftirqd") || comm.starts_with("swapper")
}

/// softirq-off stall tracer.
pub struct SoftirqTracingCollector {
    id: CollectorId,
    probe: Box<dyn SoftirqTracingSource>,
    platform: Arc<dyn node_platform::Platform>,
    symbolizer: Box<dyn StackSymbolizer>,
    threshold_ns: u64,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for SoftirqTracingCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftirqTracingCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl SoftirqTracingCollector {
    pub fn new(
        probe: Box<dyn SoftirqTracingSource>,
        platform: Arc<dyn node_platform::Platform>,
    ) -> Self {
        Self::with_symbolizer(
            probe,
            platform,
            Box::new(KsymSymbolizer),
            DEFAULT_SOFTIRQ_THRESHOLD_NS,
        )
    }

    pub fn with_symbolizer(
        probe: Box<dyn SoftirqTracingSource>,
        platform: Arc<dyn node_platform::Platform>,
        symbolizer: Box<dyn StackSymbolizer>,
        threshold_ns: u64,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("softirq_tracing"),
            probe,
            platform,
            symbolizer,
            threshold_ns,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }
}

impl Collector for SoftirqTracingCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        // Events carry their kernel time (bpf_ktime_get_ns); one sampled
        // offset converts this drain's events to wall-clock time.
        let clock = node_platform::clock::MonotonicToWall::sample();
        let observed = clock.now_unix_ns();

        if self.probe.poll().is_err() {
            self.error_count += 1;
        }

        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };

        let mut records: Vec<CollectedRecord> = Vec::new();
        for event in self.probe.take_events() {
            let comm = event.comm_str().to_string();
            if is_noise(&comm) {
                continue;
            }

            // Symbolize the captured stack (capped at `KSYM_STACK_MAX_DEPTH`).
            let frames = self.symbolizer.resolve(
                event.stack_frames(),
                node_platform::ksym::KSYM_STACK_MAX_DEPTH,
            );
            let stack = if frames.is_empty() {
                String::new()
            } else {
                format!("stack:\n{}", frames.join("\n"))
            };

            records.push(CollectedRecord::Event(HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "softirq_tracing".to_string(),
                kind: EventKind::Anomaly,
                severity: Severity::Error,
                time_unix_nano: clock.to_unix_ns(event.now),
                observed_time_unix_nano: observed,
                body: serde_json::json!({
                    "offtime": event.stall_time,
                    "threshold": self.threshold_ns,
                    "comm": comm,
                    "pid": event.pid,
                    "cpu": event.cpu,
                    "now": event.now,
                    "stack": stack,
                }),
                collector_name: Some("softirq_tracing".to_string()),
                task_id: None,
                resource: resource.clone(),
            }));
        }

        // Lost/malformed sample deltas -> health event.
        let stats = self.probe.stats();
        let lost = stats.lost_samples.saturating_sub(self.last_lost_samples);
        let malformed = stats
            .malformed_samples
            .saturating_sub(self.last_malformed_samples);
        if lost > 0 || malformed > 0 {
            self.last_lost_samples = stats.lost_samples;
            self.last_malformed_samples = stats.malformed_samples;
            let schema = host_observe::builtin_lost_samples_schema();
            records.push(CollectedRecord::Event(schema.health_event(
                serde_json::json!({
                    "collector": "softirq_tracing",
                    "lost_samples": lost,
                    "malformed_samples": malformed,
                }),
                observed,
                resource,
            )));
        }
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_ebpf::BpfError;

    struct FakeSource {
        events: Vec<SoftirqTracingEvent>,
        stats: Arc<std::sync::Mutex<SoftirqTracingProbeStats>>,
    }

    impl SoftirqTracingSource for FakeSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<SoftirqTracingEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> SoftirqTracingProbeStats {
            let s = self.stats.lock().unwrap();
            SoftirqTracingProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    struct FakeSymbolizer;

    impl StackSymbolizer for FakeSymbolizer {
        fn resolve(&self, stack: &[u64], max_depth: usize) -> Vec<String> {
            stack[..stack.len().min(max_depth)]
                .iter()
                .map(|&a| format!("sym_{a:#x}"))
                .collect()
        }
    }

    fn sample_event(comm: &str) -> SoftirqTracingEvent {
        let mut c = [0u8; 16];
        c[..comm.len().min(16)].copy_from_slice(&comm.as_bytes()[..comm.len().min(16)]);
        let mut event = SoftirqTracingEvent {
            stack: [0u64; 127],
            stack_size: 0,
            now: 1_000_000_000,
            stall_time: 25_000_000,
            comm: c,
            pid: 4242,
            cpu: 3,
        };
        event.stack[0] = 0xffff_8880_1234_0000;
        event.stack[1] = 0xffff_8880_5678_0000;
        event.stack_size = 16;
        event
    }

    #[test]
    fn noise_threads_are_filtered() {
        assert!(is_noise("ksoftirqd/3"));
        assert!(is_noise("swapper/1"));
        assert!(!is_noise("mydaemon"));
        // Prefix check, not substring.
        assert!(!is_noise("notksoftirqd"));
    }

    #[test]
    fn event_carries_symbolized_stack_and_body_fields() {
        let mut collector = SoftirqTracingCollector::with_symbolizer(
            Box::new(FakeSource {
                events: vec![sample_event("critical_task")],
                stats: Arc::new(std::sync::Mutex::new(SoftirqTracingProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeSymbolizer),
            DEFAULT_SOFTIRQ_THRESHOLD_NS,
        );
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert_eq!(event.name, "softirq_tracing");
        assert_eq!(event.body["comm"], "critical_task");
        assert_eq!(event.body["pid"], 4242);
        assert_eq!(event.body["cpu"], 3);
        assert_eq!(event.body["offtime"], 25_000_000);
        assert_eq!(event.body["threshold"], 10_000_000);
        assert_eq!(event.body["now"], 1_000_000_000);
        assert_eq!(
            event.body["stack"],
            "stack:\nsym_0xffff888012340000\nsym_0xffff888056780000"
        );

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
        event.validate().expect("valid event");
    }

    #[test]
    fn noise_events_produce_nothing() {
        let mut collector = SoftirqTracingCollector::with_symbolizer(
            Box::new(FakeSource {
                events: vec![sample_event("ksoftirqd/0"), sample_event("swapper/2")],
                stats: Arc::new(std::sync::Mutex::new(SoftirqTracingProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeSymbolizer),
            DEFAULT_SOFTIRQ_THRESHOLD_NS,
        );
        assert!(collector.tick().is_empty());
    }

    #[test]
    fn empty_stack_renders_empty_string() {
        let mut event = sample_event("task");
        event.stack_size = 0;
        let mut collector = SoftirqTracingCollector::with_symbolizer(
            Box::new(FakeSource {
                events: vec![event],
                stats: Arc::new(std::sync::Mutex::new(SoftirqTracingProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeSymbolizer),
            DEFAULT_SOFTIRQ_THRESHOLD_NS,
        );
        let records = collector.tick();
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert_eq!(event.body["stack"], "");
    }

    #[test]
    fn stack_frames_slice_respects_size() {
        let event = sample_event("t");
        assert_eq!(
            event.stack_frames(),
            &[0xffff_8880_1234_0000, 0xffff_8880_5678_0000]
        );
        let mut negative = event.clone();
        negative.stack_size = -1;
        assert!(negative.stack_frames().is_empty());
    }
}
