//! `netdev_txqueue_timeout` event tracer: emits an event whenever a
//! network device transmit queue times out (tracepoint
//! `net/net_dev_xmit_timeout`).
//!
//! The event body uses stable json tags
//! (`queue_index` / `device_name` / `driver_name`). Lost and malformed
//! perf-buffer samples surface as an `agent.bpf_lost_samples` health event.

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::resource::HostResource;
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{NetdevTxqueueTimeoutEvent, NetdevTxqueueTimeoutProbeStats};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Narrow BPF port consumed by the collector.
pub trait TxqueueTimeoutSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<NetdevTxqueueTimeoutEvent>;
    fn stats(&self) -> NetdevTxqueueTimeoutProbeStats;
}

#[cfg(target_os = "linux")]
impl TxqueueTimeoutSource for node_ebpf::linux::NetdevTxqueueTimeoutProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }

    fn take_events(&mut self) -> Vec<NetdevTxqueueTimeoutEvent> {
        node_ebpf::linux::NetdevTxqueueTimeoutProbe::take_events(self)
    }

    fn stats(&self) -> NetdevTxqueueTimeoutProbeStats {
        node_ebpf::linux::NetdevTxqueueTimeoutProbe::stats(self)
    }
}

/// TX queue timeout tracer.
pub struct NetdevTxqueueTimeoutCollector {
    id: CollectorId,
    probe: Box<dyn TxqueueTimeoutSource>,
    platform: Arc<dyn node_platform::Platform>,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for NetdevTxqueueTimeoutCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevTxqueueTimeoutCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetdevTxqueueTimeoutCollector {
    pub fn new(
        probe: Box<dyn TxqueueTimeoutSource>,
        platform: Arc<dyn node_platform::Platform>,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("netdev_txqueue_timeout"),
            probe,
            platform,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }

    /// Ticks that failed (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }
}

impl Collector for NetdevTxqueueTimeoutCollector {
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

        let mut records: Vec<CollectedRecord> = self
            .probe
            .take_events()
            .into_iter()
            .map(|event| normalize(event, &clock, resource.clone()))
            .map(CollectedRecord::Event)
            .collect();

        // Lost/malformed sample deltas become a queryable health event.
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
                    "collector": "netdev_txqueue_timeout",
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

/// Normalize one ABI record into the v1 event contract.
fn normalize(
    event: NetdevTxqueueTimeoutEvent,
    clock: &node_platform::clock::MonotonicToWall,
    resource: HostResource,
) -> HostEvent {
    let observed = clock.now_unix_ns();
    HostEvent {
        schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
        id: Uuid::now_v7(),
        domain: EventDomain::HostKernel,
        name: "netdev_txqueue_timeout".to_string(),
        kind: EventKind::Anomaly,
        severity: Severity::Error,
        time_unix_nano: clock.to_unix_ns(event.ktime_ns),
        observed_time_unix_nano: observed,
        body: serde_json::json!({
            "queue_index": event.queue_index,
            "device_name": event.name_str(),
            "driver_name": event.driver_str(),
        }),
        collector_name: Some("netdev_txqueue_timeout".to_string()),
        task_id: None,
        resource,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_ebpf::BpfError;

    struct FakeSource {
        events: Vec<NetdevTxqueueTimeoutEvent>,
        stats: Arc<std::sync::Mutex<NetdevTxqueueTimeoutProbeStats>>,
    }

    impl TxqueueTimeoutSource for FakeSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<NetdevTxqueueTimeoutEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> NetdevTxqueueTimeoutProbeStats {
            let s = self.stats.lock().unwrap();
            NetdevTxqueueTimeoutProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    fn fake_platform() -> Arc<dyn node_platform::Platform> {
        crate::test_platform::FakePlatform::arc()
    }

    fn sample_event() -> NetdevTxqueueTimeoutEvent {
        let mut name = [0u8; 16];
        name[..4].copy_from_slice(b"eth0");
        let mut driver = [0u8; 16];
        driver[..5].copy_from_slice(b"ixgbe");
        NetdevTxqueueTimeoutEvent {
            queue_index: 3,
            name,
            driver,
            ktime_ns: 0,
        }
    }

    #[test]
    fn normalizes_abi_record_with_stable_json_tags() {
        let source = FakeSource {
            events: vec![sample_event()],
            stats: Arc::new(std::sync::Mutex::new(
                NetdevTxqueueTimeoutProbeStats::default(),
            )),
        };
        let mut collector = NetdevTxqueueTimeoutCollector::new(Box::new(source), fake_platform());
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("emits events");
        };
        assert_eq!(event.name, "netdev_txqueue_timeout");
        assert_eq!(event.kind, EventKind::Anomaly);
        assert_eq!(event.severity, Severity::Error);
        // The body's json tags, not the Rust field names.
        assert_eq!(event.body["queue_index"], 3);
        assert_eq!(event.body["device_name"], "eth0");
        assert_eq!(event.body["driver_name"], "ixgbe");

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
        event.validate().expect("valid event");
    }

    #[test]
    fn quiet_tick_produces_no_records() {
        let source = FakeSource {
            events: Vec::new(),
            stats: Arc::new(std::sync::Mutex::new(
                NetdevTxqueueTimeoutProbeStats::default(),
            )),
        };
        let mut collector = NetdevTxqueueTimeoutCollector::new(Box::new(source), fake_platform());
        assert!(collector.tick().is_empty());
    }

    #[test]
    fn lost_sample_delta_becomes_health_event() {
        let stats = Arc::new(std::sync::Mutex::new(NetdevTxqueueTimeoutProbeStats {
            lost_samples: 2,
            malformed_samples: 0,
        }));
        let mut collector = NetdevTxqueueTimeoutCollector::new(
            Box::new(FakeSource {
                events: Vec::new(),
                stats: stats.clone(),
            }),
            fake_platform(),
        );
        // Baseline captured at construction: quiet.
        assert!(collector.tick().is_empty());
        stats.lock().unwrap().lost_samples = 5;
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("health event");
        };
        assert_eq!(event.name, "agent.bpf_lost_samples");
        assert_eq!(event.body["collector"], "netdev_txqueue_timeout");
        assert_eq!(event.body["lost_samples"], 3);
    }
}
