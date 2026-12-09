//! `netdev_bonding_lacp` event tracer: LACP 802.3ad
//! collecting/distributing disabled events on bond interfaces.
//!
//! Semantics:
//! - the kprobe fires on `ad_disable_collecting_distributing` (bonding
//!   module); the BPF record is notification-only, the event body carries
//!   the full `/proc/net/bonding` dump (`content` json tag);
//! - the tracer runs whenever the bonding module is loaded (the kprobe
//!   target exists), not only when a mode-4 (802.3ad) bond already exists
//!   at startup, so bonds created later are covered too — the kprobe only fires on an
//!   802.3ad port leaving collecting/distributing, so it costs nothing on
//!   hosts without such bonds;
//! - a `lacp_total` cumulative counter tracks how many disable events
//!   were observed.

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::metric::{MetricRecord, MetricValue, Temporality};
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{NetdevBondingLacpEvent, NetdevBondingLacpProbeStats};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Narrow BPF port consumed by the collector.
pub trait LacpSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<NetdevBondingLacpEvent>;
    fn stats(&self) -> NetdevBondingLacpProbeStats;
}

#[cfg(target_os = "linux")]
impl LacpSource for node_ebpf::linux::NetdevBondingLacpProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }

    fn take_events(&mut self) -> Vec<NetdevBondingLacpEvent> {
        node_ebpf::linux::NetdevBondingLacpProbe::take_events(self)
    }

    fn stats(&self) -> NetdevBondingLacpProbeStats {
        node_ebpf::linux::NetdevBondingLacpProbe::stats(self)
    }
}

/// Narrow platform port: the /proc/net/bonding dump.
pub trait LacpPlatform: Send + Sync {
    /// Full `/proc/net/bonding` dump (every file, prefixed with its path).
    fn bonding_dump(&self) -> Result<String, node_platform::PlatformError>;
}

/// Production platform: /proc/net/bonding dump.
struct ProcLacpPlatform {
    root: std::path::PathBuf,
}

impl LacpPlatform for ProcLacpPlatform {
    fn bonding_dump(&self) -> Result<String, node_platform::PlatformError> {
        read_all_files(&self.root.join("proc/net/bonding"))
    }
}

/// Concatenate every file under the directory,
/// each prefixed with its path.
fn read_all_files(dir: &std::path::Path) -> Result<String, node_platform::PlatformError> {
    fn walk(dir: &std::path::Path, out: &mut String) -> Result<(), node_platform::PlatformError> {
        let entries =
            std::fs::read_dir(dir).map_err(|source| node_platform::PlatformError::Read {
                path: dir.to_path_buf(),
                source,
            })?;
        for entry in entries {
            let entry = entry.map_err(|source| node_platform::PlatformError::Read {
                path: dir.to_path_buf(),
                source,
            })?;
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out)?;
                continue;
            }
            let data = std::fs::read_to_string(&path).map_err(|source| {
                node_platform::PlatformError::Read {
                    path: path.clone(),
                    source,
                }
            })?;
            out.push_str(&path.display().to_string());
            out.push('\n');
            out.push_str(&data);
        }
        Ok(())
    }
    let mut content = String::new();
    walk(dir, &mut content)?;
    Ok(content)
}

/// LACP disable tracer.
pub struct NetdevBondingLacpCollector {
    id: CollectorId,
    probe: Box<dyn LacpSource>,
    platform: Arc<dyn node_platform::Platform>,
    lacp_platform: Box<dyn LacpPlatform>,
    /// Cumulative disable-event count.
    count: u64,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for NetdevBondingLacpCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevBondingLacpCollector")
            .field("id", &self.id)
            .field("count", &self.count)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetdevBondingLacpCollector {
    pub fn new(probe: Box<dyn LacpSource>, platform: Arc<dyn node_platform::Platform>) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("netdev_bonding_lacp"),
            probe,
            platform,
            lacp_platform: Box::new(ProcLacpPlatform {
                root: std::path::PathBuf::from("/"),
            }),
            count: 0,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }

    /// Test/embedding constructor with an injected platform port.
    pub fn with_lacp_platform(
        probe: Box<dyn LacpSource>,
        platform: Arc<dyn node_platform::Platform>,
        lacp_platform: Box<dyn LacpPlatform>,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("netdev_bonding_lacp"),
            probe,
            platform,
            lacp_platform,
            count: 0,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }

    /// Cumulative disable-event count (self-monitoring).
    pub fn count(&self) -> u64 {
        self.count
    }
}

impl Collector for NetdevBondingLacpCollector {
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
        let events = self.probe.take_events();
        if !events.is_empty() {
            self.count += events.len() as u64;
            // One event per disable (one per perf record), each at its
            // kernel time. The body is the /proc/net/bonding dump, read once
            // per drain; a read failure skips the events, the counter still
            // advances.
            match self.lacp_platform.bonding_dump() {
                Ok(content) => {
                    for event in &events {
                        records.push(CollectedRecord::Event(HostEvent {
                            schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                            id: Uuid::now_v7(),
                            domain: EventDomain::HostKernel,
                            name: "lacp".to_string(),
                            kind: EventKind::StateChange,
                            severity: Severity::Warn,
                            time_unix_nano: clock.to_unix_ns(event.ktime_ns),
                            observed_time_unix_nano: observed,
                            body: serde_json::json!({ "content": content }),
                            collector_name: Some("netdev_bonding_lacp".to_string()),
                            task_id: None,
                            resource: resource.clone(),
                        }));
                    }
                }
                Err(e) => {
                    self.error_count += 1;
                    let _ = e;
                }
            }
        }

        // Cumulative counter.
        if self.count > 0 {
            records.push(CollectedRecord::Metric(MetricRecord {
                name: "molesignal_host_netdev_bonding_lacp_total".to_string(),
                description: "lacp disabled count".to_string(),
                unit: None,
                kind: host_observe::metric::MetricKind::Sum,
                value: MetricValue::Int(self.count as i64),
                temporality: Some(Temporality::Cumulative),
                monotonic: Some(true),
                labels: Default::default(),
                start_time_unix_nano: None,
                time_unix_nano: observed,
                resource: resource.clone(),
            }));
        }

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
                    "collector": "netdev_bonding_lacp",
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
        events: Vec<NetdevBondingLacpEvent>,
        stats: Arc<std::sync::Mutex<NetdevBondingLacpProbeStats>>,
    }

    impl LacpSource for FakeSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<NetdevBondingLacpEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> NetdevBondingLacpProbeStats {
            let s = self.stats.lock().unwrap();
            NetdevBondingLacpProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    struct FakeLacpPlatform {
        /// `Some(content)` for a successful dump, `None` to simulate a
        /// read failure.
        dump: Option<String>,
    }

    impl LacpPlatform for FakeLacpPlatform {
        fn bonding_dump(&self) -> Result<String, node_platform::PlatformError> {
            match &self.dump {
                Some(content) => Ok(content.clone()),
                None => Err(node_platform::PlatformError::Unimplemented("bonding_dump")),
            }
        }
    }

    fn collector_with(
        events: Vec<NetdevBondingLacpEvent>,
        dump: Option<String>,
    ) -> NetdevBondingLacpCollector {
        NetdevBondingLacpCollector::with_lacp_platform(
            Box::new(FakeSource {
                events,
                stats: Arc::new(std::sync::Mutex::new(NetdevBondingLacpProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeLacpPlatform { dump }),
        )
    }

    #[test]
    fn disable_event_carries_bonding_dump_and_counter() {
        let mut collector = collector_with(
            vec![NetdevBondingLacpEvent::default()],
            Some("Ethernet Channel Bonding Driver\nbond0\n".to_string()),
        );
        let records = collector.tick();
        // One event + one cumulative counter.
        assert_eq!(records.len(), 2);
        let event = records
            .iter()
            .find_map(|r| match r {
                CollectedRecord::Event(e) => Some(e),
                _ => None,
            })
            .expect("event");
        // Canonical event name is `lacp`.
        assert_eq!(event.name, "lacp");
        assert_eq!(event.kind, EventKind::StateChange);
        assert_eq!(event.severity, Severity::Warn);
        assert!(
            event.body["content"]
                .as_str()
                .unwrap()
                .contains("Ethernet Channel Bonding Driver")
        );

        let metric = records
            .iter()
            .find_map(|r| match r {
                CollectedRecord::Metric(m) => Some(m),
                _ => None,
            })
            .expect("counter");
        assert_eq!(metric.name, "molesignal_host_netdev_bonding_lacp_total");
        assert_eq!(metric.value, MetricValue::Int(1));

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
        event.validate().expect("valid event");
    }

    #[test]
    fn every_disable_in_a_drain_is_its_own_event() {
        // One event per perf record: a flap drained in one tick must not
        // collapse into a single event.
        let base = node_platform::clock::MonotonicToWall::sample().now_monotonic_ns();
        let mut collector = collector_with(
            vec![
                NetdevBondingLacpEvent {
                    ktime_ns: base - 3_000_000_000,
                },
                NetdevBondingLacpEvent {
                    ktime_ns: base - 1_000_000_000,
                },
            ],
            Some("bond0\n".to_string()),
        );
        let events: Vec<_> = collector
            .tick()
            .into_iter()
            .filter_map(|r| match r {
                CollectedRecord::Event(e) => Some(e),
                _ => None,
            })
            .collect();
        assert_eq!(events.len(), 2);
        let gap = events[1].time_unix_nano - events[0].time_unix_nano;
        assert!(
            (1_900_000_000..2_100_000_000).contains(&gap),
            "own kernel times: {gap}"
        );
    }

    #[test]
    fn bonding_dump_failure_skips_event_keeps_counter() {
        let mut collector = collector_with(vec![NetdevBondingLacpEvent::default()], None);
        let records = collector.tick();
        // No event, but the counter still advances.
        assert_eq!(records.len(), 1);
        assert!(matches!(
            &records[0],
            CollectedRecord::Metric(m) if m.value == MetricValue::Int(1)
        ));
    }

    #[test]
    fn quiet_tick_no_counter_before_first_event() {
        let mut collector = collector_with(Vec::new(), Some(String::new()));
        assert!(collector.tick().is_empty());
    }

    #[test]
    fn read_all_files_concatenates_with_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("proc/net/bonding");
        std::fs::create_dir_all(&base).expect("mkdir");
        std::fs::write(base.join("bond0"), "Bonding Mode: 802.3ad\n").expect("bond0");
        let content = read_all_files(&base).expect("dump");
        assert!(content.contains("bond0"));
        assert!(content.contains("Bonding Mode: 802.3ad"));
    }
}
