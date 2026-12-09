//! `memory_reclaim_events` event tracer: slow direct reclaim.
//!
//! The BPF side reports each `try_to_free_pages` run longer than the
//! threshold (`MS_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS`, default 900 ms)
//! with the task's cpu cgroup css address. Semantics:
//! - the event name is `memory_reclaim`;
//! - attribution uses the **cpu** css, refreshing once on a miss;
//! - events that resolve to no container are dropped ("we only care about
//!   the container") — counted, never emitted as host events;
//! - body fields `pid` / `comm` / `deltatime` (ns).
//!
//! `pid` is the tgid — the userspace pid the field names — not the raw
//! `pid_tgid` (tgid << 32 | tid) the BPF side carries.

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use node_ebpf::abi::{MemoryReclaimEvent, MemoryReclaimEventsProbeStats};
use node_platform::Platform;
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{ContainerAttribution, CssSubsys};

/// Narrow BPF port.
pub trait MemoryReclaimEventsSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<MemoryReclaimEvent>;
    fn stats(&self) -> MemoryReclaimEventsProbeStats;
}

#[cfg(target_os = "linux")]
impl MemoryReclaimEventsSource for node_ebpf::linux::MemoryReclaimEventsProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        node_ebpf::BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<MemoryReclaimEvent> {
        node_ebpf::linux::MemoryReclaimEventsProbe::take_events(self)
    }
    fn stats(&self) -> MemoryReclaimEventsProbeStats {
        node_ebpf::linux::MemoryReclaimEventsProbe::stats(self)
    }
}

/// Slow direct-reclaim tracer.
pub struct MemoryReclaimEventsCollector {
    id: CollectorId,
    probe: Box<dyn MemoryReclaimEventsSource>,
    platform: Arc<dyn Platform>,
    attribution: Arc<ContainerAttribution>,
    error_count: u64,
    unattributed: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for MemoryReclaimEventsCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryReclaimEventsCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .field("unattributed", &self.unattributed)
            .finish()
    }
}

impl MemoryReclaimEventsCollector {
    pub fn new(
        probe: Box<dyn MemoryReclaimEventsSource>,
        platform: Arc<dyn Platform>,
        attribution: Arc<ContainerAttribution>,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("memory_reclaim_events"),
            probe,
            platform,
            attribution,
            error_count: 0,
            unattributed: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }

    /// Slow reclaims dropped because no container owns the task's cpu css.
    pub fn unattributed(&self) -> u64 {
        self.unattributed
    }
}

impl Collector for MemoryReclaimEventsCollector {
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
        self.attribution.sync();
        let Ok(host_resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };

        let mut records = Vec::new();
        for event in self.probe.take_events() {
            let Some(container) =
                self.attribution
                    .by_css_at(event.css, CssSubsys::Cpu, event.ktime_ns)
            else {
                self.unattributed += 1;
                continue;
            };
            let mut resource = host_resource.clone();
            container.apply_to(&mut resource);
            records.push(CollectedRecord::Event(HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "memory_reclaim".to_string(),
                kind: EventKind::Anomaly,
                severity: Severity::Warn,
                time_unix_nano: clock.to_unix_ns(event.ktime_ns),
                observed_time_unix_nano: observed,
                body: serde_json::json!({
                    "pid": event.tgid(),
                    "comm": event.comm_str(),
                    "deltatime": event.delta_time,
                }),
                collector_name: Some("memory_reclaim_events".to_string()),
                task_id: None,
                resource,
            }));
        }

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
                    "collector": "memory_reclaim_events",
                    "lost_samples": lost,
                    "malformed_samples": malformed,
                }),
                observed,
                host_resource,
            )));
        }
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container_attribution::CgroupCssSource;
    use crate::test_platform::FakePlatform;
    use node_ebpf::abi::{CGROUP_CSS_KNODE_NAME_LEN, CgroupCssEvent, CgroupCssProbeStats};

    const FULL: &str = "cccccccccccc0000000000000000000000000000000000000000000000000003";

    struct Events(Vec<MemoryReclaimEvent>, MemoryReclaimEventsProbeStats);

    impl MemoryReclaimEventsSource for Events {
        fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<MemoryReclaimEvent> {
            std::mem::take(&mut self.0)
        }
        fn stats(&self) -> MemoryReclaimEventsProbeStats {
            self.1.clone()
        }
    }

    struct Replay(Vec<CgroupCssEvent>);

    impl CgroupCssSource for Replay {
        fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<CgroupCssEvent> {
            std::mem::take(&mut self.0)
        }
        fn stats(&self) -> CgroupCssProbeStats {
            CgroupCssProbeStats::default()
        }
    }

    fn reclaim(css: u64) -> MemoryReclaimEvent {
        MemoryReclaimEvent {
            comm: *b"mysqld\0\0\0\0\0\0\0\0\0\0",
            delta_time: 1_200_000_000,
            css,
            pid: (4242u64 << 32) | 4250,
            ktime_ns: 0,
        }
    }

    fn collector(events: Vec<MemoryReclaimEvent>) -> MemoryReclaimEventsCollector {
        let mut platform = FakePlatform::new();
        *platform.containers.get_mut().unwrap() = vec![node_platform::Container {
            id: FULL[..12].to_string(),
            runtime: node_platform::ContainerRuntime::Containerd,
            cgroup_path: format!("kubepods.slice/cri-containerd-{FULL}.scope"),
            version: node_platform::CgroupVersion::V2,
            pod_uid: Some("uid".into()),
            qos_class: None,
            name: Some("db".into()),
            pod_name: Some("db-0".into()),
            namespace: Some("prod".into()),
        }];
        let platform: Arc<dyn Platform> = Arc::new(platform);
        let knode = format!("cri-containerd-{FULL}.scope");
        let mut knode_name = [0u8; CGROUP_CSS_KNODE_NAME_LEN];
        knode_name[..knode.len()].copy_from_slice(knode.as_bytes());
        let css = CgroupCssEvent {
            cgroup: 1,
            css_cpu: 0xc100,
            css_cpuacct: 0,
            css_io: 0,
            css_memory: 0xc000,
            cgroup_root: 0,
            cgroup_level: 3,
            ops_type: 0,
            _pad: 0,
            knode_name,
            ktime_ns: 0,
        };
        let attribution = Arc::new(
            ContainerAttribution::new(platform.clone(), Some(Box::new(Replay(vec![css]))))
                .with_intervals(
                    std::time::Duration::from_secs(3600),
                    std::time::Duration::from_secs(3600),
                ),
        );
        MemoryReclaimEventsCollector::new(
            Box::new(Events(events, MemoryReclaimEventsProbeStats::default())),
            platform,
            attribution,
        )
    }

    #[test]
    fn slow_reclaim_in_a_container_is_reported() {
        let mut c = collector(vec![reclaim(0xc100)]);
        let records = c.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event")
        };
        assert_eq!(event.name, "memory_reclaim");
        assert_eq!(
            event.collector_name.as_deref(),
            Some("memory_reclaim_events")
        );
        assert_eq!(event.body["pid"], 4242, "tgid, not raw pid_tgid");
        assert_eq!(event.body["comm"], "mysqld");
        assert_eq!(event.body["deltatime"], 1_200_000_000u64);
        assert_eq!(
            event.resource.container.as_ref().unwrap().id.as_deref(),
            Some(&FULL[..12])
        );
        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
        event.validate().expect("valid event");
    }

    #[test]
    fn attribution_uses_the_cpu_css_and_drops_host_reclaims() {
        // The memory css of the same container must not match (attribution
        // is by cpu css), nor must an unknown css.
        let mut c = collector(vec![reclaim(0xc000), reclaim(0xdead)]);
        assert!(c.tick().is_empty());
        assert_eq!(c.unattributed(), 2);
    }
}
