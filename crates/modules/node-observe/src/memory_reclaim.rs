//! `memory_reclaim` metric collector: per-container direct-stall
//! counter.
//!
//! The BPF map counts memcg reclaims entered from a charge (non-kswapd)
//! per memory cgroup css address; css -> container attribution turns the
//! map into one `molesignal_host_memory_reclaim_directstall` Gauge per
//! container. Presence semantics: css entries without a container are
//! skipped, and only when the map is empty does every container report 0.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_ebpf::abi::MemoryReclaimStat;
use node_platform::Platform;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{ContainerAttribution, CssSubsys};

/// Canonical metric name.
pub const DIRECTSTALL_METRIC: &str = "molesignal_host_memory_reclaim_directstall";
const DIRECTSTALL_DESCRIPTION: &str = "counter of cgroup reclaim when try_charge";

/// Narrow BPF port: dump `(memory css address, counter)` pairs.
pub trait MemoryReclaimSource: Send + Sync {
    fn dump(&self) -> Result<Vec<(u64, MemoryReclaimStat)>, node_ebpf::BpfError>;
}

#[cfg(target_os = "linux")]
impl MemoryReclaimSource for node_ebpf::linux::MemoryReclaimProbe {
    fn dump(&self) -> Result<Vec<(u64, MemoryReclaimStat)>, node_ebpf::BpfError> {
        node_ebpf::linux::MemoryReclaimProbe::dump(self)
    }
}

/// Per-container direct-stall Gauges.
pub struct MemoryReclaimCollector {
    id: CollectorId,
    source: Box<dyn MemoryReclaimSource>,
    platform: Arc<dyn Platform>,
    attribution: Arc<ContainerAttribution>,
    error_count: u64,
}

impl std::fmt::Debug for MemoryReclaimCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryReclaimCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl MemoryReclaimCollector {
    pub fn new(
        source: Box<dyn MemoryReclaimSource>,
        platform: Arc<dyn Platform>,
        attribution: Arc<ContainerAttribution>,
    ) -> Self {
        Self {
            id: CollectorId::new("memory_reclaim"),
            source,
            platform,
            attribution,
            error_count: 0,
        }
    }

    /// Failed collection passes (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }
}

impl Collector for MemoryReclaimCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Metric
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        self.attribution.sync();
        let (Ok(host_resource), Ok(entries)) = (self.platform.host_resource(), self.source.dump())
        else {
            self.error_count += 1;
            return Vec::new();
        };
        let containers = self.attribution.css_containers(CssSubsys::Memory);

        let series: Vec<(&crate::AttributedContainer, u64)> = if entries.is_empty() {
            // No event yet -> 0 for every container.
            containers.values().map(|c| (c, 0)).collect()
        } else {
            entries
                .iter()
                .filter_map(|(css, stat)| containers.get(css).map(|c| (c, stat.directstall_count)))
                .collect()
        };

        series
            .into_iter()
            .map(|(container, count)| {
                let mut resource = host_resource.clone();
                container.apply_to(&mut resource);
                MetricRecord::gauge(
                    DIRECTSTALL_METRIC.to_string(),
                    DIRECTSTALL_DESCRIPTION.to_string(),
                    MetricValue::Int(i64::try_from(count).unwrap_or(i64::MAX)),
                    now,
                    resource,
                )
                .into()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container_attribution::CgroupCssSource;
    use crate::test_platform::FakePlatform;
    use node_ebpf::abi::{CGROUP_CSS_KNODE_NAME_LEN, CgroupCssEvent, CgroupCssProbeStats};

    const FULL_A: &str = "aaaaaaaaaaaa0000000000000000000000000000000000000000000000000001";
    const FULL_B: &str = "bbbbbbbbbbbb0000000000000000000000000000000000000000000000000002";

    struct Dump(Vec<(u64, u64)>);

    impl MemoryReclaimSource for Dump {
        fn dump(&self) -> Result<Vec<(u64, MemoryReclaimStat)>, node_ebpf::BpfError> {
            Ok(self
                .0
                .iter()
                .map(|&(css, n)| {
                    (
                        css,
                        MemoryReclaimStat {
                            directstall_count: n,
                        },
                    )
                })
                .collect())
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

    fn css_record(full: &str, memory: u64) -> CgroupCssEvent {
        let knode = format!("docker-{full}.scope");
        let mut knode_name = [0u8; CGROUP_CSS_KNODE_NAME_LEN];
        knode_name[..knode.len()].copy_from_slice(knode.as_bytes());
        CgroupCssEvent {
            cgroup: 1,
            css_cpu: 0,
            css_cpuacct: 0,
            css_io: 0,
            css_memory: memory,
            cgroup_root: 0,
            cgroup_level: 2,
            ops_type: 0,
            _pad: 0,
            knode_name,
            ktime_ns: 0,
        }
    }

    fn collector(entries: Vec<(u64, u64)>) -> MemoryReclaimCollector {
        let mut platform = FakePlatform::new();
        *platform.containers.get_mut().unwrap() = [FULL_A, FULL_B]
            .iter()
            .map(|full| node_platform::Container {
                id: full[..12].to_string(),
                runtime: node_platform::ContainerRuntime::Docker,
                cgroup_path: format!("system.slice/docker-{full}.scope"),
                version: node_platform::CgroupVersion::V2,
                pod_uid: None,
                qos_class: None,
                name: None,
                pod_name: None,
                namespace: None,
            })
            .collect();
        let platform: Arc<dyn Platform> = Arc::new(platform);
        let attribution = Arc::new(ContainerAttribution::new(
            platform.clone(),
            Some(Box::new(Replay(vec![
                css_record(FULL_A, 0xa000),
                css_record(FULL_B, 0xb000),
            ]))),
        ));
        MemoryReclaimCollector::new(Box::new(Dump(entries)), platform, attribution)
    }

    fn series(records: &[CollectedRecord]) -> Vec<(String, i64)> {
        let mut out: Vec<(String, i64)> = records
            .iter()
            .map(|r| {
                let CollectedRecord::Metric(m) = r else {
                    panic!("metric")
                };
                assert_eq!(m.name, DIRECTSTALL_METRIC);
                let id = m.resource.container.as_ref().unwrap().id.clone().unwrap();
                let MetricValue::Int(v) = m.value else {
                    panic!("int gauge")
                };
                (id, v)
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn map_entries_become_per_container_gauges() {
        // 0xdead: a non-container memcg (e.g. a systemd service) -> skipped.
        let mut c = collector(vec![(0xa000, 7), (0xdead, 3)]);
        assert_eq!(c.kind(), CollectorKind::Metric);
        let records = c.tick();
        assert_eq!(series(&records), vec![(FULL_A[..12].to_string(), 7)]);
    }

    #[test]
    fn empty_map_reports_zero_for_every_container() {
        let mut c = collector(vec![]);
        assert_eq!(
            series(&c.tick()),
            vec![(FULL_A[..12].to_string(), 0), (FULL_B[..12].to_string(), 0)]
        );
    }
}
