//! `netdev_rdma_link` metric collector: per-device/port RDMA
//! hardware statistic counters (kernel-defined keys) via the RDMA netlink.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const RDMA_LINK_PREFIX: &str = "molesignal_host_netdev_rdma_link_";

/// Emits one cumulative Sum per RDMA port statistic counter.
pub struct NetdevRdmaLinkCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    started_unix_nano: i64,
    error_count: u64,
}

impl std::fmt::Debug for NetdevRdmaLinkCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevRdmaLinkCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetdevRdmaLinkCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("netdev_rdma_link"),
            platform,
            started_unix_nano: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0),
            error_count: 0,
        }
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    fn collect(&self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let stats = self.platform.rdma()?;
        let resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        for dev in stats {
            for port in dev.ports {
                for (name, value) in port.counters {
                    let mut labels = BTreeMap::new();
                    labels.insert("device".to_string(), dev.device.clone());
                    labels.insert("nodeguid".to_string(), dev.node_guid.clone());
                    labels.insert("index".to_string(), dev.index.to_string());
                    labels.insert("num_ports".to_string(), dev.num_ports.to_string());

                    let mut record = MetricRecord::cumulative_sum(
                        format!("{RDMA_LINK_PREFIX}{name}"),
                        format!("rdma device statistic {name}."),
                        MetricValue::Int(value as i64),
                        true,
                        now,
                        self.started_unix_nano,
                        resource.clone(),
                    );
                    record.labels = labels;
                    records.push(record.into());
                }
            }
        }
        Ok(records)
    }
}

impl Collector for NetdevRdmaLinkCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Metric
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        match self.collect() {
            Ok(records) => records,
            Err(_) => {
                self.error_count += 1;
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::resource::HostResource;
    use node_platform::{RdmaPortStat, RdmaStats};

    struct Fake {
        resource: HostResource,
        stats: Vec<RdmaStats>,
    }

    impl Platform for Fake {
        fn host_resource(&self) -> Result<HostResource, PlatformError> {
            Ok(self.resource.clone())
        }
        fn rdma(&self) -> Result<Vec<RdmaStats>, PlatformError> {
            Ok(self.stats.clone())
        }
        fn boot_id(&self) -> Result<Option<String>, PlatformError> {
            Err(PlatformError::Unimplemented("boot_id"))
        }
        fn loadavg(&self) -> Result<node_platform::Loadavg, PlatformError> {
            Err(PlatformError::Unimplemented("loadavg"))
        }
        fn cgroup(&self, _pid: u32) -> Result<node_platform::CgroupContext, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup"))
        }
        fn cgroup_load(&self, _path: &str) -> Result<node_platform::CgroupLoad, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_load"))
        }
        fn containers(&self) -> Result<Vec<node_platform::Container>, PlatformError> {
            Err(PlatformError::Unimplemented("containers"))
        }
        fn cgroup_cpu_stat(
            &self,
            _p: &str,
            _v: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_cpu_stat"))
        }
        fn cgroup_cpu_usage_ns(
            &self,
            _p: &str,
            _v: node_platform::CgroupVersion,
        ) -> Result<i64, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_cpu_usage_ns"))
        }
        fn cgroup_memory_stat(
            &self,
            _p: &str,
            _v: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_memory_stat"))
        }
        fn cgroup_memory_events(
            &self,
            _p: &str,
            _v: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_memory_events"))
        }
        fn cgroup_memory_usage(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<node_platform::CgroupMemoryUsage, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_memory_usage"))
        }
        fn oom_meminfo(&self) -> Result<Vec<node_platform::MemInfoEntry>, PlatformError> {
            Err(PlatformError::Unimplemented("oom_meminfo"))
        }
        fn cpu_stat(&self) -> Result<node_platform::CpuTimes, PlatformError> {
            Err(PlatformError::Unimplemented("cpu_stat"))
        }
        fn cpu_cores(&self) -> Result<usize, PlatformError> {
            Err(PlatformError::Unimplemented("cpu_cores"))
        }
        fn tcp_memory(&self) -> Result<node_platform::TcpMemory, PlatformError> {
            Err(PlatformError::Unimplemented("tcp_memory"))
        }
        fn buddyinfo(&self) -> Result<Vec<node_platform::BuddyInfoEntry>, PlatformError> {
            Err(PlatformError::Unimplemented("buddyinfo"))
        }
        fn vmstat(&self) -> Result<Vec<node_platform::VmstatEntry>, PlatformError> {
            Err(PlatformError::Unimplemented("vmstat"))
        }
        fn diskstats(&self) -> Result<Vec<node_platform::DiskstatsEntry>, PlatformError> {
            Err(PlatformError::Unimplemented("diskstats"))
        }
        fn netdev(&self) -> Result<Vec<node_platform::NetDevEntry>, PlatformError> {
            Err(PlatformError::Unimplemented("netdev"))
        }
        fn sockstat(&self) -> Result<node_platform::Sockstat, PlatformError> {
            Err(PlatformError::Unimplemented("sockstat"))
        }
        fn netstat(&self) -> Result<Vec<node_platform::NetstatSection>, PlatformError> {
            Err(PlatformError::Unimplemented("netstat"))
        }
        fn arp(&self) -> Result<node_platform::ArpStats, PlatformError> {
            Err(PlatformError::Unimplemented("arp"))
        }
        fn mounts(&self) -> Result<Vec<node_platform::MountEntry>, PlatformError> {
            Err(PlatformError::Unimplemented("mounts"))
        }
        fn net_interfaces(&self) -> Result<Vec<node_platform::NetInterface>, PlatformError> {
            Err(PlatformError::Unimplemented("net_interfaces"))
        }
        fn net_stat(&self, _i: &str, _s: &str) -> Result<u64, PlatformError> {
            Err(PlatformError::Unimplemented("net_stat"))
        }
        fn qdisc(&self) -> Result<Vec<node_platform::QdiscStats>, PlatformError> {
            Err(PlatformError::Unimplemented("qdisc"))
        }
        fn dcb(&self) -> Result<Vec<node_platform::DcbPfc>, PlatformError> {
            Err(PlatformError::Unimplemented("dcb"))
        }
    }

    #[test]
    fn emits_per_port_counter_with_labels() {
        let mut counters = BTreeMap::new();
        counters.insert("rx_bytes".to_string(), 1234u64);
        let platform = Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            stats: vec![RdmaStats {
                device: "mlx5_0".to_string(),
                node_guid: "ef:cd:ab:89:67:45:23:01".to_string(),
                index: 0,
                num_ports: 1,
                ports: vec![RdmaPortStat {
                    port_index: 1,
                    counters,
                }],
            }],
        });
        let mut collector = NetdevRdmaLinkCollector::new(platform);
        assert_eq!(collector.id().as_str(), "netdev_rdma_link");

        let records = collector.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Metric(m) = &records[0] else {
            panic!("metric")
        };
        assert_eq!(m.name, "molesignal_host_netdev_rdma_link_rx_bytes");
        assert_eq!(m.value, MetricValue::Int(1234));
        assert_eq!(m.labels.get("device"), Some(&"mlx5_0".to_string()));
        assert_eq!(
            m.labels.get("nodeguid"),
            Some(&"ef:cd:ab:89:67:45:23:01".to_string())
        );
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            NetdevRdmaLinkCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
