//! `netdev_dcb` metric collector: per-device/priority PFC frame
//! counters via the DCB rtnetlink request.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const DCB_PFC_SEND: &str = "molesignal_host_netdev_dcb_pfc_send_total";
const DCB_PFC_RECEIVED: &str = "molesignal_host_netdev_dcb_pfc_received_total";

/// Emits 16 cumulative Sums per device (8 priorities x sent/received).
pub struct NetdevDcbCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    started_unix_nano: i64,
    /// Configured device list.
    devices: crate::DeviceFilter,
    error_count: u64,
}

impl std::fmt::Debug for NetdevDcbCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevDcbCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetdevDcbCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("netdev_dcb"),
            platform,
            started_unix_nano: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0),
            devices: crate::DeviceFilter::All,
            error_count: 0,
        }
    }

    /// Restrict collection to devices matching `filter`.
    pub fn with_device_filter(mut self, filter: crate::DeviceFilter) -> Self {
        self.devices = filter;
        self
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    fn collect(&self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let stats = self.platform.dcb()?;
        let resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        for stat in stats
            .into_iter()
            .filter(|s| self.devices.matches(&s.device))
        {
            for prio in 0..8 {
                let mut labels = BTreeMap::new();
                labels.insert("device".to_string(), stat.device.clone());
                labels.insert("prio".to_string(), prio.to_string());

                let mut sent = MetricRecord::cumulative_sum(
                    DCB_PFC_SEND,
                    "count of the sent pfc frames",
                    MetricValue::Int(stat.requests[prio] as i64),
                    true,
                    now,
                    self.started_unix_nano,
                    resource.clone(),
                );
                sent.labels = labels.clone();
                records.push(sent.into());

                let mut received = MetricRecord::cumulative_sum(
                    DCB_PFC_RECEIVED,
                    "count of the received pfc frames",
                    MetricValue::Int(stat.indications[prio] as i64),
                    true,
                    now,
                    self.started_unix_nano,
                    resource.clone(),
                );
                received.labels = labels.clone();
                records.push(received.into());
            }
        }
        Ok(records)
    }
}

impl Collector for NetdevDcbCollector {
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
    use node_platform::DcbPfc;

    struct Fake {
        resource: HostResource,
        stats: Vec<DcbPfc>,
    }

    impl Platform for Fake {
        fn host_resource(&self) -> Result<HostResource, PlatformError> {
            Ok(self.resource.clone())
        }
        fn dcb(&self) -> Result<Vec<DcbPfc>, PlatformError> {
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
        fn rdma(&self) -> Result<Vec<node_platform::RdmaStats>, PlatformError> {
            Err(PlatformError::Unimplemented("rdma"))
        }
    }

    fn find<'a>(
        records: &'a [CollectedRecord],
        name: &str,
        prio: &str,
    ) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == name => {
                (m.labels.get("prio") == Some(&prio.to_string())).then_some(m)
            }
            _ => None,
        })
    }

    #[test]
    fn emits_per_priority_pfc_counters() {
        let mut requests = [0u64; 8];
        requests[0] = 42;
        let platform = Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            stats: vec![DcbPfc {
                device: "eth0".to_string(),
                requests,
                indications: [0u64; 8],
            }],
        });
        let mut collector = NetdevDcbCollector::new(platform);
        assert_eq!(collector.id().as_str(), "netdev_dcb");

        let records = collector.tick();
        assert_eq!(records.len(), 16);
        assert_eq!(
            find(&records, DCB_PFC_SEND, "0").expect("prio0 send").value,
            MetricValue::Int(42)
        );
        assert_eq!(
            find(&records, DCB_PFC_SEND, "1").expect("prio1 send").value,
            MetricValue::Int(0)
        );
    }

    #[test]
    fn device_filter_skips_unlisted_devices() {
        let platform = Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            stats: ["eth0", "eth1"]
                .iter()
                .map(|d| DcbPfc {
                    device: d.to_string(),
                    requests: [1u64; 8],
                    indications: [0u64; 8],
                })
                .collect(),
        });
        let mut collector = NetdevDcbCollector::new(platform)
            .with_device_filter(crate::DeviceFilter::from_patterns(&["eth0"]).unwrap());
        let records = collector.tick();
        assert_eq!(records.len(), 16, "8 prios x send/recv for eth0 only");
        assert!(records.iter().all(|r| matches!(
            r,
            CollectedRecord::Metric(m) if m.labels.get("device").map(String::as_str) == Some("eth0")
        )));
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            NetdevDcbCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
