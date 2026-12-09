//! `netdev_qdisc` metric collector: per-device queuing discipline
//! counters via rtnetlink, emitted as cumulative Sums and Gauges. Devices
//! pass a device include/exclude filter.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::ValueFilter;
use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const QDISC_BYTES: &str = "molesignal_host_netdev_qdisc_bytes_total";
const QDISC_PACKETS: &str = "molesignal_host_netdev_qdisc_packets_total";
const QDISC_DROPS: &str = "molesignal_host_netdev_qdisc_drops_total";
const QDISC_REQUEUES: &str = "molesignal_host_netdev_qdisc_requeues_total";
const QDISC_OVERLIMITS: &str = "molesignal_host_netdev_qdisc_overlimits_total";
const QDISC_QUEUE_LENGTH: &str = "molesignal_host_netdev_qdisc_current_queue_length";
const QDISC_BACKLOG: &str = "molesignal_host_netdev_qdisc_backlog";

/// Emits 7 metrics per (device, kind) qdisc every tick.
pub struct NetdevQdiscCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    /// Device include/exclude filter.
    devices: ValueFilter,
    started_unix_nano: i64,
    error_count: u64,
}

impl std::fmt::Debug for NetdevQdiscCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevQdiscCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetdevQdiscCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("netdev_qdisc"),
            platform,
            devices: ValueFilter::default(),
            started_unix_nano: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0),
            error_count: 0,
        }
    }

    /// Restrict the devices reported (device include/exclude).
    pub fn with_device_filter(mut self, devices: ValueFilter) -> Self {
        self.devices = devices;
        self
    }

    /// Number of ticks that failed to read the platform (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass, or an error naming the platform read that failed.
    fn collect(&self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let stats = self.platform.qdisc()?;
        let resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        for stat in stats {
            // `noqueue` devices carry no qdisc; only root qdiscs are reported.
            if !self.devices.matches(&stat.device) || stat.kind == "noqueue" || !stat.is_root {
                continue;
            }
            let mut labels = BTreeMap::new();
            labels.insert("device".to_string(), stat.device.clone());
            labels.insert("kind".to_string(), stat.kind.clone());

            for (name, value, description) in [
                (QDISC_BYTES, stat.bytes as i64, "number of bytes sent."),
                (
                    QDISC_PACKETS,
                    stat.packets as i64,
                    "number of packets sent.",
                ),
                (QDISC_DROPS, stat.drops as i64, "number of packet drops."),
                (
                    QDISC_REQUEUES,
                    stat.requeues as i64,
                    "number of packets dequeued, not transmitted, and requeued.",
                ),
                (
                    QDISC_OVERLIMITS,
                    stat.overlimits as i64,
                    "number of packet overlimits.",
                ),
            ] {
                let mut record = MetricRecord::cumulative_sum(
                    name,
                    description,
                    MetricValue::Int(value),
                    true,
                    now,
                    self.started_unix_nano,
                    resource.clone(),
                );
                record.labels = labels.clone();
                records.push(record.into());
            }
            for (name, value, description) in [
                (
                    QDISC_QUEUE_LENGTH,
                    stat.queue_length as i64,
                    "number of packets currently in queue to be sent.",
                ),
                (
                    QDISC_BACKLOG,
                    stat.backlog as i64,
                    "number of bytes currently in queue to be sent.",
                ),
            ] {
                let mut record = MetricRecord::gauge(
                    name,
                    description,
                    MetricValue::Int(value),
                    now,
                    resource.clone(),
                );
                record.labels = labels.clone();
                records.push(record.into());
            }
        }
        Ok(records)
    }
}

impl Collector for NetdevQdiscCollector {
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
    use host_observe::metric::{MetricKind, Temporality};
    use host_observe::resource::HostResource;
    use node_platform::QdiscStats;

    struct Fake {
        resource: HostResource,
        stats: Vec<QdiscStats>,
    }

    impl Platform for Fake {
        fn host_resource(&self) -> Result<HostResource, PlatformError> {
            Ok(self.resource.clone())
        }
        fn qdisc(&self) -> Result<Vec<QdiscStats>, PlatformError> {
            Ok(self.stats.clone())
        }
        fn dcb(&self) -> Result<Vec<node_platform::DcbPfc>, PlatformError> {
            Err(PlatformError::Unimplemented("dcb"))
        }
        fn rdma(&self) -> Result<Vec<node_platform::RdmaStats>, PlatformError> {
            Err(PlatformError::Unimplemented("rdma"))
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
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_cpu_stat"))
        }
        fn cgroup_cpu_usage_ns(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<i64, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_cpu_usage_ns"))
        }
        fn cgroup_memory_stat(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_memory_stat"))
        }
        fn cgroup_memory_events(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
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
        fn net_stat(&self, _iface: &str, _stat: &str) -> Result<u64, PlatformError> {
            Err(PlatformError::Unimplemented("net_stat"))
        }
    }

    fn qdisc(kind: &str, is_root: bool, bytes: u64, packets: u64, drops: u32) -> QdiscStats {
        QdiscStats {
            device: "eth0".to_string(),
            kind: kind.to_string(),
            bytes,
            packets,
            drops,
            requeues: 1,
            overlimits: 2,
            queue_length: 3,
            backlog: 4,
            is_root,
        }
    }

    fn find<'a>(
        records: &'a [CollectedRecord],
        name: &str,
        kind: &str,
    ) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == name => {
                (m.labels.get("kind") == Some(&kind.to_string())).then_some(m)
            }
            _ => None,
        })
    }

    #[test]
    fn emits_per_qdisc_metrics_and_filters() {
        let platform = Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            stats: vec![
                qdisc("fq_codel", true, 1000, 20, 5),
                qdisc("noqueue", true, 999, 999, 999),
                qdisc("ingress", false, 500, 10, 2),
            ],
        });
        let mut collector = NetdevQdiscCollector::new(platform);
        assert_eq!(collector.id().as_str(), "netdev_qdisc");

        let records = collector.tick();
        // Only the root fq_codel qdisc survives the filter -> 7 records.
        assert_eq!(records.len(), 7);
        assert_eq!(collector.error_count(), 0);

        let bytes = find(&records, QDISC_BYTES, "fq_codel").expect("bytes");
        assert_eq!(bytes.value, MetricValue::Int(1000));
        assert_eq!(bytes.kind, MetricKind::Sum);
        assert_eq!(bytes.temporality, Some(Temporality::Cumulative));
        assert_eq!(bytes.monotonic, Some(true));
        assert_eq!(bytes.labels.get("device"), Some(&"eth0".to_string()));

        let qlen = find(&records, QDISC_QUEUE_LENGTH, "fq_codel").expect("qlen");
        assert_eq!(qlen.value, MetricValue::Int(3));
        assert_eq!(qlen.kind, MetricKind::Gauge);

        assert!(find(&records, QDISC_BYTES, "noqueue").is_none());
        assert!(find(&records, QDISC_BYTES, "ingress").is_none());
    }

    #[test]
    fn default_device_exclusion_drops_virtual_devices() {
        let mut lo = qdisc("fq_codel", true, 1, 1, 0);
        lo.device = "lo".into();
        let mut veth = qdisc("fq_codel", true, 1, 1, 0);
        veth.device = "veth9f".into();
        let platform = Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            stats: vec![qdisc("fq_codel", true, 1000, 20, 5), lo, veth],
        });
        let filter =
            ValueFilter::new("", crate::value_filter::defaults::NETDEV_DEVICE_EXCLUDED).unwrap();
        let mut collector = NetdevQdiscCollector::new(platform).with_device_filter(filter);
        let records = collector.tick();
        assert_eq!(records.len(), 7, "only eth0 survives");
        assert!(records.iter().all(|r| matches!(r,
            CollectedRecord::Metric(m) if m.labels["device"] == "eth0")));
    }

    #[test]
    fn platform_failure_counts_error_and_emits_nothing() {
        let mut collector =
            NetdevQdiscCollector::new(Arc::new(node_platform::NoopPlatform::default()));
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }
}
