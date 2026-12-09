//! `netdev_hw` metric collector: hardware RX dropped counters.
//!
//! The hardware drop count is the sysfs `rx_missed_errors` when the driver
//! reports it, otherwise `rx_dropped` minus the network core's software drop
//! counter (tracked by the BPF probe per ifindex).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_ebpf::BpfError;
use node_platform::Platform;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric name.
const NETDEV_HW_RX_DROPPED: &str = "molesignal_host_netdev_hw_rx_dropped_total";

/// Drivers whose hardware RX drop counters are supported.
const DRIVER_WHITELIST: &[&str] = &["mlx5_core", "i40e", "ixgbe", "bnxt_en", "virtio_net"];

/// Narrow BPF port consumed by the netdev_hw collector: dumping the per-
/// interface software RX drop map.
pub trait NetdevHwSource: Send + Sync {
    /// Dump the whole software-drop map into `(ifindex, counter)` pairs.
    fn dump(&self) -> Result<Vec<(u32, u64)>, BpfError>;
}

/// Emits a cumulative Sum per supported interface.
pub struct NetdevHwCollector {
    id: CollectorId,
    source: Box<dyn NetdevHwSource>,
    platform: Arc<dyn Platform>,
    /// Cumulative interval start for the drop counter.
    started_unix_nano: i64,
    /// Configured device list.
    devices: crate::DeviceFilter,
    error_count: u64,
}

impl std::fmt::Debug for NetdevHwCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetdevHwCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetdevHwCollector {
    pub fn new(source: Box<dyn NetdevHwSource>, platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("netdev_hw"),
            source,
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

    /// Number of ticks that failed to dump the map or read the platform.
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// One collection pass. A failed map dump or interface read is counted
    /// into `error_count`.
    fn collect(&mut self) -> Vec<CollectedRecord> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let resource = match self.platform.host_resource() {
            Ok(resource) => resource,
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };
        let interfaces = match self.platform.net_interfaces() {
            Ok(interfaces) => interfaces,
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };
        let sw_drops = match self.source.dump() {
            Ok(drops) => drops,
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };
        let sw_by_ifindex: HashMap<u32, u64> = sw_drops.into_iter().collect();

        let mut records = Vec::new();
        for iface in interfaces {
            if !self.devices.matches(&iface.name) {
                continue;
            }
            let Some(driver) = iface.driver.as_deref() else {
                continue;
            };
            if !DRIVER_WHITELIST.contains(&driver) {
                continue;
            }

            let rx_dropped = self
                .platform
                .net_stat(&iface.name, "rx_dropped")
                .unwrap_or(0);
            let rx_missed = self
                .platform
                .net_stat(&iface.name, "rx_missed_errors")
                .unwrap_or(0);

            // Hardware drop is rx_missed_errors when the driver uses it;
            // otherwise total rx_dropped minus the core software drops.
            let mut count = rx_missed;
            if count == 0 {
                let sw = sw_by_ifindex.get(&iface.ifindex).copied().unwrap_or(0);
                if rx_dropped >= sw {
                    count = rx_dropped - sw;
                }
            }

            let mut labels = BTreeMap::new();
            labels.insert("device".to_string(), iface.name.clone());
            labels.insert("driver".to_string(), driver.to_string());
            let mut record = MetricRecord::cumulative_sum(
                NETDEV_HW_RX_DROPPED,
                "count of packets dropped at hardware level",
                MetricValue::Int(count as i64),
                true,
                now,
                self.started_unix_nano,
                resource.clone(),
            );
            record.labels = labels;
            records.push(record.into());
        }
        records
    }
}

impl Collector for NetdevHwCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Metric
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        self.collect()
    }
}

#[cfg(target_os = "linux")]
impl NetdevHwSource for node_ebpf::linux::NetdevHwProbe {
    fn dump(&self) -> Result<Vec<(u32, u64)>, BpfError> {
        node_ebpf::linux::NetdevHwProbe::dump(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::metric::{MetricKind, Temporality};
    use host_observe::resource::HostResource;
    use node_platform::NetInterface;
    use node_platform::PlatformError;

    struct FakeSource {
        drops: Vec<(u32, u64)>,
    }

    impl NetdevHwSource for FakeSource {
        fn dump(&self) -> Result<Vec<(u32, u64)>, BpfError> {
            Ok(self.drops.clone())
        }
    }

    fn fake_platform(
        interfaces: Vec<NetInterface>,
        stats: BTreeMap<String, u64>,
    ) -> Arc<dyn Platform> {
        struct Fake {
            resource: HostResource,
            interfaces: Vec<NetInterface>,
            stats: BTreeMap<String, u64>,
        }
        impl Platform for Fake {
            fn host_resource(&self) -> Result<HostResource, PlatformError> {
                Ok(self.resource.clone())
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
            fn net_interfaces(&self) -> Result<Vec<NetInterface>, PlatformError> {
                Ok(self.interfaces.clone())
            }
            fn net_stat(&self, iface: &str, stat: &str) -> Result<u64, PlatformError> {
                self.stats
                    .get(&format!("{iface}/{stat}"))
                    .copied()
                    .ok_or(PlatformError::Unimplemented("net_stat"))
            }
            fn qdisc(&self) -> Result<Vec<node_platform::QdiscStats>, PlatformError> {
                Err(PlatformError::Unimplemented("qdisc"))
            }
            fn dcb(&self) -> Result<Vec<node_platform::DcbPfc>, PlatformError> {
                Err(PlatformError::Unimplemented("dcb"))
            }
            fn rdma(&self) -> Result<Vec<node_platform::RdmaStats>, PlatformError> {
                Err(PlatformError::Unimplemented("rdma"))
            }
        }
        Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            interfaces,
            stats,
        })
    }

    fn find<'a>(records: &'a [CollectedRecord], device: &str) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == NETDEV_HW_RX_DROPPED => {
                (m.labels.get("device") == Some(&device.to_string())).then_some(m)
            }
            _ => None,
        })
    }

    #[test]
    fn computes_hardware_drop_from_rx_dropped_minus_software() {
        let platform = fake_platform(
            vec![
                NetInterface {
                    name: "eth0".into(),
                    ifindex: 2,
                    driver: Some("ixgbe".into()),
                },
                NetInterface {
                    name: "lo".into(),
                    ifindex: 1,
                    driver: None,
                },
            ],
            BTreeMap::from([
                ("eth0/rx_dropped".to_string(), 100),
                ("eth0/rx_missed_errors".to_string(), 0),
            ]),
        );
        let source = FakeSource {
            drops: vec![(2, 10)],
        };
        let mut collector = NetdevHwCollector::new(Box::new(source), platform);
        assert_eq!(collector.id().as_str(), "netdev_hw");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        // lo is filtered (no driver); eth0 is emitted.
        assert_eq!(records.len(), 1);
        let m = find(&records, "eth0").expect("eth0");
        assert_eq!(m.value, MetricValue::Int(90)); // 100 - 10
        assert_eq!(m.kind, MetricKind::Sum);
        assert_eq!(m.temporality, Some(Temporality::Cumulative));
        assert_eq!(m.labels.get("driver"), Some(&"ixgbe".to_string()));
        m.validate().expect("valid");
    }

    #[test]
    fn device_filter_skips_unlisted_devices() {
        let platform = fake_platform(
            vec![
                NetInterface {
                    name: "eth0".into(),
                    ifindex: 2,
                    driver: Some("ixgbe".into()),
                },
                NetInterface {
                    name: "eth1".into(),
                    ifindex: 3,
                    driver: Some("ixgbe".into()),
                },
            ],
            BTreeMap::from([
                ("eth0/rx_dropped".to_string(), 100),
                ("eth0/rx_missed_errors".to_string(), 0),
                ("eth1/rx_dropped".to_string(), 50),
                ("eth1/rx_missed_errors".to_string(), 0),
            ]),
        );
        let mut collector =
            NetdevHwCollector::new(Box::new(FakeSource { drops: vec![] }), platform)
                .with_device_filter(crate::DeviceFilter::from_patterns(&["eth1"]).unwrap());
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        assert!(find(&records, "eth1").is_some());
        assert!(find(&records, "eth0").is_none());
    }

    #[test]
    fn uses_rx_missed_errors_directly_when_nonzero() {
        let platform = fake_platform(
            vec![NetInterface {
                name: "eth0".into(),
                ifindex: 2,
                driver: Some("mlx5_core".into()),
            }],
            BTreeMap::from([
                ("eth0/rx_dropped".to_string(), 100),
                ("eth0/rx_missed_errors".to_string(), 5),
            ]),
        );
        let source = FakeSource {
            drops: vec![(2, 10)],
        };
        let mut collector = NetdevHwCollector::new(Box::new(source), platform);
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        assert_eq!(
            find(&records, "eth0").expect("eth0").value,
            MetricValue::Int(5)
        );
    }
}
