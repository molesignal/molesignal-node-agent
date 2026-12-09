//! `cpu_stat` metric collector: per-container cgroup `cpu.stat`
//! fields (wait / burst / throttle), emitted as Gauges with a container
//! resource context.
//!
//! The wait percentage is a delta between two samples (wait_sum vs the
//! cumulative CPU usage), so each container keeps a previous sample; the
//! first sample emits no `wait_sum_percent`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_platform::{Platform, PlatformError};

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

const CPU_STAT_WAIT_SUM_PERCENT: &str = "molesignal_host_cpu_stat_wait_sum_percent";
const CPU_STAT_NR_THROTTLED: &str = "molesignal_host_cpu_stat_nr_throttled";
const CPU_STAT_THROTTLED_TIME: &str = "molesignal_host_cpu_stat_throttled_time";
const CPU_STAT_NR_BURSTS: &str = "molesignal_host_cpu_stat_nr_bursts";
const CPU_STAT_BURST_TIME: &str = "molesignal_host_cpu_stat_burst_time";

/// Previous sample for one container's wait-percentage delta.
#[derive(Debug, Clone, Copy)]
struct CpuStatPrev {
    wait_sum: i64,
    cpu_total: i64,
}

/// Resolve a duration counter from `cpu.stat`: prefer the nanoseconds key,
/// otherwise convert the microseconds key. Returns `None` when neither key is
/// present or the conversion would overflow.
fn duration_ns(stat: &BTreeMap<String, i64>, ns_key: &str, us_key: &str) -> Option<i64> {
    if let Some(value) = stat.get(ns_key) {
        return Some(*value);
    }
    stat.get(us_key).and_then(|value| value.checked_mul(1000))
}

/// Per-container CFS throttling / burst / wait metrics.
pub struct CpuStatCollector {
    id: CollectorId,
    platform: Arc<dyn Platform>,
    prev: HashMap<String, CpuStatPrev>,
    error_count: u64,
}

impl std::fmt::Debug for CpuStatCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CpuStatCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl CpuStatCollector {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("cpu_stat"),
            platform,
            prev: HashMap::new(),
            error_count: 0,
        }
    }

    /// Number of per-container reads that failed (self-monitoring).
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    fn collect(&mut self) -> Result<Vec<CollectedRecord>, PlatformError> {
        let containers = self.platform.containers()?;
        let host_resource = self.platform.host_resource()?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);

        let mut records = Vec::new();
        for container in containers {
            let stat = match self
                .platform
                .cgroup_cpu_stat(&container.cgroup_path, container.version)
            {
                Ok(stat) => stat,
                Err(_) => {
                    self.error_count += 1;
                    continue;
                }
            };
            let cpu_total = match self
                .platform
                .cgroup_cpu_usage_ns(&container.cgroup_path, container.version)
            {
                Ok(usage) => usage,
                Err(_) => {
                    self.error_count += 1;
                    continue;
                }
            };

            let (container_ctx, k8s_ctx) = container.to_host_contexts();
            let mut resource = host_resource.clone();
            resource.container = container_ctx;
            resource.kubernetes = k8s_ctx;

            if let Some(value) = stat.get("nr_throttled") {
                records.push(
                    MetricRecord::gauge(
                        CPU_STAT_NR_THROTTLED,
                        "number of CFS periods in which the cgroup was throttled",
                        MetricValue::Int(*value),
                        now,
                        resource.clone(),
                    )
                    .into(),
                );
            }
            if let Some(value) = duration_ns(&stat, "throttled_time", "throttled_usec") {
                records.push(
                    MetricRecord::gauge(
                        CPU_STAT_THROTTLED_TIME,
                        "total CFS cgroup throttled time in nanoseconds",
                        MetricValue::Int(value),
                        now,
                        resource.clone(),
                    )
                    .into(),
                );
            }
            if let Some(value) = stat.get("nr_bursts") {
                records.push(
                    MetricRecord::gauge(
                        CPU_STAT_NR_BURSTS,
                        "number of CFS periods in which the cgroup used burst capacity",
                        MetricValue::Int(*value),
                        now,
                        resource.clone(),
                    )
                    .into(),
                );
            }
            if let Some(value) = duration_ns(&stat, "burst_time", "burst_usec") {
                records.push(
                    MetricRecord::gauge(
                        CPU_STAT_BURST_TIME,
                        "total CFS cgroup burst time in nanoseconds",
                        MetricValue::Int(value),
                        now,
                        resource.clone(),
                    )
                    .into(),
                );
            }
            if let Some(wait_sum) = stat.get("wait_sum").copied() {
                let prev = self.prev.get(&container.id).copied();
                if let Some(prev) = prev
                    && wait_sum >= prev.wait_sum
                    && cpu_total >= prev.cpu_total
                {
                    let delta_wait = wait_sum - prev.wait_sum;
                    let delta_cpu = cpu_total - prev.cpu_total;
                    let percent = if delta_wait == 0 && delta_cpu == 0 {
                        0.0
                    } else {
                        delta_wait as f64 * 100.0 / (delta_wait + delta_cpu) as f64
                    };
                    records.push(
                        MetricRecord::gauge(
                            CPU_STAT_WAIT_SUM_PERCENT,
                            "CFS cgroup runqueue wait as a percentage of total schedulable time",
                            MetricValue::Float(percent),
                            now,
                            resource.clone(),
                        )
                        .into(),
                    );
                }
                // Always refresh the baseline (including after a counter reset).
                self.prev.insert(
                    container.id.clone(),
                    CpuStatPrev {
                        wait_sum,
                        cpu_total,
                    },
                );
            }
        }
        Ok(records)
    }
}

impl Collector for CpuStatCollector {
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
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicI64, Ordering};

    use host_observe::resource::HostResource;
    use node_platform::{CgroupVersion, Container, ContainerRuntime};

    fn container(id: &str) -> Container {
        Container {
            id: id.to_string(),
            runtime: ContainerRuntime::Docker,
            cgroup_path: format!("system.slice/docker-{id}.scope"),
            version: CgroupVersion::V2,
            pod_uid: None,
            qos_class: None,
            name: None,
            pod_name: None,
            namespace: None,
        }
    }

    struct Fake {
        resource: HostResource,
        container: Container,
        cpu_stat: Mutex<BTreeMap<String, i64>>,
        usage_ns: AtomicI64,
    }

    impl Platform for Fake {
        fn host_resource(&self) -> Result<HostResource, PlatformError> {
            Ok(self.resource.clone())
        }
        fn containers(&self) -> Result<Vec<Container>, PlatformError> {
            Ok(vec![self.container.clone()])
        }
        fn cgroup_cpu_stat(
            &self,
            _path: &str,
            _version: CgroupVersion,
        ) -> Result<BTreeMap<String, i64>, PlatformError> {
            Ok(self.cpu_stat.lock().expect("cpu_stat lock").clone())
        }
        fn cgroup_cpu_usage_ns(
            &self,
            _path: &str,
            _version: CgroupVersion,
        ) -> Result<i64, PlatformError> {
            Ok(self.usage_ns.load(Ordering::Relaxed))
        }
        fn cgroup_memory_stat(
            &self,
            _path: &str,
            _version: CgroupVersion,
        ) -> Result<BTreeMap<String, i64>, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_memory_stat"))
        }
        fn cgroup_memory_events(
            &self,
            _path: &str,
            _version: CgroupVersion,
        ) -> Result<BTreeMap<String, i64>, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_memory_events"))
        }
        fn cgroup_memory_usage(
            &self,
            _path: &str,
            _version: CgroupVersion,
        ) -> Result<node_platform::CgroupMemoryUsage, PlatformError> {
            Err(PlatformError::Unimplemented("cgroup_memory_usage"))
        }
        fn oom_meminfo(&self) -> Result<Vec<node_platform::MemInfoEntry>, PlatformError> {
            Err(PlatformError::Unimplemented("oom_meminfo"))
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

    fn fake(cpu_stat: BTreeMap<String, i64>, usage_ns: i64) -> (Arc<Fake>, Arc<dyn Platform>) {
        let fake = Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            container: container("0123456789ab"),
            cpu_stat: Mutex::new(cpu_stat),
            usage_ns: AtomicI64::new(usage_ns),
        });
        let platform: Arc<dyn Platform> = fake.clone();
        (fake, platform)
    }

    fn find<'a>(records: &'a [CollectedRecord], name: &str) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == name => Some(m),
            _ => None,
        })
    }

    #[test]
    fn first_tick_emits_throttle_fields_but_no_delta() {
        let (fake, platform) = fake(
            BTreeMap::from([
                ("usage_usec".to_string(), 1000),
                ("nr_throttled".to_string(), 1),
                ("throttled_usec".to_string(), 2000),
                ("wait_sum".to_string(), 100),
            ]),
            1_000_000,
        );
        let mut collector = CpuStatCollector::new(platform);
        assert_eq!(collector.id().as_str(), "cpu_stat");

        let records = collector.tick();
        assert_eq!(
            find(&records, CPU_STAT_NR_THROTTLED)
                .expect("nr_throttled")
                .value,
            MetricValue::Int(1)
        );
        // throttled_usec (2000us) -> 2_000_000 ns.
        assert_eq!(
            find(&records, CPU_STAT_THROTTLED_TIME)
                .expect("throttled_time")
                .value,
            MetricValue::Int(2_000_000)
        );
        // First sample: no wait_sum_percent.
        assert!(find(&records, CPU_STAT_WAIT_SUM_PERCENT).is_none());

        // Records carry the container resource context.
        let nr = find(&records, CPU_STAT_NR_THROTTLED).expect("nr_throttled");
        assert_eq!(
            nr.resource.container.as_ref().and_then(|c| c.id.as_deref()),
            Some("0123456789ab")
        );
        // The `fake` Arc keeps the platform alive across the collector's use.
        let _ = &fake;
    }

    #[test]
    fn second_tick_computes_wait_percent_delta() {
        let (fake, platform) = fake(
            BTreeMap::from([
                ("usage_usec".to_string(), 1000),
                ("wait_sum".to_string(), 100_000),
            ]),
            1_000_000,
        );
        let mut collector = CpuStatCollector::new(platform);
        collector.tick();

        // wait_sum +40_000 ns, cpu_total +200_000 ns.
        *fake.cpu_stat.lock().expect("cpu_stat lock") = BTreeMap::from([
            ("usage_usec".to_string(), 1200),
            ("wait_sum".to_string(), 140_000),
        ]);
        fake.usage_ns.store(1_200_000, Ordering::Relaxed);

        let records = collector.tick();
        let percent = find(&records, CPU_STAT_WAIT_SUM_PERCENT).expect("wait_sum_percent");
        // 40_000 / (40_000 + 200_000) * 100 = 16.666...
        let value = match percent.value {
            MetricValue::Float(v) => v,
            MetricValue::Int(_) => panic!("expected float"),
        };
        assert!((value - 16.666_666_666).abs() < 1e-6, "got {value}");
    }

    #[test]
    fn absent_fields_are_skipped() {
        let (_fake, platform) = fake(
            BTreeMap::from([("usage_usec".to_string(), 1000)]),
            1_000_000,
        );
        let mut collector = CpuStatCollector::new(platform);
        let records = collector.tick();
        assert!(records.is_empty(), "no fields present -> no records");
    }
}
