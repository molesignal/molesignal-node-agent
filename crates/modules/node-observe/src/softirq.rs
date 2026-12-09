//! `softirq` metric collector: softirq raise -> entry latency
//! histograms via BPF.
//!
//! The BPF probe buckets each NET_TX / NET_RX softirq entry into four latency
//! zones and accumulates per-CPU counters; this collector dumps the map and
//! emits one cumulative Sum per `(type, cpuid, zone)` with the canonical
//! `molesignal_host_softirq_latency` name.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_ebpf::BpfError;
use node_ebpf::abi::{SoftirqProbeStats, SoftirqSample};
use node_platform::Platform;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// Canonical metric name.
const SOFTIRQ_LATENCY: &str = "molesignal_host_softirq_latency";

/// Softirq vectors the collector reports (the kernel's `HI..RCU` enum
/// order; `NR_SOFTIRQS = 10`).
const SOFTIRQ_NET_TX: u32 = 2;
const SOFTIRQ_NET_RX: u32 = 3;

/// Narrow BPF port consumed by the softirq collector: dumping the per-cpu
/// latency map and self-monitoring counters. Kept separate from the generic
/// `BpfProbe` contract so each tracer owns its record type, the same way
/// `OomEventSource` does.
pub trait SoftirqSource: Send + Sync {
    /// Dump the whole latency map into decoded samples.
    fn dump(&self) -> Result<Vec<SoftirqSample>, BpfError>;

    /// Malformed-value counter for self-monitoring.
    fn stats(&self) -> SoftirqProbeStats;
}

/// Emits a cumulative Sum per `(type, cpuid, zone)` of softirq latency.
pub struct SoftirqCollector {
    id: CollectorId,
    source: Box<dyn SoftirqSource>,
    platform: Arc<dyn Platform>,
    /// Cumulative interval start: the map counters begin at zero on probe
    /// attach, which precedes (or coincides with) collector construction.
    started_unix_nano: i64,
    error_count: u64,
}

impl std::fmt::Debug for SoftirqCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftirqCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl SoftirqCollector {
    pub fn new(source: Box<dyn SoftirqSource>, platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("softirq"),
            source,
            platform,
            started_unix_nano: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0),
            error_count: 0,
        }
    }

    /// Number of ticks that failed to dump the map or read the platform.
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// Malformed-value counter from the BPF probe.
    pub fn stats(&self) -> SoftirqProbeStats {
        self.source.stats()
    }

    /// One collection pass: dump the map and emit the histogram as cumulative
    /// Sums. An empty output on a failed dump is not an error here (it is
    /// counted into `error_count`).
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
        let samples = match self.source.dump() {
            Ok(samples) => samples,
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };
        // Online CPU bound: the per-cpu map has one entry per *possible* CPU;
        // offline CPUs never raise a softirq and would only add zero series.
        let online = self.platform.cpu_cores().unwrap_or(u32::MAX as usize) as u32;

        let mut records = Vec::new();
        for sample in samples {
            if !softirq_allowed(sample.irq) {
                continue;
            }
            if sample.cpu >= online {
                continue;
            }
            let Some(type_name) = softirq_type_name(sample.irq) else {
                continue;
            };
            for (zone, count) in sample.zones.iter().enumerate() {
                let mut labels = BTreeMap::new();
                labels.insert("type".to_string(), type_name.to_string());
                labels.insert("cpuid".to_string(), sample.cpu.to_string());
                labels.insert("zone".to_string(), zone.to_string());
                let mut record = MetricRecord::cumulative_sum(
                    SOFTIRQ_LATENCY,
                    "softirq raise-to-entry latency histogram cumulative count",
                    MetricValue::Int(*count as i64),
                    true,
                    now,
                    self.started_unix_nano,
                    resource.clone(),
                );
                record.labels = labels;
                records.push(record.into());
            }
        }
        records
    }
}

impl Collector for SoftirqCollector {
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

/// Softirq vector -> `type` label (NET_TX/NET_RX are the only ones
/// reported; the rest are recognized but filtered by [`softirq_allowed`]).
fn softirq_type_name(vec: u32) -> Option<&'static str> {
    match vec {
        0 => Some("HI"),
        1 => Some("TIMER"),
        SOFTIRQ_NET_TX => Some("NET_TX"),
        SOFTIRQ_NET_RX => Some("NET_RX"),
        4 => Some("BLOCK"),
        5 => Some("IRQ_POLL"),
        6 => Some("TASKLET"),
        7 => Some("SCHED"),
        8 => Some("HRTIMER"),
        9 => Some("RCU"),
        _ => None,
    }
}

/// Whether a softirq vector is reported (only NET_TX / NET_RX latency
/// is emitted).
fn softirq_allowed(vec: u32) -> bool {
    matches!(vec, SOFTIRQ_NET_TX | SOFTIRQ_NET_RX)
}

#[cfg(target_os = "linux")]
impl SoftirqSource for node_ebpf::linux::SoftirqProbe {
    fn dump(&self) -> Result<Vec<SoftirqSample>, BpfError> {
        node_ebpf::linux::SoftirqProbe::dump(self)
    }

    fn stats(&self) -> SoftirqProbeStats {
        node_ebpf::linux::SoftirqProbe::stats(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::metric::{MetricKind, Temporality};
    use host_observe::resource::HostResource;
    use node_ebpf::abi::SOFTIRQ_ZONE_MAX;
    use node_platform::PlatformError;

    struct FakeSoftirqSource {
        samples: Vec<SoftirqSample>,
        fail_dump: bool,
    }

    impl SoftirqSource for FakeSoftirqSource {
        fn dump(&self) -> Result<Vec<SoftirqSample>, BpfError> {
            if self.fail_dump {
                return Err(BpfError::Unimplemented("dump"));
            }
            Ok(self.samples.clone())
        }

        fn stats(&self) -> SoftirqProbeStats {
            SoftirqProbeStats::default()
        }
    }

    fn fake_platform(online_cores: usize) -> Arc<dyn Platform> {
        struct Fake {
            resource: HostResource,
            online_cores: usize,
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
                Ok(self.online_cores)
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
        Arc::new(Fake {
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            online_cores,
        })
    }

    fn sample(irq: u32, cpu: u32, zones: [u64; SOFTIRQ_ZONE_MAX]) -> SoftirqSample {
        SoftirqSample { irq, cpu, zones }
    }

    fn find<'a>(
        records: &'a [CollectedRecord],
        type_name: &str,
        cpuid: u32,
        zone: u32,
    ) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) => {
                m.labels.get("type") == Some(&type_name.to_string())
                    && m.labels.get("cpuid") == Some(&cpuid.to_string())
                    && m.labels.get("zone") == Some(&zone.to_string())
            }
            .then_some(m),
            _ => None,
        })
    }

    #[test]
    fn emits_cumulative_sum_with_type_cpuid_zone_labels() {
        let source = FakeSoftirqSource {
            samples: vec![
                sample(SOFTIRQ_NET_TX, 0, [1, 2, 3, 4]),
                sample(SOFTIRQ_NET_RX, 1, [5, 6, 7, 8]),
                sample(1 /* TIMER, not reported */, 0, [9, 9, 9, 9]),
            ],
            fail_dump: false,
        };
        let mut collector = SoftirqCollector::new(Box::new(source), fake_platform(4));
        assert_eq!(collector.id().as_str(), "softirq");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(collector.error_count(), 0);
        // 2 allowed vectors x 4 zones; TIMER is filtered out.
        assert_eq!(records.len(), 8);

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("softirq emits metrics only")
            };
            assert_eq!(m.name, SOFTIRQ_LATENCY);
            assert_eq!(m.kind, MetricKind::Sum);
            assert_eq!(m.temporality, Some(Temporality::Cumulative));
            assert_eq!(m.monotonic, Some(true));
            m.validate().expect("valid cumulative sum");
        }

        let net_tx_z0 = find(&records, "NET_TX", 0, 0).expect("NET_TX cpuid0 zone0");
        assert_eq!(net_tx_z0.value, MetricValue::Int(1));
        let net_tx_z3 = find(&records, "NET_TX", 0, 3).expect("NET_TX cpuid0 zone3");
        assert_eq!(net_tx_z3.value, MetricValue::Int(4));
        let net_rx_z0 = find(&records, "NET_RX", 1, 0).expect("NET_RX cpuid1 zone0");
        assert_eq!(net_rx_z0.value, MetricValue::Int(5));
        assert!(find(&records, "TIMER", 0, 0).is_none());
    }

    #[test]
    fn skips_cpus_at_or_above_online_count() {
        let source = FakeSoftirqSource {
            samples: vec![
                sample(SOFTIRQ_NET_TX, 0, [1, 1, 1, 1]),
                sample(SOFTIRQ_NET_TX, 4, [2, 2, 2, 2]), // offline (online == 4)
            ],
            fail_dump: false,
        };
        let mut collector = SoftirqCollector::new(Box::new(source), fake_platform(4));
        let records = collector.tick();
        // Only the online CPU (0) is emitted; the offline CPU (4) is dropped.
        assert_eq!(records.len(), 4);
        assert!(find(&records, "NET_TX", 4, 0).is_none());
    }

    #[test]
    fn dump_failure_counts_error_and_emits_nothing() {
        let source = FakeSoftirqSource {
            samples: Vec::new(),
            fail_dump: true,
        };
        let mut collector = SoftirqCollector::new(Box::new(source), fake_platform(4));
        assert!(collector.tick().is_empty());
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 2, "each failed dump is counted");
    }
}
