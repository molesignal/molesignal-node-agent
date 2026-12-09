//! `iolatency` metric collector: block I/O latency histograms via BPF.
//!
//! The BPF probe buckets each block I/O into six latency zones for both
//! queue-to-complete (q2c) and dispatch-to-complete (d2c); this collector
//! dumps the per-disk map and emits one cumulative Sum per `(disk, zone)` for
//! each metric. With css attribution it also emits the per-(blkcg, disk)
//! map for every container whose io / blkio css matches (non-zero zones
//! only, cgroups without a container skipped). The freeze counter is
//! deferred (its kprobe target was renamed on kernel 6.x).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_ebpf::BpfError;
use node_ebpf::abi::{IolatencyProbeStats, IolatencySample};
use node_platform::Platform;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{ContainerAttribution, CssSubsys};

/// Canonical metric names.
const IOLATENCY_Q2C: &str = "molesignal_host_iolatency_blkdisk_q2c";
const IOLATENCY_D2C: &str = "molesignal_host_iolatency_blkdisk_d2c";

/// Narrow BPF port consumed by the iolatency collector: dumping the per-disk
/// latency map and self-monitoring counters.
pub trait IolatencySource: Send + Sync {
    /// Dump the whole disk latency map into decoded samples.
    fn dump(&self) -> Result<Vec<IolatencySample>, BpfError>;

    /// Dump the per-cgroup map: `(blkcg / io css address, sample)` pairs.
    fn dump_cgroups(&self) -> Result<Vec<(u64, IolatencySample)>, BpfError> {
        Ok(Vec::new())
    }

    /// Malformed-value counter for self-monitoring.
    fn stats(&self) -> IolatencyProbeStats;
}

/// Emits a cumulative Sum per `(disk, zone)` of block I/O latency.
pub struct IolatencyCollector {
    id: CollectorId,
    source: Box<dyn IolatencySource>,
    platform: Arc<dyn Platform>,
    /// io css -> container; without it only the per-disk series is emitted.
    attribution: Option<Arc<ContainerAttribution>>,
    /// Cumulative interval start: the map counters begin at zero on probe
    /// attach.
    started_unix_nano: i64,
    error_count: u64,
}

impl std::fmt::Debug for IolatencyCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IolatencyCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl IolatencyCollector {
    pub fn new(source: Box<dyn IolatencySource>, platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("iolatency"),
            source,
            platform,
            attribution: None,
            started_unix_nano: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0),
            error_count: 0,
        }
    }

    /// Attribute per-cgroup counters to containers by io / blkio css.
    pub fn with_attribution(mut self, attribution: Arc<ContainerAttribution>) -> Self {
        self.attribution = Some(attribution);
        self
    }

    /// Number of ticks that failed to dump the map or read the platform.
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// Malformed-value counter from the BPF probe.
    pub fn stats(&self) -> IolatencyProbeStats {
        self.source.stats()
    }

    /// One collection pass: dump the map and emit the histograms as cumulative
    /// Sums. A failed dump is counted into `error_count`.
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

        let mut records = Vec::new();
        for sample in &samples {
            self.emit(&mut records, sample, &resource, false, now);
        }

        if let Some(attribution) = self.attribution.clone() {
            attribution.sync();
            match self.source.dump_cgroups() {
                Ok(groups) => {
                    let containers = attribution.css_containers(CssSubsys::Io);
                    let mut groups: Vec<_> = groups
                        .into_iter()
                        .filter_map(|(css, sample)| containers.get(&css).map(|c| (c, sample)))
                        .collect();
                    groups.sort_by_key(|(c, s)| (c.hostname(), s.major, s.minor));
                    for (container, sample) in groups {
                        let mut resource = resource.clone();
                        container.apply_to(&mut resource);
                        self.emit(&mut records, &sample, &resource, true, now);
                    }
                }
                Err(_) => self.error_count += 1,
            }
        }
        records
    }

    /// One sample's q2c/d2c zones; container series keep only non-zero
    /// zones.
    fn emit(
        &self,
        records: &mut Vec<CollectedRecord>,
        sample: &IolatencySample,
        resource: &host_observe::resource::HostResource,
        container: bool,
        now: i64,
    ) {
        let disk = format!("{}:{}", sample.major, sample.minor);
        let (q2c_desc, d2c_desc) = if container {
            ("container blkio q2c latency", "container blkio d2c latency")
        } else {
            ("the disk q2c latency", "the disk d2c latency")
        };
        for (name, description, zones) in [
            (IOLATENCY_Q2C, q2c_desc, &sample.q2c_zones),
            (IOLATENCY_D2C, d2c_desc, &sample.d2c_zones),
        ] {
            for (zone, count) in zones.iter().enumerate() {
                if container && *count == 0 {
                    continue;
                }
                let mut labels = BTreeMap::new();
                labels.insert("disk".to_string(), disk.clone());
                labels.insert("zone".to_string(), zone.to_string());
                let mut record = MetricRecord::cumulative_sum(
                    name,
                    description,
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
    }
}

impl Collector for IolatencyCollector {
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
impl IolatencySource for node_ebpf::linux::IolatencyProbe {
    fn dump(&self) -> Result<Vec<IolatencySample>, BpfError> {
        node_ebpf::linux::IolatencyProbe::dump(self)
    }

    fn dump_cgroups(&self) -> Result<Vec<(u64, IolatencySample)>, BpfError> {
        node_ebpf::linux::IolatencyProbe::dump_cgroups(self)
    }

    fn stats(&self) -> IolatencyProbeStats {
        node_ebpf::linux::IolatencyProbe::stats(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::metric::{MetricKind, Temporality};
    use host_observe::resource::HostResource;
    use node_platform::PlatformError;

    struct FakeIolatencySource {
        samples: Vec<IolatencySample>,
        fail_dump: bool,
    }

    impl IolatencySource for FakeIolatencySource {
        fn dump(&self) -> Result<Vec<IolatencySample>, BpfError> {
            if self.fail_dump {
                return Err(BpfError::Unimplemented("dump"));
            }
            Ok(self.samples.clone())
        }

        fn stats(&self) -> IolatencyProbeStats {
            IolatencyProbeStats::default()
        }
    }

    fn fake_platform() -> Arc<dyn Platform> {
        struct Fake {
            resource: HostResource,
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
        })
    }

    fn find<'a>(
        records: &'a [CollectedRecord],
        name: &str,
        disk: &str,
        zone: u32,
    ) -> Option<&'a MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == name => (m.labels.get("disk")
                == Some(&disk.to_string())
                && m.labels.get("zone") == Some(&zone.to_string()))
            .then_some(m),
            _ => None,
        })
    }

    #[test]
    fn emits_cumulative_sum_per_disk_zone() {
        let source = FakeIolatencySource {
            samples: vec![IolatencySample {
                major: 8,
                minor: 0,
                q2c_zones: [1, 2, 3, 4, 5, 6],
                d2c_zones: [7, 8, 9, 10, 11, 12],
            }],
            fail_dump: false,
        };
        let mut collector = IolatencyCollector::new(Box::new(source), fake_platform());
        assert_eq!(collector.id().as_str(), "iolatency");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        // 1 disk x (6 q2c + 6 d2c) = 12 records.
        assert_eq!(records.len(), 12);
        assert_eq!(collector.error_count(), 0);

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("iolatency emits metrics only")
            };
            assert_eq!(m.kind, MetricKind::Sum);
            assert_eq!(m.temporality, Some(Temporality::Cumulative));
            assert_eq!(m.monotonic, Some(true));
            m.validate().expect("valid cumulative sum");
        }

        assert_eq!(
            find(&records, IOLATENCY_Q2C, "8:0", 0)
                .expect("q2c zone0")
                .value,
            MetricValue::Int(1)
        );
        assert_eq!(
            find(&records, IOLATENCY_Q2C, "8:0", 5)
                .expect("q2c zone5")
                .value,
            MetricValue::Int(6)
        );
        assert_eq!(
            find(&records, IOLATENCY_D2C, "8:0", 0)
                .expect("d2c zone0")
                .value,
            MetricValue::Int(7)
        );
    }

    #[test]
    fn dump_failure_counts_error_and_emits_nothing() {
        let source = FakeIolatencySource {
            samples: Vec::new(),
            fail_dump: true,
        };
        let mut collector = IolatencyCollector::new(Box::new(source), fake_platform());
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 1);
    }

    mod attribution {
        use super::super::*;
        use crate::container_attribution::CgroupCssSource;
        use crate::test_platform::FakePlatform;
        use node_ebpf::abi::{CGROUP_CSS_KNODE_NAME_LEN, CgroupCssEvent, CgroupCssProbeStats};

        const FULL_A: &str = "aaaaaaaaaaaa0000000000000000000000000000000000000000000000000001";

        fn sample(major: u32, minor: u32, q2c: [u64; 6], d2c: [u64; 6]) -> IolatencySample {
            IolatencySample {
                major,
                minor,
                q2c_zones: q2c,
                d2c_zones: d2c,
            }
        }

        struct Source;

        impl IolatencySource for Source {
            fn dump(&self) -> Result<Vec<IolatencySample>, BpfError> {
                Ok(vec![sample(259, 0, [1, 0, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0])])
            }
            fn dump_cgroups(&self) -> Result<Vec<(u64, IolatencySample)>, BpfError> {
                Ok(vec![
                    (
                        0xa000,
                        sample(259, 0, [0, 3, 0, 0, 0, 0], [2, 1, 0, 0, 0, 0]),
                    ),
                    (
                        0xa000,
                        sample(252, 0, [0, 0, 0, 0, 0, 7], [0, 0, 0, 0, 0, 7]),
                    ),
                    // A system slice's blkcg -> skipped.
                    (0xdead, sample(259, 0, [9; 6], [9; 6])),
                ])
            }
            fn stats(&self) -> IolatencyProbeStats {
                IolatencyProbeStats::default()
            }
        }

        struct Replay(Vec<CgroupCssEvent>);

        impl CgroupCssSource for Replay {
            fn poll(&mut self) -> Result<(), BpfError> {
                Ok(())
            }
            fn take_events(&mut self) -> Vec<CgroupCssEvent> {
                std::mem::take(&mut self.0)
            }
            fn stats(&self) -> CgroupCssProbeStats {
                CgroupCssProbeStats::default()
            }
        }

        #[test]
        fn cgroup_samples_become_per_container_nonzero_zones() {
            let mut platform = FakePlatform::new();
            *platform.containers.get_mut().unwrap() = vec![node_platform::Container {
                id: FULL_A[..12].to_string(),
                runtime: node_platform::ContainerRuntime::Docker,
                cgroup_path: format!("system.slice/docker-{FULL_A}.scope"),
                version: node_platform::CgroupVersion::V2,
                pod_uid: None,
                qos_class: None,
                name: None,
                pod_name: None,
                namespace: None,
            }];
            let platform: Arc<dyn Platform> = Arc::new(platform);
            let knode = format!("docker-{FULL_A}.scope");
            let mut knode_name = [0u8; CGROUP_CSS_KNODE_NAME_LEN];
            knode_name[..knode.len()].copy_from_slice(knode.as_bytes());
            let css = CgroupCssEvent {
                cgroup: 1,
                css_cpu: 0,
                css_cpuacct: 0,
                css_io: 0xa000,
                css_memory: 0,
                cgroup_root: 0,
                cgroup_level: 2,
                ops_type: 0,
                _pad: 0,
                knode_name,
                ktime_ns: 0,
            };
            let attribution = Arc::new(ContainerAttribution::new(
                platform.clone(),
                Some(Box::new(Replay(vec![css]))),
            ));
            let mut collector =
                IolatencyCollector::new(Box::new(Source), platform).with_attribution(attribution);
            let records = collector.tick();
            assert_eq!(collector.error_count(), 0);

            let mut container: Vec<(String, String, String, i64)> = Vec::new();
            let mut host = 0;
            for r in &records {
                let CollectedRecord::Metric(m) = r else {
                    panic!("metric")
                };
                let MetricValue::Int(v) = m.value else {
                    panic!("int")
                };
                match m.resource.container.as_ref() {
                    None => host += 1,
                    Some(c) => {
                        assert_eq!(c.id.as_deref(), Some(&FULL_A[..12]));
                        let kind = if m.name == IOLATENCY_Q2C {
                            "q2c"
                        } else {
                            "d2c"
                        };
                        container.push((
                            kind.into(),
                            m.labels["disk"].clone(),
                            m.labels["zone"].clone(),
                            v,
                        ));
                    }
                }
            }
            assert_eq!(host, 12, "host: every zone of the one disk");
            container.sort();
            let row =
                |k: &str, d: &str, z: &str, v| (k.to_string(), d.to_string(), z.to_string(), v);
            assert_eq!(
                container,
                vec![
                    row("d2c", "252:0", "5", 7),
                    row("d2c", "259:0", "0", 2),
                    row("d2c", "259:0", "1", 1),
                    row("q2c", "252:0", "5", 7),
                    row("q2c", "259:0", "1", 3),
                ],
                "per disk, non-zero zones only"
            );
        }
    }
}
