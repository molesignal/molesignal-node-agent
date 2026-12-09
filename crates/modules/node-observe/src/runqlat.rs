//! `runqlat` metric collector: run-queue latency histograms via BPF.
//!
//! The BPF probe buckets each scheduler wakeup -> on-cpu latency into four
//! zones and accumulates a per-cpu global counter plus one per task_group;
//! this collector emits one cumulative Sum per zone with the canonical
//! `molesignal_host_runqlat_latency` name for the host and, with css
//! attribution, for every container with a cpu cgroup css (the task_group
//! address). A container without a map entry yet reports
//! zeros, and task_groups without a container (system slices, exited
//! containers) are skipped.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use host_observe::metric::{MetricRecord, MetricValue};
use node_ebpf::BpfError;
use node_ebpf::abi::{RunqlatProbeStats, RunqlatStat};
use node_platform::Platform;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{ContainerAttribution, CssSubsys};

/// Canonical metric name.
const RUNQLAT_LATENCY: &str = "molesignal_host_runqlat_latency";

/// Narrow BPF port consumed by the runqlat collector: dumping the per-cpu
/// latency map (already aggregated across CPUs) and self-monitoring counters.
pub trait RunqlatSource: Send + Sync {
    /// Dump the host latency histogram into one aggregated stat.
    fn dump(&self) -> Result<RunqlatStat, BpfError>;

    /// Dump `(task_group / cpu css address, histogram)` pairs.
    fn dump_task_groups(&self) -> Result<Vec<(u64, RunqlatStat)>, BpfError> {
        Ok(Vec::new())
    }

    /// Malformed-value counter for self-monitoring.
    fn stats(&self) -> RunqlatProbeStats;
}

/// Emits a cumulative Sum per latency zone.
pub struct RunqlatCollector {
    id: CollectorId,
    source: Box<dyn RunqlatSource>,
    platform: Arc<dyn Platform>,
    /// cpu css -> container; without it only the host series is emitted.
    attribution: Option<Arc<ContainerAttribution>>,
    /// Cumulative interval start: the map counters begin at zero on probe
    /// attach.
    started_unix_nano: i64,
    error_count: u64,
}

impl std::fmt::Debug for RunqlatCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunqlatCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl RunqlatCollector {
    pub fn new(source: Box<dyn RunqlatSource>, platform: Arc<dyn Platform>) -> Self {
        Self {
            id: CollectorId::new("runqlat"),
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

    /// Attribute task_group counters to containers by cpu css address.
    pub fn with_attribution(mut self, attribution: Arc<ContainerAttribution>) -> Self {
        self.attribution = Some(attribution);
        self
    }

    /// Number of ticks that failed to dump the map or read the platform.
    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    /// Malformed-value counter from the BPF probe.
    pub fn stats(&self) -> RunqlatProbeStats {
        self.source.stats()
    }

    /// One collection pass: dump the map and emit the histogram as cumulative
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
        let stat = match self.source.dump() {
            Ok(stat) => stat,
            Err(_) => {
                self.error_count += 1;
                return Vec::new();
            }
        };

        let mut records = Vec::with_capacity(stat.zones.len());
        self.emit(
            &mut records,
            &stat,
            &resource,
            "cpu run queue latency for the host",
            now,
        );

        if let Some(attribution) = self.attribution.clone() {
            attribution.sync();
            match self.source.dump_task_groups() {
                Ok(groups) => {
                    let groups: std::collections::HashMap<u64, RunqlatStat> =
                        groups.into_iter().collect();
                    let mut containers: Vec<_> = attribution
                        .css_containers(CssSubsys::Cpu)
                        .into_iter()
                        .collect();
                    containers.sort_by_key(|(css, _)| *css);
                    for (css, container) in containers {
                        let stat = groups.get(&css).cloned().unwrap_or(RunqlatStat {
                            zones: Default::default(),
                        });
                        let mut resource = resource.clone();
                        container.apply_to(&mut resource);
                        self.emit(
                            &mut records,
                            &stat,
                            &resource,
                            "cpu run queue latency for the containers",
                            now,
                        );
                    }
                }
                Err(_) => self.error_count += 1,
            }
        }
        records
    }

    fn emit(
        &self,
        records: &mut Vec<CollectedRecord>,
        stat: &RunqlatStat,
        resource: &host_observe::resource::HostResource,
        description: &str,
        now: i64,
    ) {
        for (zone, count) in stat.zones.iter().enumerate() {
            let mut labels = BTreeMap::new();
            labels.insert("zone".to_string(), zone.to_string());
            let mut record = MetricRecord::cumulative_sum(
                RUNQLAT_LATENCY,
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

impl Collector for RunqlatCollector {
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
impl RunqlatSource for node_ebpf::linux::RunqlatProbe {
    fn dump(&self) -> Result<RunqlatStat, BpfError> {
        node_ebpf::linux::RunqlatProbe::dump(self)
    }

    fn dump_task_groups(&self) -> Result<Vec<(u64, RunqlatStat)>, BpfError> {
        node_ebpf::linux::RunqlatProbe::dump_task_groups(self)
    }

    fn stats(&self) -> RunqlatProbeStats {
        node_ebpf::linux::RunqlatProbe::stats(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::metric::{MetricKind, Temporality};
    use host_observe::resource::HostResource;
    use node_platform::PlatformError;

    struct FakeRunqlatSource {
        stat: RunqlatStat,
        fail_dump: bool,
    }

    impl RunqlatSource for FakeRunqlatSource {
        fn dump(&self) -> Result<RunqlatStat, BpfError> {
            if self.fail_dump {
                return Err(BpfError::Unimplemented("dump"));
            }
            Ok(self.stat)
        }

        fn stats(&self) -> RunqlatProbeStats {
            RunqlatProbeStats::default()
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

    fn find(records: &[CollectedRecord], zone: u32) -> Option<&MetricRecord> {
        records.iter().find_map(|r| match r {
            CollectedRecord::Metric(m) if m.name == RUNQLAT_LATENCY => {
                (m.labels.get("zone") == Some(&zone.to_string())).then_some(m)
            }
            _ => None,
        })
    }

    #[test]
    fn emits_cumulative_sum_per_zone() {
        let source = FakeRunqlatSource {
            stat: RunqlatStat {
                zones: [1, 2, 3, 4],
            },
            fail_dump: false,
        };
        let mut collector = RunqlatCollector::new(Box::new(source), fake_platform());
        assert_eq!(collector.id().as_str(), "runqlat");
        assert_eq!(collector.kind(), CollectorKind::Metric);

        let records = collector.tick();
        assert_eq!(records.len(), 4);
        assert_eq!(collector.error_count(), 0);

        for record in &records {
            let CollectedRecord::Metric(m) = record else {
                panic!("runqlat emits metrics only")
            };
            assert_eq!(m.name, RUNQLAT_LATENCY);
            assert_eq!(m.kind, MetricKind::Sum);
            assert_eq!(m.temporality, Some(Temporality::Cumulative));
            assert_eq!(m.monotonic, Some(true));
            m.validate().expect("valid cumulative sum");
        }

        assert_eq!(find(&records, 0).expect("zone0").value, MetricValue::Int(1));
        assert_eq!(find(&records, 3).expect("zone3").value, MetricValue::Int(4));
    }

    #[test]
    fn dump_failure_counts_error_and_emits_nothing() {
        let source = FakeRunqlatSource {
            stat: RunqlatStat { zones: [0; 4] },
            fail_dump: true,
        };
        let mut collector = RunqlatCollector::new(Box::new(source), fake_platform());
        assert!(collector.tick().is_empty());
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count(), 2, "each failed dump is counted");
    }

    mod attribution {
        use super::super::*;
        use crate::container_attribution::CgroupCssSource;
        use crate::test_platform::FakePlatform;
        use node_ebpf::abi::{CGROUP_CSS_KNODE_NAME_LEN, CgroupCssEvent, CgroupCssProbeStats};

        const FULL_A: &str = "aaaaaaaaaaaa0000000000000000000000000000000000000000000000000001";
        const FULL_B: &str = "bbbbbbbbbbbb0000000000000000000000000000000000000000000000000002";

        struct Groups(Vec<(u64, [u64; 4])>);

        impl RunqlatSource for Groups {
            fn dump(&self) -> Result<RunqlatStat, BpfError> {
                Ok(RunqlatStat {
                    zones: [100, 10, 1, 0],
                })
            }
            fn dump_task_groups(&self) -> Result<Vec<(u64, RunqlatStat)>, BpfError> {
                Ok(self
                    .0
                    .iter()
                    .map(|&(tg, zones)| (tg, RunqlatStat { zones }))
                    .collect())
            }
            fn stats(&self) -> RunqlatProbeStats {
                RunqlatProbeStats::default()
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

        fn css_record(full: &str, cpu: u64) -> CgroupCssEvent {
            let knode = format!("docker-{full}.scope");
            let mut knode_name = [0u8; CGROUP_CSS_KNODE_NAME_LEN];
            knode_name[..knode.len()].copy_from_slice(knode.as_bytes());
            CgroupCssEvent {
                cgroup: 1,
                css_cpu: cpu,
                css_cpuacct: 0,
                css_io: 0,
                css_memory: 0,
                cgroup_root: 0,
                cgroup_level: 2,
                ops_type: 0,
                _pad: 0,
                knode_name,
                ktime_ns: 0,
            }
        }

        #[test]
        fn task_groups_become_per_container_zones() {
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
            // 0xdead: a system slice's task_group -> skipped.
            let source = Groups(vec![(0xa000, [5, 4, 3, 2]), (0xdead, [9, 9, 9, 9])]);
            let mut collector =
                RunqlatCollector::new(Box::new(source), platform).with_attribution(attribution);
            let records = collector.tick();
            assert_eq!(collector.error_count(), 0);

            let mut got: Vec<(String, String, i64)> = records
                .iter()
                .map(|r| {
                    let CollectedRecord::Metric(m) = r else {
                        panic!("metric")
                    };
                    assert_eq!(m.name, RUNQLAT_LATENCY);
                    let who = m
                        .resource
                        .container
                        .as_ref()
                        .and_then(|c| c.id.clone())
                        .unwrap_or_else(|| "host".into());
                    let MetricValue::Int(v) = m.value else {
                        panic!("int")
                    };
                    (who, m.labels["zone"].clone(), v)
                })
                .collect();
            got.sort();
            let row = |who: &str, z: [i64; 4]| {
                (0..4)
                    .map(move |i| (who.to_string(), i.to_string(), z[i]))
                    .collect::<Vec<_>>()
            };
            let mut want = [
                row(&FULL_A[..12], [5, 4, 3, 2]),
                // B has a cpu css but no task_group entry yet: zeros.
                row(&FULL_B[..12], [0, 0, 0, 0]),
                row("host", [100, 10, 1, 0]),
            ]
            .concat();
            want.sort();
            assert_eq!(got, want);
        }
    }
}
