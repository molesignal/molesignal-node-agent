use super::*;
use host_observe::resource::HostResource;
use node_ebpf::BpfError;

/// In-memory probe producing canned ABI records.
struct FakeOomSource {
    events: Vec<OomEvent>,
    poll_errors: usize,
    stats: OomProbeStats,
}

impl OomEventSource for FakeOomSource {
    fn poll(&mut self) -> Result<(), BpfError> {
        if self.poll_errors > 0 {
            self.poll_errors -= 1;
            return Err(BpfError::Unimplemented("poll"));
        }
        Ok(())
    }

    fn take_events(&mut self) -> Vec<OomEvent> {
        std::mem::take(&mut self.events)
    }

    fn stats(&self) -> OomProbeStats {
        OomProbeStats {
            lost_samples: self.stats.lost_samples,
            malformed_samples: self.stats.malformed_samples,
            ..OomProbeStats::default()
        }
    }
}

fn fake_platform() -> Arc<dyn node_platform::Platform> {
    fake_platform_with(Vec::new(), Some(Vec::new()))
}

/// `meminfo`: `Some(entries)` for a successful snapshot, `None` to
/// simulate a platform read failure.
fn fake_platform_with(
    containers: Vec<node_platform::Container>,
    meminfo: Option<Vec<node_platform::MemInfoEntry>>,
) -> Arc<dyn node_platform::Platform> {
    struct Fake {
        resource: HostResource,
        containers: Vec<node_platform::Container>,
        meminfo: Option<Vec<node_platform::MemInfoEntry>>,
    }
    impl node_platform::Platform for Fake {
        fn host_resource(&self) -> Result<HostResource, node_platform::PlatformError> {
            Ok(self.resource.clone())
        }

        fn boot_id(&self) -> Result<Option<String>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("boot_id"))
        }

        fn loadavg(&self) -> Result<node_platform::Loadavg, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("loadavg"))
        }

        fn cgroup(
            &self,
            _pid: u32,
        ) -> Result<node_platform::CgroupContext, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("cgroup"))
        }

        fn cgroup_load(
            &self,
            _path: &str,
        ) -> Result<node_platform::CgroupLoad, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("cgroup_load"))
        }

        fn containers(
            &self,
        ) -> Result<Vec<node_platform::Container>, node_platform::PlatformError> {
            Ok(self.containers.clone())
        }

        fn oom_meminfo(
            &self,
        ) -> Result<Vec<node_platform::MemInfoEntry>, node_platform::PlatformError> {
            match &self.meminfo {
                Some(entries) => Ok(entries.clone()),
                None => Err(node_platform::PlatformError::Unimplemented("oom_meminfo")),
            }
        }

        fn cgroup_cpu_stat(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented(
                "cgroup_cpu_stat",
            ))
        }

        fn cgroup_cpu_usage_ns(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<i64, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented(
                "cgroup_cpu_usage_ns",
            ))
        }

        fn cgroup_memory_stat(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented(
                "cgroup_memory_stat",
            ))
        }

        fn cgroup_memory_events(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<std::collections::BTreeMap<String, i64>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented(
                "cgroup_memory_events",
            ))
        }

        fn cgroup_memory_usage(
            &self,
            _path: &str,
            _version: node_platform::CgroupVersion,
        ) -> Result<node_platform::CgroupMemoryUsage, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented(
                "cgroup_memory_usage",
            ))
        }

        fn cpu_stat(&self) -> Result<node_platform::CpuTimes, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("cpu_stat"))
        }

        fn cpu_cores(&self) -> Result<usize, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("cpu_cores"))
        }

        fn tcp_memory(&self) -> Result<node_platform::TcpMemory, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("tcp_memory"))
        }

        fn buddyinfo(
            &self,
        ) -> Result<Vec<node_platform::BuddyInfoEntry>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("buddyinfo"))
        }

        fn vmstat(&self) -> Result<Vec<node_platform::VmstatEntry>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("vmstat"))
        }

        fn diskstats(
            &self,
        ) -> Result<Vec<node_platform::DiskstatsEntry>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("diskstats"))
        }

        fn netdev(&self) -> Result<Vec<node_platform::NetDevEntry>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("netdev"))
        }

        fn sockstat(&self) -> Result<node_platform::Sockstat, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("sockstat"))
        }

        fn netstat(
            &self,
        ) -> Result<Vec<node_platform::NetstatSection>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("netstat"))
        }

        fn arp(&self) -> Result<node_platform::ArpStats, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("arp"))
        }

        fn mounts(&self) -> Result<Vec<node_platform::MountEntry>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("mounts"))
        }

        fn net_interfaces(
            &self,
        ) -> Result<Vec<node_platform::NetInterface>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented(
                "net_interfaces",
            ))
        }

        fn net_stat(&self, _iface: &str, _stat: &str) -> Result<u64, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("net_stat"))
        }

        fn qdisc(&self) -> Result<Vec<node_platform::QdiscStats>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("qdisc"))
        }

        fn dcb(&self) -> Result<Vec<node_platform::DcbPfc>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("dcb"))
        }

        fn rdma(&self) -> Result<Vec<node_platform::RdmaStats>, node_platform::PlatformError> {
            Err(node_platform::PlatformError::Unimplemented("rdma"))
        }
    }
    Arc::new(Fake {
        resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        containers,
        meminfo,
    })
}

fn sample_event() -> OomEvent {
    OomEvent {
        trigger_comm: *b"sh\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        victim_comm: *b"oom-alloc\0\0\0\0\0\0\0",
        trigger_pid: 42,
        victim_pid: 1337,
        trigger_memcg_css: 1,
        victim_memcg_css: 2,
        mem_limit_pages: 256,
        mem_usage_pages: 300,
        occurrence_ns: 10_000_000,
    }
}

#[test]
fn normalizes_abi_record_into_event_contract() {
    let source = FakeOomSource {
        events: vec![sample_event()],
        poll_errors: 0,
        stats: OomProbeStats::default(),
    };
    let mut collector = OomCollector::new(
        Box::new(source),
        fake_platform_with(
            Vec::new(),
            Some(vec![node_platform::MemInfoEntry {
                key: "MemTotal".into(),
                value_bytes: 16_264 * 1024,
            }]),
        ),
    );
    assert_eq!(collector.id().as_str(), "oom");
    assert_eq!(collector.kind(), CollectorKind::Event);

    let records = collector.tick();
    assert_eq!(records.len(), 1);
    let CollectedRecord::Event(event) = &records[0] else {
        panic!("oom emits events")
    };
    event.validate().expect("valid event");

    assert_eq!(event.domain, EventDomain::HostKernel);
    assert_eq!(event.name, "oom");
    assert_eq!(event.kind, EventKind::Anomaly);
    assert_eq!(event.severity, Severity::Error);
    // Occurrence time comes from the kernel clock captured in the BPF
    // program (10 ms after boot here), converted to wall-clock time — not
    // the tick.
    // Sampled after the tick: the drain's monotonic now is at most this.
    let uptime_after = node_platform::clock::MonotonicToWall::sample().now_monotonic_ns() as i64;
    let lag = event.observed_time_unix_nano - event.time_unix_nano;
    assert!(
        (uptime_after - 10_000_000 - 1_000_000_000..=uptime_after - 10_000_000).contains(&lag),
        "occurrence lands near boot, not at the tick (lag {lag}, uptime {uptime_after})"
    );
    assert_eq!(event.collector_name.as_deref(), Some("oom"));
    assert_eq!(event.resource.host_id, "h");

    // Production body: trigger/victim actors with kernel css
    // addresses (`0x%016x`, 0 -> empty), plus the host memory
    // snapshot.
    assert_eq!(event.body["trigger"]["pid"], 42);
    assert_eq!(event.body["trigger"]["comm"], "sh");
    assert_eq!(
        event.body["trigger"]["memory_cgroup_css_addr"],
        "0x0000000000000001"
    );
    assert_eq!(event.body["victim"]["pid"], 1337);
    assert_eq!(event.body["victim"]["comm"], "oom-alloc");
    assert_eq!(
        event.body["victim"]["memory_cgroup_css_addr"],
        "0x0000000000000002"
    );
    assert_eq!(event.body["mem_limit_pages"], 256);
    assert_eq!(event.body["mem_usage_pages"], 300);
    assert_eq!(
        event.body["memory_snapshot"]["host_meminfo"]["MemTotal"],
        16_264 * 1024
    );
    // No css -> container resolution yet: container fields stay absent.
    assert!(event.body["victim"].get("container_id").is_none());
}

#[test]
fn zero_css_renders_empty_addr() {
    let mut sample = sample_event();
    sample.trigger_memcg_css = 0;
    let source = FakeOomSource {
        events: vec![sample],
        poll_errors: 0,
        stats: OomProbeStats::default(),
    };
    let mut collector = OomCollector::new(Box::new(source), fake_platform());
    let records = collector.tick();
    let CollectedRecord::Event(event) = &records[0] else {
        panic!("oom emits events")
    };
    assert_eq!(event.body["trigger"]["memory_cgroup_css_addr"], "");
}

#[test]
fn meminfo_failure_omits_snapshot_but_keeps_event() {
    // Platform whose oom_meminfo fails: the event must survive.
    let resource = HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0");
    // Kernel time 4.4 s before the drain maps 4.4 s before observed.
    let clock = node_platform::clock::MonotonicToWall::at(
        1_700_000_000_000_000_000,
        10_000_000 + 4_400_000_000,
    );
    let event = normalize(
        sample_event(),
        &clock,
        resource,
        None,
        &*fake_platform_with(Vec::new(), None),
    );
    assert!(event.body.get("memory_snapshot").is_none());
    assert_eq!(event.body["victim"]["pid"], 1337);
    assert_eq!(event.observed_time_unix_nano, 1_700_000_000_000_000_000);
    assert_eq!(
        event.time_unix_nano,
        1_700_000_000_000_000_000 - 4_400_000_000
    );
}

/// css probe stand-in replaying fixed records once.
struct CssReplay(Vec<node_ebpf::abi::CgroupCssEvent>);

impl crate::container_attribution::CgroupCssSource for CssReplay {
    fn poll(&mut self) -> Result<(), BpfError> {
        Ok(())
    }
    fn take_events(&mut self) -> Vec<node_ebpf::abi::CgroupCssEvent> {
        std::mem::take(&mut self.0)
    }
    fn stats(&self) -> node_ebpf::abi::CgroupCssProbeStats {
        node_ebpf::abi::CgroupCssProbeStats::default()
    }
}

#[test]
fn css_attribution_fills_container_fields() {
    use crate::test_platform::{FakeCgroupMemory, FakePlatform};
    use std::collections::BTreeMap;

    let full = "abcdef0123450000000000000000000000000000000000000000000000000099";
    let container = node_platform::Container {
        id: full[..12].to_string(),
        runtime: node_platform::ContainerRuntime::Docker,
        cgroup_path: format!("system.slice/docker-{full}.scope"),
        version: node_platform::CgroupVersion::V2,
        pod_uid: Some("uid-1".into()),
        qos_class: Some("burstable".into()),
        name: Some("app".into()),
        pod_name: Some("web-0".into()),
        namespace: Some("prod".into()),
    };
    let mut platform = FakePlatform::new();
    *platform.containers.get_mut().unwrap() = vec![container.clone()];
    platform.memory.insert(
        container.cgroup_path.clone(),
        FakeCgroupMemory {
            usage: node_platform::CgroupMemoryUsage {
                current: 1_048_576,
                max: Some(1_048_576),
            },
            stat: BTreeMap::from([("anon".to_string(), 1_000_000)]),
            events: BTreeMap::from([("oom_kill".to_string(), 1)]),
        },
    );
    let platform: Arc<dyn node_platform::Platform> = Arc::new(platform);

    let knode = format!("docker-{full}.scope");
    let mut knode_name = [0u8; node_ebpf::abi::CGROUP_CSS_KNODE_NAME_LEN];
    knode_name[..knode.len()].copy_from_slice(knode.as_bytes());
    let css_record = node_ebpf::abi::CgroupCssEvent {
        cgroup: 0x10,
        css_cpu: 0,
        css_cpuacct: 0,
        css_io: 0,
        css_memory: 2, // the victim's memcg css in sample_event()
        cgroup_root: 0,
        cgroup_level: 2,
        ops_type: 0,
        _pad: 0,
        knode_name,
        ktime_ns: 0,
    };
    let attribution = Arc::new(ContainerAttribution::new(
        platform.clone(),
        Some(Box::new(CssReplay(vec![css_record]))),
    ));

    let mut collector = OomCollector::new(
        Box::new(FakeOomSource {
            events: vec![sample_event()],
            poll_errors: 0,
            stats: OomProbeStats::default(),
        }),
        platform,
    )
    .with_attribution(attribution);
    let records = collector.tick();
    let CollectedRecord::Event(event) = &records[0] else {
        panic!("oom emits events")
    };

    let victim = &event.body["victim"];
    assert_eq!(victim["container_id"], full, "full runtime id");
    assert_eq!(victim["container_hostname"], "web-0");
    assert_eq!(victim["cgroup"]["path"], container.cgroup_path.as_str());
    assert_eq!(victim["cgroup"]["current"], 1_048_576);
    assert_eq!(victim["cgroup"]["max"], 1_048_576);
    assert_eq!(victim["cgroup"]["stat"]["anon"], 1_000_000);
    assert_eq!(victim["cgroup"]["events"]["oom_kill"], 1);
    // The trigger's css (1) is unknown: no container fields.
    assert!(event.body["trigger"].get("container_id").is_none());
    assert!(event.body["trigger"].get("cgroup").is_none());
    // The event is filed under the victim's container.
    let ctx = event
        .resource
        .container
        .as_ref()
        .expect("container context");
    assert_eq!(ctx.id.as_deref(), Some(&full[..12]));
    assert_eq!(
        event
            .resource
            .kubernetes
            .as_ref()
            .unwrap()
            .pod_name
            .as_deref(),
        Some("web-0")
    );
    event.validate().expect("valid event");
}

#[test]
fn poll_failure_counts_error_and_still_drains() {
    let source = FakeOomSource {
        events: vec![sample_event()],
        poll_errors: 1,
        stats: OomProbeStats::default(),
    };
    let mut collector = OomCollector::new(Box::new(source), fake_platform());
    let records = collector.tick();
    // Poll failure is counted but does not lose already-collected
    // records.
    assert_eq!(collector.error_count(), 1);
    assert_eq!(records.len(), 1);
}

#[test]
fn quiet_tick_produces_no_records() {
    let source = FakeOomSource {
        events: Vec::new(),
        poll_errors: 0,
        stats: OomProbeStats::default(),
    };
    let mut collector = OomCollector::new(Box::new(source), fake_platform());
    assert!(collector.tick().is_empty());
    assert_eq!(collector.error_count(), 0);
}

/// A perf-buffer loss delta becomes one queryable
/// `agent.bpf_lost_samples` health event; the baseline snapshot taken
/// at construction time never fires by itself.
#[test]
fn lost_sample_delta_becomes_health_event() {
    use std::sync::{Arc, Mutex};

    struct Growable {
        stats: Arc<Mutex<OomProbeStats>>,
    }
    impl OomEventSource for Growable {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<OomEvent> {
            Vec::new()
        }
        fn stats(&self) -> OomProbeStats {
            let s = self.stats.lock().unwrap();
            OomProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
                ..OomProbeStats::default()
            }
        }
    }

    let stats = Arc::new(Mutex::new(OomProbeStats::default()));
    let mut collector = OomCollector::new(
        Box::new(Growable {
            stats: stats.clone(),
        }),
        fake_platform(),
    );
    // Baseline (zero) and a quiet tick: no health event.
    assert!(collector.tick().is_empty());

    // Counters advance by (3 lost, 1 malformed): one health event with
    // the exact delta.
    {
        let mut s = stats.lock().unwrap();
        s.lost_samples = 3;
        s.malformed_samples = 1;
    }
    let records = collector.tick();
    assert_eq!(records.len(), 1);
    let CollectedRecord::Event(event) = &records[0] else {
        panic!("loss delta emits an event");
    };
    assert_eq!(event.name, "agent.bpf_lost_samples");
    assert_eq!(event.domain, EventDomain::HostTool);
    assert_eq!(event.severity, Severity::Warn);
    assert_eq!(event.body["collector"], "oom");
    assert_eq!(event.body["lost_samples"], 3);
    assert_eq!(event.body["malformed_samples"], 1);
    event.validate().expect("valid health event");

    // Same counters again (no delta): silent.
    assert!(collector.tick().is_empty());
}
