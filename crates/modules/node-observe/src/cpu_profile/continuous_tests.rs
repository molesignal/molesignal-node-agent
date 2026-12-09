use std::sync::atomic::{AtomicU64, Ordering};

use node_platform::{CgroupVersion, ContainerRuntime};
use prost::Message;

use super::super::tests::{FakeKernel, FakeUser, key};
use super::*;
use crate::test_platform::FakePlatform;

fn container(id: &str, name: Option<&str>, pod: Option<&str>) -> Container {
    Container {
        id: id.into(),
        runtime: ContainerRuntime::Containerd,
        cgroup_path: format!("kubepods/{id}"),
        version: CgroupVersion::V2,
        pod_uid: pod.map(|_| "uid-1".into()),
        qos_class: None,
        name: name.map(Into::into),
        pod_name: pod.map(Into::into),
        namespace: pod.map(|_| "prod".into()),
    }
}

fn in_container(id: &str) -> CgroupContext {
    CgroupContext {
        path: format!("/kubepods/{id}"),
        runtime: Some(ContainerRuntime::Containerd),
        container_id: Some(id.into()),
        pod_uid: None,
        qos_class: None,
    }
}

/// pid 10: host; 20: container aaa (pod `web`); 30: container bbb (name
/// `db`); 40: container ccc (unlisted); 50: exited (no cgroup).
fn platform() -> FakePlatform {
    let mut p = FakePlatform::new();
    p.cgroups.insert(10, CgroupContext::default());
    p.cgroups.insert(20, in_container("aaa"));
    p.cgroups.insert(30, in_container("bbb"));
    p.cgroups.insert(40, in_container("ccc"));
    *p.containers.lock().unwrap() = vec![
        container("aaa", Some("nginx"), Some("web")),
        container("bbb", Some("db"), None),
    ];
    p
}

fn window() -> Vec<(PerfStackKey, u64)> {
    vec![
        (key(10, "sshd", &[0x1], &[]), 3),
        (key(20, "nginx", &[0x2, 0x1], &[0xa]), 40),
        (key(20, "nginx", &[0x3], &[]), 10),
        (key(30, "postgres", &[0x4], &[]), 20),
        (key(40, "app", &[0x5], &[]), 5),
        (key(50, "gone", &[0x6], &[]), 2),
    ]
}

#[test]
fn window_is_split_by_workload_with_container_identity() {
    let p = platform();
    let workloads = split_window(&window(), &p, &FakeKernel, &FakeUser, 32).unwrap();
    let summary: Vec<(&str, u64)> = workloads
        .iter()
        .map(|w| (w.service.as_str(), w.samples))
        .collect();
    // Host first (host process + exited process), then containers by samples.
    assert_eq!(
        summary,
        vec![("host:n", 5), ("web", 50), ("db", 20), ("ccc", 5)]
    );
    let web = &workloads[1];
    let c = web.resource.container.as_ref().unwrap();
    assert_eq!(c.id.as_deref(), Some("aaa"));
    assert_eq!(c.name.as_deref(), Some("nginx"));
    let k8s = web.resource.kubernetes.as_ref().unwrap();
    assert_eq!(k8s.pod_name.as_deref(), Some("web"));
    assert_eq!(k8s.namespace_name.as_deref(), Some("prod"));
    assert_eq!(
        web.folded.keys().next().unwrap()[0],
        "nginx",
        "paths start at the comm"
    );
    // An unlisted container keeps the cgroup identity.
    let ccc = &workloads[3];
    assert_eq!(
        ccc.resource.container.as_ref().unwrap().id.as_deref(),
        Some("ccc")
    );
    assert!(workloads[0].resource.container.is_none());
}

#[test]
fn containers_beyond_the_cap_merge_into_the_host_profile() {
    let p = platform();
    let workloads = split_window(&window(), &p, &FakeKernel, &FakeUser, 1).unwrap();
    let summary: Vec<(&str, u64)> = workloads
        .iter()
        .map(|w| (w.service.as_str(), w.samples))
        .collect();
    assert_eq!(summary, vec![("host:n", 30), ("web", 50)]);
    let total: u64 = workloads.iter().map(|w| w.samples).sum();
    assert_eq!(total, 80, "no sample is dropped");
    assert!(
        workloads[0].folded.keys().any(|p| p[0] == "postgres"),
        "merged containers keep their stacks"
    );
}

#[test]
fn an_empty_window_uploads_nothing() {
    let p = platform();
    assert!(
        split_window(&[], &p, &FakeKernel, &FakeUser, 32)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn config_bounds() {
    assert!(ContinuousCpuConfig::default().validate().is_ok());
    for bad in [
        ContinuousCpuConfig {
            interval: Duration::from_millis(500),
            ..Default::default()
        },
        ContinuousCpuConfig {
            frequency_hz: 0,
            ..Default::default()
        },
        ContinuousCpuConfig {
            max_workloads: 0,
            ..Default::default()
        },
        ContinuousCpuConfig {
            oncpu: false,
            offcpu: false,
            ..Default::default()
        },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
}

/// Returns the window fixture on every drain and counts drains.
struct FakeContinuous {
    drains: Arc<AtomicU64>,
}

impl ContinuousSource for FakeContinuous {
    fn drain(&mut self) -> Result<WindowData, String> {
        self.drains.fetch_add(1, Ordering::SeqCst);
        Ok(WindowData::OnCpu(window()))
    }
}

/// Off-CPU aggregates: pid 20 (container aaa) 300 ms, pid 10 (host) 50 ms.
struct FakeOffcpu;

impl ContinuousSource for FakeOffcpu {
    fn drain(&mut self) -> Result<WindowData, String> {
        let agg = |pid, comm: &str, ns| OffcpuAggregate {
            pid,
            comm: comm.into(),
            kind: node_ebpf::abi::OffcpuKind::Blocked,
            user_stack: vec![0x1],
            kernel_stack: vec![0xa],
            total_ns: ns,
            count: 3,
        };
        Ok(WindowData::OffCpu(vec![
            agg(20, "nginx", 300_000_000),
            agg(10, "sshd", 50_000_000),
        ]))
    }
}

fn factory_for(on: bool, off: bool) -> ContinuousSourceFactory {
    Arc::new(move |mode, config: &ContinuousCpuConfig| {
        assert_eq!(config.frequency_hz, 99);
        match mode {
            ContinuousMode::OnCpu if on => Ok(Box::new(FakeContinuous {
                drains: Arc::new(AtomicU64::new(0)),
            }) as Box<dyn ContinuousSource>),
            ContinuousMode::OffCpu if off => Ok(Box::new(FakeOffcpu) as Box<dyn ContinuousSource>),
            other => panic!("unexpected mode {other:?}"),
        }
    })
}

fn wait_profiles(collector: &mut ContinuousCpuProfiler, want: usize) -> Vec<ProfileUpload> {
    let mut out = Vec::new();
    for _ in 0..80 {
        out.extend(collector.tick().into_iter().map(|r| match r {
            CollectedRecord::Profile(u) => *u,
            other => panic!("only profiles: {other:?}"),
        }));
        if out.len() >= want {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    out
}

fn config() -> ContinuousCpuConfig {
    ContinuousCpuConfig {
        interval: Duration::from_secs(1),
        ..Default::default()
    }
}

fn profiler(factory: ContinuousSourceFactory) -> ContinuousCpuProfiler {
    profiler_with(factory, config())
}

fn profiler_with(
    factory: ContinuousSourceFactory,
    config: ContinuousCpuConfig,
) -> ContinuousCpuProfiler {
    ContinuousCpuProfiler::new(
        Arc::new(platform()),
        config,
        factory,
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
    )
    .unwrap()
}

#[test]
fn windows_become_per_workload_profile_uploads() {
    let drains = Arc::new(AtomicU64::new(0));
    let attaches = Arc::new(AtomicU64::new(0));
    let factory: ContinuousSourceFactory = {
        let (drains, attaches) = (drains.clone(), attaches.clone());
        Arc::new(move |mode, config: &ContinuousCpuConfig| {
            assert_eq!(mode, ContinuousMode::OnCpu, "off-CPU is off by default");
            assert_eq!(config.frequency_hz, 99);
            attaches.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(FakeContinuous {
                drains: drains.clone(),
            }) as Box<dyn ContinuousSource>)
        })
    };
    let mut collector = profiler(factory);
    assert_eq!(collector.kind(), CollectorKind::Profile);
    assert_eq!(collector.id().as_str(), "profile_native");
    let mut records = Vec::new();
    for _ in 0..60 {
        records = collector.tick();
        if !records.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let uploads: Vec<&ProfileUpload> = records
        .iter()
        .map(|r| match r {
            CollectedRecord::Profile(u) => u.as_ref(),
            other => panic!("only profiles: {other:?}"),
        })
        .collect();
    let services: Vec<&str> = uploads
        .iter()
        .map(|u| u.artifact.service_name.as_str())
        .collect();
    assert_eq!(services, vec!["host:n", "web", "db", "ccc"]);
    for u in &uploads {
        u.artifact.validate().unwrap();
        assert_eq!(
            u.artifact.profile_type,
            host_observe::profile::ProfileType::CpuOn
        );
        assert_eq!(u.artifact.sample_frequency_hz, 99);
        let d = u.artifact.duration_nanos;
        assert!(
            (900_000_000..3_000_000_000).contains(&d),
            "the window spans the interval: {d}"
        );
    }
    let web = crate::pprof::Profile::decode(uploads[1].payload.as_slice()).unwrap();
    let samples: i64 = web.sample.iter().map(|s| s.value[0]).sum();
    assert_eq!(samples, 50, "the pprof holds every sample of the workload");
    assert_eq!(collector.stats().windows, 1);
    assert_eq!(collector.stats().uploads, 4);
    assert_eq!(attaches.load(Ordering::SeqCst), 1, "attached once");
    let started = Instant::now();
    drop(collector);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "drop stops the worker without waiting for the window"
    );
}

#[test]
fn a_failed_attach_is_reported_and_retried() {
    let attempts = Arc::new(AtomicU64::new(0));
    let factory: ContinuousSourceFactory = {
        let attempts = attempts.clone();
        Arc::new(move |_, _: &ContinuousCpuConfig| {
            attempts.fetch_add(1, Ordering::SeqCst);
            Err("no BTF".to_string())
        })
    };
    let mut collector = profiler(factory);
    let deadline = Instant::now() + Duration::from_secs(3);
    while attempts.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        attempts.load(Ordering::SeqCst) >= 2,
        "retried after an interval"
    );
    assert!(collector.tick().is_empty());
    assert!(collector.stats().errors >= 1);
    assert_eq!(
        collector.stats().last_error.as_deref(),
        Some("oncpu: no BTF")
    );
}

#[test]
fn offcpu_windows_upload_cpu_off_profiles_per_workload() {
    let mut collector = profiler_with(
        factory_for(false, true),
        ContinuousCpuConfig {
            oncpu: false,
            offcpu: true,
            ..config()
        },
    );
    let uploads = wait_profiles(&mut collector, 2);
    let summary: Vec<(&str, host_observe::profile::ProfileType)> = uploads
        .iter()
        .map(|u| (u.artifact.service_name.as_str(), u.artifact.profile_type))
        .collect();
    use host_observe::profile::ProfileType::CpuOff;
    assert_eq!(summary, vec![("host:n", CpuOff), ("web", CpuOff)]);
    let web = crate::pprof::Profile::decode(uploads[1].payload.as_slice()).unwrap();
    let ns: i64 = web.sample.iter().map(|s| s.value[1]).sum();
    assert_eq!(ns, 300_000_000, "off-CPU nanoseconds of the container");
    assert_eq!(
        uploads[1]
            .artifact
            .resource
            .container
            .as_ref()
            .unwrap()
            .id
            .as_deref(),
        Some("aaa")
    );
}

#[test]
fn both_modes_run_side_by_side() {
    let mut collector = profiler_with(
        factory_for(true, true),
        ContinuousCpuConfig {
            offcpu: true,
            ..config()
        },
    );
    let uploads = wait_profiles(&mut collector, 6);
    let on = uploads
        .iter()
        .filter(|u| u.artifact.profile_type == host_observe::profile::ProfileType::CpuOn)
        .count();
    let off = uploads
        .iter()
        .filter(|u| u.artifact.profile_type == host_observe::profile::ProfileType::CpuOff)
        .count();
    assert!(on >= 4 && off >= 2, "on-CPU {on}, off-CPU {off}");
    let started = Instant::now();
    drop(collector);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "both workers stop"
    );
}
