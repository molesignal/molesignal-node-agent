use std::sync::Mutex;

use super::*;
use crate::test_platform::FakePlatform;
use node_ebpf::abi::CGROUP_CSS_KNODE_NAME_LEN;
use node_platform::{CgroupVersion, ContainerRuntime};

const FULL_A: &str = "aaaaaaaaaaaa0000000000000000000000000000000000000000000000000001";
const FULL_B: &str = "bbbbbbbbbbbb0000000000000000000000000000000000000000000000000002";
const HOST_NETNS: u32 = 4026531840;

fn container(id: &str) -> Container {
    Container {
        id: id[..12].to_string(),
        runtime: ContainerRuntime::Docker,
        cgroup_path: format!("system.slice/docker-{id}.scope"),
        version: CgroupVersion::V2,
        pod_uid: None,
        qos_class: None,
        name: Some(format!("name-{}", &id[..4])),
        pod_name: None,
        namespace: None,
    }
}

fn css_event(knode: &str, op: u32, memory: u64, cpu: u64) -> CgroupCssEvent {
    css_event_at(knode, op, memory, cpu, 0)
}

fn css_event_at(knode: &str, op: u32, memory: u64, cpu: u64, ktime_ns: u64) -> CgroupCssEvent {
    let mut knode_name = [0u8; CGROUP_CSS_KNODE_NAME_LEN];
    knode_name[..knode.len()].copy_from_slice(knode.as_bytes());
    CgroupCssEvent {
        cgroup: 0x1000,
        css_cpu: cpu,
        css_cpuacct: 0,
        css_io: 0,
        css_memory: memory,
        cgroup_root: 0,
        cgroup_level: 2,
        ops_type: op,
        _pad: 0,
        knode_name,
        ktime_ns,
    }
}

/// Fake css probe fed through a shared queue.
#[derive(Clone, Default)]
struct Queue(Arc<Mutex<Vec<CgroupCssEvent>>>);

impl Queue {
    fn push(&self, event: CgroupCssEvent) {
        self.0.lock().unwrap().push(event);
    }
}

impl CgroupCssSource for Queue {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        Ok(())
    }
    fn take_events(&mut self) -> Vec<CgroupCssEvent> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
    fn stats(&self) -> CgroupCssProbeStats {
        CgroupCssProbeStats::default()
    }
}

fn platform(containers: Vec<Container>) -> Arc<FakePlatform> {
    let mut p = FakePlatform::new();
    *p.containers.get_mut().unwrap() = containers;
    p.netns.insert(
        FULL_A[..12].into(),
        NetnsIdentity {
            inum: 4026532001,
            cookie: Some(11),
        },
    );
    p.netns.insert(
        FULL_B[..12].into(),
        NetnsIdentity {
            inum: 4026532002,
            cookie: None,
        },
    );
    Arc::new(p)
}

fn attribution(p: &Arc<FakePlatform>, queue: Option<Queue>) -> ContainerAttribution {
    let source = queue.map(|q| Box::new(q) as Box<dyn CgroupCssSource>);
    ContainerAttribution::new(p.clone(), source)
        .with_intervals(Duration::from_secs(3600), Duration::from_secs(3600))
        .with_host_netns(HOST_NETNS)
}

#[test]
fn knode_names_yield_short_and_full_ids() {
    for knode in [
        format!("docker-{FULL_A}.scope"),
        format!("cri-containerd-{FULL_A}.scope"),
        format!("crio-{FULL_A}.scope"),
        FULL_A.to_string(),
    ] {
        let (short, full) = knode_container_id(&knode).expect(&knode);
        assert_eq!(short, &FULL_A[..12], "{knode}");
        assert_eq!(full, FULL_A, "{knode}");
    }
    assert!(knode_container_id("kubepods-burstable-pod1234.slice").is_none());
}

#[test]
fn css_records_resolve_memory_css_to_the_container() {
    let p = platform(vec![container(FULL_A), container(FULL_B)]);
    let queue = Queue::default();
    let attr = attribution(&p, Some(queue.clone()));
    queue.push(css_event(
        &format!("docker-{FULL_A}.scope"),
        0,
        0xa000,
        0xa100,
    ));
    queue.push(css_event(&format!("docker-{FULL_B}.scope"), 0, 0xb000, 0));
    attr.sync();

    let hit = attr
        .by_css(0xa000, CssSubsys::Memory)
        .expect("memory css of A");
    assert_eq!(hit.container.id, &FULL_A[..12]);
    assert_eq!(
        hit.runtime_id, FULL_A,
        "full id learned from the knode name"
    );
    assert_eq!(hit.hostname(), "name-aaaa");
    assert_eq!(
        attr.by_css(0xa100, CssSubsys::Cpu).unwrap().container.id,
        &FULL_A[..12]
    );
    // Same address, wrong controller: no match.
    assert!(attr.by_css(0xa100, CssSubsys::Memory).is_none());
    assert_eq!(
        attr.resolve(EventCgroupNetns {
            memory_css: 0xb000,
            ..Default::default()
        })
        .unwrap()
        .container
        .id,
        &FULL_B[..12]
    );
}

#[test]
fn new_containers_are_synced_once() {
    let p = platform(vec![container(FULL_A)]);
    let attr = attribution(&p, Some(Queue::default()));
    attr.sync();
    attr.sync();
    assert_eq!(
        *p.css_sync_calls.lock().unwrap(),
        vec![FULL_A[..12].to_string()]
    );
}

#[test]
fn no_probe_means_no_css_sync_but_netns_still_works() {
    let p = platform(vec![container(FULL_A)]);
    let attr = attribution(&p, None);
    attr.sync();
    assert!(!attr.css_available());
    assert!(p.css_sync_calls.lock().unwrap().is_empty());
    let hit = attr
        .resolve(EventCgroupNetns {
            netns_cookie: 11,
            ..Default::default()
        })
        .expect("cookie match");
    assert_eq!(hit.container.id, &FULL_A[..12]);
    assert_eq!(hit.runtime_id, &FULL_A[..12], "no css knode: short id");
}

#[test]
fn lookup_priority_is_css_then_cookie_then_inum() {
    let p = platform(vec![container(FULL_A), container(FULL_B)]);
    let queue = Queue::default();
    let attr = attribution(&p, Some(queue.clone()));
    queue.push(css_event(&format!("docker-{FULL_B}.scope"), 0, 0xb000, 0));
    attr.sync();
    // css says B, netns says A: css wins.
    let ids = EventCgroupNetns {
        memory_css: 0xb000,
        netns_cookie: 11,
        netns_inum: 4026532001,
        ..Default::default()
    };
    assert_eq!(attr.resolve(ids).unwrap().container.id, &FULL_B[..12]);
    // Unknown css: the cookie decides.
    let ids = EventCgroupNetns {
        memory_css: 0xdead,
        netns_cookie: 11,
        netns_inum: 4026532002,
        ..Default::default()
    };
    assert_eq!(attr.resolve(ids).unwrap().container.id, &FULL_A[..12]);
    // Unknown cookie: the inum decides.
    let ids = EventCgroupNetns {
        memory_css: 0,
        netns_cookie: 999,
        netns_inum: 4026532002,
        ..Default::default()
    };
    assert_eq!(attr.resolve(ids).unwrap().container.id, &FULL_B[..12]);
    assert!(attr.resolve(EventCgroupNetns::default()).is_none());
}

#[test]
fn rmdir_and_vanished_containers_purge_entries() {
    let p = platform(vec![container(FULL_A), container(FULL_B)]);
    let queue = Queue::default();
    let attr = ContainerAttribution::new(p.clone(), Some(Box::new(queue.clone())))
        .with_intervals(Duration::ZERO, Duration::from_secs(3600))
        .with_host_netns(HOST_NETNS);
    queue.push(css_event(&format!("docker-{FULL_A}.scope"), 0, 0xa000, 0));
    queue.push(css_event(&format!("docker-{FULL_B}.scope"), 0, 0xb000, 0));
    attr.sync();
    assert_eq!(attr.css_entries(), 2);

    // rmdir of A removes its css.
    queue.push(css_event(&format!("docker-{FULL_A}.scope"), 1, 0xa000, 0));
    attr.sync();
    assert!(attr.by_css(0xa000, CssSubsys::Memory).is_none());

    // B disappears from cgroupfs without an rmdir record (lost sample):
    // the next refresh drops it and its css.
    p.containers
        .lock()
        .unwrap()
        .retain(|c| c.id != FULL_B[..12]);
    attr.sync();
    assert_eq!(attr.css_entries(), 0);
    assert!(
        attr.resolve(EventCgroupNetns {
            netns_inum: 4026532002,
            ..Default::default()
        })
        .is_none(),
        "stale netns identity must not survive the container"
    );
}

#[test]
fn a_miss_triggers_an_early_refresh() {
    let p = platform(vec![]);
    let queue = Queue::default();
    let attr = ContainerAttribution::new(p.clone(), Some(Box::new(queue.clone())))
        .with_intervals(Duration::from_secs(3600), Duration::ZERO)
        .with_host_netns(HOST_NETNS);
    attr.sync();
    // A container starts after the periodic refresh.
    p.containers.lock().unwrap().push(container(FULL_A));
    queue.push(css_event(&format!("docker-{FULL_A}.scope"), 0, 0xa000, 0));
    assert_eq!(
        attr.by_css(0xa000, CssSubsys::Memory).unwrap().container.id,
        &FULL_A[..12]
    );
}

#[test]
fn host_network_containers_are_not_netns_matched() {
    let mut p = FakePlatform::new();
    *p.containers.get_mut().unwrap() = vec![container(FULL_A)];
    p.netns.insert(
        FULL_A[..12].into(),
        NetnsIdentity {
            inum: HOST_NETNS,
            cookie: Some(1),
        },
    );
    let p = Arc::new(p);
    let attr = attribution(&p, None);
    attr.sync();
    assert!(
        attr.resolve(EventCgroupNetns {
            netns_cookie: 1,
            netns_inum: HOST_NETNS,
            ..Default::default()
        })
        .is_none()
    );
}

#[test]
fn apply_to_stamps_container_and_kubernetes_contexts() {
    let mut c = container(FULL_A);
    c.pod_uid = Some("1234".into());
    c.pod_name = Some("web-0".into());
    c.namespace = Some("prod".into());
    let hit = AttributedContainer {
        container: c,
        runtime_id: FULL_A.into(),
    };
    assert_eq!(hit.hostname(), "web-0", "Pod name wins");
    let mut resource = HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0");
    hit.apply_to(&mut resource);
    assert_eq!(
        resource.container.as_ref().unwrap().id.as_deref(),
        Some(&FULL_A[..12])
    );
    let k8s = resource.kubernetes.as_ref().unwrap();
    assert_eq!(k8s.pod_name.as_deref(), Some("web-0"));
    assert_eq!(k8s.namespace_name.as_deref(), Some("prod"));
}

// --- occurrence-time attribution -------------------------------------------

/// Kernel times a few seconds in the past of the real monotonic clock (the
/// retention is measured against it).
fn kt(ms: u64) -> u64 {
    node_platform::clock::MonotonicToWall::sample().now_monotonic_ns() - 60_000_000_000
        + ms * 1_000_000
}
#[test]
fn a_container_gone_before_the_drain_still_owns_its_events() {
    let t0 = kt(0);
    let p = platform(vec![container(FULL_A)]);
    let queue = Queue::default();
    let attr = ContainerAttribution::new(p.clone(), Some(Box::new(queue.clone())))
        .with_intervals(Duration::ZERO, Duration::ZERO)
        .with_host_netns(HOST_NETNS);
    queue.push(css_event_at(
        &format!("docker-{FULL_A}.scope"),
        0,
        0xa000,
        0xa100,
        t0 + 1_000_000_000,
    ));
    attr.sync();
    // A is OOM-killed: rmdir at t0 + 5_000_000_000, then it vanishes from cgroupfs, all
    // before the tracer drains an event that happened at t0 + 4_000_000_000.
    queue.push(css_event_at(
        &format!("docker-{FULL_A}.scope"),
        1,
        0xa000,
        0xa100,
        t0 + 5_000_000_000,
    ));
    p.containers.lock().unwrap().clear();
    attr.sync();

    let hit = attr
        .by_css_at(0xa000, CssSubsys::Memory, t0 + 4_000_000_000)
        .expect("owned at t0 + 4_000_000_000");
    assert_eq!(hit.container.id, &FULL_A[..12]);
    assert_eq!(
        hit.container.name.as_deref(),
        Some("name-aaaa"),
        "tracked metadata kept"
    );
    assert_eq!(hit.runtime_id, FULL_A);
    assert!(
        attr.by_css_at(0xa000, CssSubsys::Memory, t0 + 6_000_000_000)
            .is_none(),
        "after rmdir"
    );
    assert!(
        attr.by_css(0xa000, CssSubsys::Memory).is_none(),
        "not a live owner"
    );
    assert_eq!(attr.css_entries(), 0);
    assert!(
        attr.css_containers(CssSubsys::Memory).is_empty(),
        "metrics see live only"
    );
    let ids = EventCgroupNetns {
        netns_inum: 4026532001,
        ktime_ns: t0 + 4_000_000_000,
        ..Default::default()
    };
    assert_eq!(
        attr.resolve(ids).unwrap().container.id,
        &FULL_A[..12],
        "netns of a container gone since resolves at the event time"
    );
}

#[test]
fn a_reused_css_address_resolves_to_the_owner_at_the_event_time() {
    let t0 = kt(0);
    let p = platform(vec![container(FULL_A), container(FULL_B)]);
    let queue = Queue::default();
    let attr = attribution(&p, Some(queue.clone()));
    queue.push(css_event_at(
        &format!("docker-{FULL_A}.scope"),
        0,
        0xa000,
        0,
        t0 + 1_000_000_000,
    ));
    queue.push(css_event_at(
        &format!("docker-{FULL_A}.scope"),
        1,
        0xa000,
        0,
        t0 + 2_000_000_000,
    ));
    // The slab hands A's freed css address to B.
    queue.push(css_event_at(
        &format!("docker-{FULL_B}.scope"),
        0,
        0xa000,
        0,
        t0 + 3_000_000_000,
    ));
    attr.sync();
    let at = |t| {
        attr.by_css_at(0xa000, CssSubsys::Memory, t)
            .map(|h| h.container.id)
    };
    assert_eq!(at(t0 + 1_500_000_000).as_deref(), Some(&FULL_A[..12]));
    assert_eq!(at(t0 + 2_500_000_000), None, "between owners");
    assert_eq!(at(t0 + 3_500_000_000).as_deref(), Some(&FULL_B[..12]));
    assert_eq!(
        attr.by_css(0xa000, CssSubsys::Memory).unwrap().container.id,
        &FULL_B[..12]
    );
}

#[test]
fn a_container_that_came_and_went_between_refreshes_keeps_a_knode_identity() {
    let t0 = kt(0);
    // Never listed by the platform: only its css records were seen.
    let p = platform(Vec::new());
    let queue = Queue::default();
    let attr = attribution(&p, Some(queue.clone()));
    queue.push(css_event_at(
        &format!("docker-{FULL_B}.scope"),
        0,
        0,
        0xb100,
        t0 + 1_000_000_000,
    ));
    queue.push(css_event_at(
        &format!("docker-{FULL_B}.scope"),
        1,
        0,
        0xb100,
        t0 + 2_000_000_000,
    ));
    attr.sync();
    let hit = attr
        .by_css_at(0xb100, CssSubsys::Cpu, t0 + 1_500_000_000)
        .expect("short-lived job");
    assert_eq!(hit.container.id, &FULL_B[..12]);
    assert_eq!(hit.container.runtime, ContainerRuntime::Docker);
    assert_eq!(hit.runtime_id, FULL_B);
    assert_eq!(
        hit.container.name, None,
        "no runtime metadata was ever read"
    );
}

#[test]
fn gone_containers_are_forgotten_after_the_retention() {
    let t0 = kt(0);
    let p = platform(vec![container(FULL_A)]);
    let queue = Queue::default();
    let attr = ContainerAttribution::new(p.clone(), Some(Box::new(queue.clone())))
        .with_intervals(Duration::ZERO, Duration::ZERO)
        .with_retention(Duration::ZERO)
        .with_host_netns(HOST_NETNS);
    queue.push(css_event_at(
        &format!("docker-{FULL_A}.scope"),
        0,
        0xa000,
        0,
        t0 + 1_000_000_000,
    ));
    queue.push(css_event_at(
        &format!("docker-{FULL_A}.scope"),
        1,
        0xa000,
        0,
        t0 + 2_000_000_000,
    ));
    attr.sync();
    p.containers.lock().unwrap().clear();
    attr.sync(); // marks A gone (zero retention: already expired next time)
    std::thread::sleep(Duration::from_millis(2));
    attr.sync();
    assert!(
        attr.by_css_at(0xa000, CssSubsys::Memory, t0 + 1_500_000_000)
            .is_none()
    );
}
