use std::sync::Mutex;

use node_platform::{CgroupVersion, Container, ContainerCpuSample, ContainerRuntime, CpuTimes};

use super::super::tests::{FakeKernel, FakeSampler, FakeUser, fixture_samples};
use super::*;
use crate::test_platform::FakePlatform;

fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// A factory recording the options of every window it opens.
fn factory(opened: Arc<Mutex<Vec<CpuProfileOptions>>>) -> SamplerFactory {
    Arc::new(move |options: &CpuProfileOptions| {
        opened.lock().unwrap().push(options.clone());
        Ok(Box::new(FakeSampler {
            samples: fixture_samples(),
            finished: Arc::new(Mutex::new(false)),
        }) as Box<dyn CpuSamplerSource>)
    })
}

fn wait_records<F: FnMut() -> Vec<CollectedRecord>>(mut tick: F) -> Vec<CollectedRecord> {
    for _ in 0..80 {
        let records = tick();
        if !records.is_empty() {
            return records;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("no records");
}

/// The event and the profile upload of a finished window.
fn wait_event<F: FnMut() -> Vec<CollectedRecord>>(tick: F) -> HostEvent {
    let mut records = wait_records(tick).into_iter();
    let Some(CollectedRecord::Event(event)) = records.next() else {
        panic!("event first");
    };
    let Some(CollectedRecord::Profile(upload)) = records.next() else {
        panic!("profile upload second");
    };
    upload.artifact.validate().unwrap();
    assert_eq!(
        event.body["profile"]["checksum_sha256"],
        upload.artifact.artifact.checksum_sha256
    );
    assert_eq!(
        event.body["profile"]["service"],
        upload.artifact.service_name
    );
    assert_eq!(
        event.body["sample_event"], "cpu_cycles",
        "the sampler's event is recorded"
    );
    assert_eq!(
        upload.artifact.resource, event.resource,
        "the profile carries the event's identity"
    );
    use prost::Message;
    let pprof = crate::pprof::Profile::decode(upload.payload.as_slice()).unwrap();
    assert_eq!(pprof.sample.iter().map(|s| s.value[0]).sum::<i64>(), 60);
    event
}

fn times(system: u64, total: u64) -> CpuTimes {
    CpuTimes {
        user: 0,
        nice: 0,
        system,
        idle: total - system,
        iowait: 0,
        irq: 0,
        softirq: 0,
        steal: 0,
    }
}

#[test]
fn sys_state_tracks_percent_and_delta() {
    let mut st = SysState::default();
    assert!(!st.update(times(100, 1000)), "first sample: baseline only");
    assert!(st.update(times(200, 2000)));
    assert_eq!(
        (st.percent, st.delta),
        (Some(10), 0),
        "first percentage has no delta"
    );
    assert!(st.update(times(900, 3000)));
    assert_eq!((st.percent, st.delta), (Some(70), 60));
    assert!(!st.update(times(100, 4000)), "counter reset");
    assert_eq!(st.percent, None);
}

#[test]
fn cpusys_traces_on_absolute_plus_delta_and_holds_the_cooldown() {
    let platform = Arc::new(FakePlatform::new());
    let opened = Arc::new(Mutex::new(Vec::new()));
    let config = CpusysConfig {
        run_duration: s(1),
        ..CpusysConfig::default()
    };
    let mut c = CpusysCollector::new(
        platform.clone(),
        config,
        factory(opened.clone()),
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
        None,
    )
    .unwrap();
    let mut step = |system: u64, total: u64, now: u64| {
        *platform.cpu_times.lock().unwrap() = Some(times(system, total));
        c.tick_at(s(now), SystemTime::now())
    };
    step(0, 1, 0);
    step(100, 1001, 15); // 10 %
    step(400, 2001, 30); // 30 %, +20: delta not above 20
    step(1000, 3001, 45); // 60 %, +30: trace
    assert!(c.sampling());
    let event = wait_event(|| c.tick_at(s(46), SystemTime::now()));
    assert_eq!(opened.lock().unwrap().len(), 1);
    assert_eq!(opened.lock().unwrap()[0].container_id, None, "host-wide");
    assert_eq!(opened.lock().unwrap()[0].duration, s(1));
    assert_eq!(event.name, "cpusys");
    assert_eq!(event.body["profile"]["service"], "host:n");
    assert_eq!(event.body["system_percent"], 60);
    assert_eq!(event.body["system_percent_delta"], 30);
    assert_eq!(event.body["system_percent_threshold"], 45);
    assert_eq!(event.body["flamedata"][0]["label"], "total");
    assert_eq!(event.body["flamedata"][0]["value"], 60);
    host_observe::EventSchemaRegistry::load_builtin()
        .unwrap()
        .validate_event(&event)
        .unwrap();

    // Another spike inside the cooldown: no second window.
    for (sys, total, now) in [(1100, 4001, 60), (1900, 5001, 75)] {
        *platform.cpu_times.lock().unwrap() = Some(times(sys, total));
        c.tick_at(s(now), SystemTime::now());
    }
    assert_eq!(opened.lock().unwrap().len(), 1);
}

fn container(id: &str) -> Container {
    Container {
        id: id.into(),
        runtime: ContainerRuntime::Containerd,
        cgroup_path: format!("kubepods.slice/{id}"),
        version: CgroupVersion::V2,
        pod_uid: Some(format!("uid-{id}")),
        qos_class: Some("burstable".into()),
        name: Some(format!("name-{id}")),
        pod_name: Some(format!("pod-{id}")),
        namespace: Some("prod".into()),
    }
}

/// Cumulative usage after `secs` at user/system percent of `cores`.
fn usage(user_pct: u64, sys_pct: u64, secs: u64, cores: f64) -> ContainerCpuSample {
    let us = |pct: u64| (pct as f64 / 100.0 * cores * secs as f64 * 1e6) as u64;
    ContainerCpuSample {
        user_us: us(user_pct),
        system_us: us(sys_pct),
        total_us: us(user_pct + sys_pct),
        capacity_cores: cores,
    }
}

#[test]
fn container_state_computes_percent_of_capacity() {
    let mut st = ContainerState::default();
    let a = usage(10, 5, 15, 2.0);
    assert!(!st.update([a.user_us, a.system_us, a.total_us], 2.0, s(15)));
    // Next 15 s at 80 % user / 10 % system of 2 cores.
    let b = ContainerCpuSample {
        user_us: a.user_us + 24_000_000,
        system_us: a.system_us + 3_000_000,
        total_us: a.total_us + 27_000_000,
        capacity_cores: 2.0,
    };
    assert!(st.update([b.user_us, b.system_us, b.total_us], 2.0, s(30)));
    assert_eq!(st.percent, Some([80, 10, 90]));
    assert_eq!(st.delta, [0, 0, 0]);
}

#[test]
fn cpuidle_picks_the_highest_score_filters_and_attributes() {
    let platform = Arc::new(FakePlatform::new());
    *platform.containers.lock().unwrap() = vec![
        container("aaa111"),
        container("bbb222"),
        container("ccc333"),
    ];
    let opened = Arc::new(Mutex::new(Vec::new()));
    let filter =
        ContainerFilter::new(&[], &[("container_hostname".into(), "pod-ccc.*".into())]).unwrap();
    let config = CpuidleConfig {
        run_duration: s(1),
        filter: Some(filter),
        ..CpuidleConfig::default()
    };
    let mut c = CpuidleCollector::new(
        platform.clone(),
        config,
        factory(opened.clone()),
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
        None,
    )
    .unwrap();

    // Cumulative usage per container, stepped every 15 s.
    let mut acc: BTreeMap<&str, ContainerCpuSample> = BTreeMap::new();
    let mut step = |rates: [(&'static str, u64, u64); 3], now: u64| {
        for (id, user, sys) in rates {
            let e = acc.entry(id).or_insert(ContainerCpuSample {
                user_us: 0,
                system_us: 0,
                total_us: 0,
                capacity_cores: 2.0,
            });
            let add = usage(user, sys, 15, 2.0);
            e.user_us += add.user_us;
            e.system_us += add.system_us;
            e.total_us += add.total_us;
            platform
                .cpu_samples
                .lock()
                .unwrap()
                .insert(id.to_string(), *e);
        }
        c.tick_at(s(now), SystemTime::now())
    };
    step([("aaa111", 5, 1), ("bbb222", 5, 1), ("ccc333", 5, 1)], 0);
    step(
        [("aaa111", 10, 1), ("bbb222", 10, 1), ("ccc333", 10, 1)],
        15,
    );
    step(
        [("aaa111", 10, 1), ("bbb222", 10, 1), ("ccc333", 10, 1)],
        30,
    );
    // aaa: user 85 (+75) -> score (85-75)+(75-45)=40; bbb: user 80 (+70) -> 5+25=30;
    // ccc would score highest but is excluded by the filter.
    step(
        [("aaa111", 85, 1), ("bbb222", 80, 1), ("ccc333", 99, 0)],
        45,
    );
    assert!(c.sampling());
    let event = wait_event(|| c.tick_at(s(46), SystemTime::now()));
    let opened_now = opened.lock().unwrap().clone();
    assert_eq!(opened_now.len(), 1);
    assert_eq!(opened_now[0].container_id.as_deref(), Some("aaa111"));
    assert_eq!(event.name, "cpuidle");
    assert_eq!(
        event.body["profile"]["service"], "pod-aaa111",
        "the profiled workload"
    );
    assert_eq!(event.body["user_percent"], 85);
    assert_eq!(event.body["user_percent_delta"], 75);
    assert_eq!(event.body["total_percent_threshold"], 90);
    assert_eq!(
        event.resource.container.as_ref().unwrap().id.as_deref(),
        Some("aaa111")
    );
    assert_eq!(
        event
            .resource
            .kubernetes
            .as_ref()
            .unwrap()
            .pod_name
            .as_deref(),
        Some("pod-aaa111")
    );
    assert!(!event.body["flamedata"].as_array().unwrap().is_empty());
    host_observe::EventSchemaRegistry::load_builtin()
        .unwrap()
        .validate_event(&event)
        .unwrap();
}

#[test]
fn configs_validate_percentages() {
    assert!(CpusysConfig::default().validate().is_ok());
    assert!(
        CpusysConfig {
            sys_threshold: 101,
            ..CpusysConfig::default()
        }
        .validate()
        .is_err()
    );
    assert!(CpuidleConfig::default().validate().is_ok());
    assert!(
        CpuidleConfig {
            delta_user_threshold: -1,
            ..CpuidleConfig::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        CpuidleConfig {
            run_duration: Duration::ZERO,
            ..CpuidleConfig::default()
        }
        .validate()
        .is_err()
    );
}
