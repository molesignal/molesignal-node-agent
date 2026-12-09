use std::sync::Mutex;

use host_observe::event::HostEvent;
use node_platform::{
    CgroupVersion, ContainerCpuSample, ContainerRuntime, CpuTimes, DiskstatsEntry, MemInfoEntry,
    ProcessRss, TaskStates,
};

use super::*;
use crate::cpu_profile::tests::{FakeKernel, FakeSampler, FakeUser, fixture_samples};
use crate::cpu_profile::{CpuProfileOptions, CpuSamplerSource};
use crate::iotracing::tests::{FakeResolver, FakeSource, FakeSymbolizer, fixture_records, stall};
use crate::iotracing::{IotracingOptions, IotracingSource};
use crate::test_platform::FakePlatform;

const WINDOW: Duration = Duration::from_millis(300);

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

fn platform() -> FakePlatform {
    let mut p = FakePlatform::new();
    *p.containers.get_mut().unwrap() = vec![container("aaa111"), container("bbb222")];
    *p.cpu_times.get_mut().unwrap() = Some(CpuTimes {
        user: 100,
        nice: 0,
        system: 50,
        idle: 850,
        iowait: 0,
        irq: 0,
        softirq: 0,
        steal: 0,
    });
    for id in ["aaa111", "bbb222"] {
        p.cpu_samples.get_mut().unwrap().insert(
            id.into(),
            ContainerCpuSample {
                user_us: 1_000,
                system_us: 500,
                total_us: 1_500,
                capacity_cores: 2.0,
            },
        );
    }
    let states = |uninterruptible| TaskStates {
        running: 2,
        uninterruptible,
        sleeping: 7,
        stopped: 0,
    };
    let task_states = p.task_states.get_mut().unwrap();
    task_states.insert("aaa111".into(), states(1));
    task_states.insert("bbb222".into(), states(6));
    for id in ["aaa111", "bbb222"] {
        p.stacks.insert(
            id.into(),
            format!("\nstacktrace of D task in cgroup {id}:\n[<0>] nfs_wait_bit_killable\n\n"),
        );
    }
    p.stacks
        .insert("host".into(), "\nstacktrace of D task in host:\n".into());
    *p.meminfo.get_mut().unwrap() = Some(vec![
        MemInfoEntry {
            key: "MemTotal".into(),
            value_bytes: 8 << 30,
        },
        MemInfoEntry {
            key: "Active(anon)".into(),
            value_bytes: 3 << 30,
        },
        MemInfoEntry {
            key: "Inactive(anon)".into(),
            value_bytes: 1 << 30,
        },
    ]);
    p.processes = vec![ProcessRss {
        pid: 42,
        name: "java".into(),
        rss_bytes: 2 << 30,
    }];
    *p.diskstats.get_mut().unwrap() = Some(vec![DiskstatsEntry {
        major: 8,
        minor: 0,
        device: "sda".into(),
        reads: 0,
        read_sectors: 0,
        read_ticks: 0,
        writes: 0,
        write_sectors: 0,
        write_ticks: 0,
        in_progress: 0,
        io_ticks: 0,
        weighted_io_ticks: 0,
    }]);
    p
}

/// A kit over `platform` with short windows, recording opened CPU windows.
fn kit(
    platform: Arc<dyn Platform>,
    cpu_opened: Arc<Mutex<Vec<CpuProfileOptions>>>,
) -> AutotracingKit {
    let cpu_factory: SamplerFactory = Arc::new(move |options: &CpuProfileOptions| {
        cpu_opened.lock().unwrap().push(options.clone());
        Ok(Box::new(FakeSampler {
            samples: fixture_samples(),
            finished: Arc::new(Mutex::new(false)),
        }) as Box<dyn CpuSamplerSource>)
    });
    let io_factory: ProbeFactory = Arc::new(|_: &IotracingOptions| {
        Ok(Box::new(FakeSource {
            stalls: vec![stall(100, 250)],
            records: fixture_records(),
            finished: Arc::new(Mutex::new(false)),
        }) as Box<dyn IotracingSource>)
    });
    AutotracingKit {
        platform,
        cpu: CpuInputs {
            factory: cpu_factory,
            kernel: Arc::new(FakeKernel),
            user: Arc::new(FakeUser),
            cpusys: CpusysConfig {
                run_duration: WINDOW,
                ..CpusysConfig::default()
            },
            cpuidle: CpuidleConfig {
                run_duration: WINDOW,
                ..CpuidleConfig::default()
            },
        },
        dload: DloadConfig::default(),
        known_issues: KnownIssues::default(),
        memburst: MemburstConfig::default(),
        io: IoInputs {
            factory: io_factory,
            resolver: Arc::new(FakeResolver),
            symbolizer: Arc::new(FakeSymbolizer),
            config: IotracingRuleConfig {
                run_duration: WINDOW,
                ..IotracingRuleConfig::default()
            },
        },
    }
}

fn spec(json: &str) -> AutotracingRunSpec {
    AutotracingRunSpec::from_json(json.as_bytes()).unwrap()
}

/// The event of a run, schema-checked and stamped as a manual run.
fn event(run: &ManualRun, name: &str, task_id: Uuid) -> HostEvent {
    let Some(CollectedRecord::Event(e)) = run.records.first() else {
        panic!("event first");
    };
    assert_eq!(e.name, name);
    assert_eq!(e.task_id, Some(task_id));
    assert_eq!(e.body["trigger"], "manual");
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(e).expect("schema-valid");
    e.validate().expect("valid event");
    e.clone()
}

#[test]
fn specs_are_checked() {
    assert_eq!(
        spec(r#"{"rule":"dload","container_id":"abc"}"#),
        AutotracingRunSpec {
            rule: "dload".into(),
            container_id: Some("abc".into()),
        }
    );
    assert_eq!(spec(r#"{"rule":"cpusys"}"#).container_id, None);
    for (bad, why) in [
        (r#"{"rule":"nope"}"#, "unknown rule"),
        (r#"{}"#, "missing field"),
        (r#"{"rule":"cpusys","duration_secs":5}"#, "unknown field"),
        (
            r#"{"rule":"memburst","container_id":"x"}"#,
            "no container target",
        ),
        (
            r#"{"rule":"cpuidle","container_id":""}"#,
            "must not be empty",
        ),
        (r#"{"rule":7}"#, "must be a string"),
        (r#"[1]"#, "JSON object"),
    ] {
        let err = AutotracingRunSpec::from_json(bad.as_bytes()).unwrap_err();
        assert!(err.contains(why), "{bad}: {err}");
    }
}

#[test]
fn cpusys_samples_the_host_and_uploads_the_task_profile() {
    let opened = Arc::new(Mutex::new(Vec::new()));
    let kit = kit(Arc::new(platform()), opened.clone());
    let task = Uuid::now_v7();
    let run = kit
        .run(&spec(r#"{"rule":"cpusys"}"#), task, &AtomicBool::new(false))
        .unwrap();
    let e = event(&run, "cpusys", task);
    assert_eq!(e.body["system_percent_delta"], 0);
    assert!(e.body["flamedata"].is_array());
    let Some(CollectedRecord::Profile(upload)) = run.records.get(1) else {
        panic!("profile upload second");
    };
    assert_eq!(upload.artifact.task_id, Some(task));
    assert_eq!(opened.lock().unwrap()[0].container_id, None);
    assert!(run.summary.starts_with("cpusys: host system CPU"));
    assert!(run.summary.contains("60 samples"), "{}", run.summary);
}

#[test]
fn cpuidle_traces_the_named_container_or_picks_one() {
    let opened = Arc::new(Mutex::new(Vec::new()));
    let kit = kit(Arc::new(platform()), opened.clone());
    let task = Uuid::now_v7();
    let cancel = AtomicBool::new(false);
    let run = kit
        .run(
            &spec(r#"{"rule":"cpuidle","container_id":"bbb"}"#),
            task,
            &cancel,
        )
        .unwrap();
    let e = event(&run, "cpuidle", task);
    assert_eq!(
        e.resource.container.as_ref().unwrap().id.as_deref(),
        Some("bbb222"),
        "a unique prefix names the container"
    );
    assert_eq!(
        opened.lock().unwrap()[0].container_id.as_deref(),
        Some("bbb222")
    );
    assert!(
        run.summary.contains("pod-bbb222 (bbb222)"),
        "{}",
        run.summary
    );

    // No target: equal usage, the smaller id wins.
    let run = kit
        .run(&spec(r#"{"rule":"cpuidle"}"#), task, &cancel)
        .unwrap();
    assert_eq!(
        opened.lock().unwrap()[1].container_id.as_deref(),
        Some("aaa111")
    );
    event(&run, "cpuidle", task);

    let err = kit
        .run(
            &spec(r#"{"rule":"cpuidle","container_id":"zzz"}"#),
            task,
            &cancel,
        )
        .unwrap_err();
    assert!(err.contains("no container"), "{err}");
}

#[test]
fn dload_traces_the_container_with_the_most_d_tasks() {
    let kit = kit(Arc::new(platform()), Arc::default());
    let task = Uuid::now_v7();
    let cancel = AtomicBool::new(false);
    let run = kit
        .run(&spec(r#"{"rule":"dload"}"#), task, &cancel)
        .unwrap();
    let e = event(&run, "dload", task);
    assert_eq!(e.body["nr_uninterruptible"], 6);
    assert_eq!(e.body["dload_avg"], 6.0);
    assert!(e.body["stack"].as_str().unwrap().contains("cgroup bbb222"));
    assert!(run.summary.contains("6 uninterruptible"), "{}", run.summary);

    let run = kit
        .run(
            &spec(r#"{"rule":"dload","container_id":"aaa111"}"#),
            task,
            &cancel,
        )
        .unwrap();
    assert_eq!(event(&run, "dload", task).body["nr_uninterruptible"], 1);

    let empty = FakePlatform::new();
    let kit = self::kit(Arc::new(empty), Arc::default());
    let err = kit
        .run(&spec(r#"{"rule":"dload"}"#), task, &cancel)
        .unwrap_err();
    assert!(err.contains("no container"), "{err}");
}

#[test]
fn memburst_snapshots_now() {
    let kit = kit(Arc::new(platform()), Arc::default());
    let task = Uuid::now_v7();
    let run = kit
        .run(
            &spec(r#"{"rule":"memburst"}"#),
            task,
            &AtomicBool::new(false),
        )
        .unwrap();
    let e = event(&run, "memburst", task);
    assert_eq!(e.body["anon_bytes"], 4u64 << 30);
    assert_eq!(e.body["anon_window_oldest_bytes"], 4u64 << 30);
    assert_eq!(e.body["top_memory_usage"][0]["ProcessName"], "java");
    assert_eq!(
        run.summary,
        "memburst: anon 4096 MiB of 8192 MiB, top java (pid 42) 2048 MiB"
    );
}

#[test]
fn iotracing_runs_one_window() {
    let kit = kit(Arc::new(platform()), Arc::default());
    let task = Uuid::now_v7();
    let run = kit
        .run(
            &spec(r#"{"rule":"iotracing"}"#),
            task,
            &AtomicBool::new(false),
        )
        .unwrap();
    let e = event(&run, "iotracing", task);
    assert_eq!(e.body["reason_snapshot"]["type"], "manual");
    assert_eq!(e.body["reason_snapshot"]["device"], "sda");
    assert!(
        run.summary.starts_with("iotracing: 0s window"),
        "{}",
        run.summary
    );
    assert!(
        run.summary.contains("busiest disk sda(8:0)"),
        "{}",
        run.summary
    );
}

#[test]
fn a_cancelled_window_fails() {
    let kit = kit(Arc::new(platform()), Arc::default());
    let cancel = AtomicBool::new(true);
    for rule in ["cpusys", "iotracing"] {
        let err = kit
            .run(
                &spec(&format!(r#"{{"rule":"{rule}"}}"#)),
                Uuid::now_v7(),
                &cancel,
            )
            .unwrap_err();
        assert_eq!(err, "cancelled", "{rule}");
    }
}
