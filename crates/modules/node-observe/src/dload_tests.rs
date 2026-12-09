use std::sync::Arc;

use super::*;
use crate::test_platform::FakePlatform;
use node_platform::{CgroupVersion, Container, ContainerRuntime};

const TICK: Duration = Duration::from_secs(15);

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

fn states(running: u64, uninterruptible: u64) -> TaskStates {
    TaskStates {
        running,
        uninterruptible,
        sleeping: 7,
        stopped: 0,
    }
}

const STACK: &str = "\nstacktrace of D task in cgroup:\nComm: mysqld\tPid: 10\n[<0>] nfs_wait_bit_killable+0x20/0x80\n\n";

fn platform(ids: &[&str], with_stacks: bool) -> Arc<FakePlatform> {
    let mut p = FakePlatform::new();
    *p.containers.get_mut().unwrap() = ids.iter().map(|id| container(id)).collect();
    if with_stacks {
        for id in ids {
            p.stacks.insert(id.to_string(), STACK.into());
        }
        p.stacks.insert(
            "host".into(),
            "\nstacktrace of D task in host:\nComm: jbd2\tPid: 300\n[<0>] jbd2_journal_commit\n\n"
                .into(),
        );
    }
    Arc::new(p)
}

fn set(p: &FakePlatform, id: &str, s: TaskStates) {
    p.task_states.lock().unwrap().insert(id.into(), s);
}

/// Tick `n` times from tick `start`; returns the emitted events.
fn run(c: &mut DloadCollector, start: u64, n: u64) -> Vec<HostEvent> {
    (start..start + n)
        .flat_map(|t| c.tick_at(TICK * t as u32, SystemTime::now()))
        .filter_map(|r| match r {
            CollectedRecord::Event(e) => Some(e),
            _ => None,
        })
        .collect()
}

fn issues() -> KnownIssues {
    KnownIssues::new(&[("nfs_hang".to_string(), "nfs_wait_bit_killable".to_string())]).unwrap()
}

/// One- and five-minute load averages follow the kernel's fixed-point math.
#[test]
fn load_average_uses_kernel_fixed_point_math() {
    let mut state = LoadState::default();
    let (load, dload) = state.update(1, 0);
    assert_eq!(state.runnable, [164, 34]);
    assert_eq!(load, [0.08, 0.02]);
    assert_eq!(dload, [0.0, 0.0]);
}

#[test]
fn d_load_over_threshold_traces_the_container() {
    let p = platform(&["c1"], true);
    set(&p, "c1", states(2, 20));
    let mut c = DloadCollector::new(p.clone(), DloadConfig::default(), None, issues());
    assert!(
        run(&mut c, 0, 3).is_empty(),
        "D-load still below 5 after 3 samples"
    );
    let events = run(&mut c, 3, 1);
    assert_eq!(events.len(), 1, "4th sample crosses the threshold");
    let e = &events[0];
    assert_eq!(e.name, "dload");
    assert_eq!(e.domain, EventDomain::HostAutotracing);
    assert_eq!(e.body["threshold"], 5);
    assert_eq!(e.body["nr_uninterruptible"], 20);
    assert_eq!(e.body["nr_running"], 2);
    assert_eq!(e.body["nr_sleeping"], 7);
    assert_eq!(e.body["nr_iowait"], 0);
    assert!(e.body["dload_avg"].as_f64().unwrap() > 5.0);
    assert!(e.body["load_avg"].as_f64().unwrap() > e.body["dload_avg"].as_f64().unwrap());
    assert_eq!(e.body["known_issue"], "nfs_hang");
    let stack = e.body["stack"].as_str().unwrap();
    assert!(stack.starts_with("\nstacktrace of D task in cgroup:"));
    assert!(
        stack.contains("stacktrace of D task in host:"),
        "cgroup then host"
    );
    let ctx = e.resource.container.as_ref().unwrap();
    assert_eq!(ctx.id.as_deref(), Some("c1"));
    assert_eq!(
        e.resource.kubernetes.as_ref().unwrap().pod_name.as_deref(),
        Some("pod-c1")
    );
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(e).expect("schema-valid");
    e.validate().expect("valid event");
}

#[test]
fn cooldown_then_retrace() {
    let p = platform(&["c1"], true);
    set(&p, "c1", states(0, 20));
    let mut c = DloadCollector::new(p.clone(), DloadConfig::default(), None, issues());
    assert_eq!(run(&mut c, 0, 4).len(), 1);
    assert!(run(&mut c, 4, 100).is_empty(), "within 1800 s");
    // Triggered at tick 3 (45 s): ready again at 1845 s = tick 123.
    assert!(run(&mut c, 104, 19).is_empty());
    assert_eq!(run(&mut c, 123, 1).len(), 1);
}

#[test]
fn no_stack_left_means_no_event_but_the_cooldown_starts() {
    let p = platform(&["c1"], false);
    set(&p, "c1", states(0, 20));
    let mut c = DloadCollector::new(
        p.clone(),
        DloadConfig::default(),
        None,
        KnownIssues::default(),
    );
    assert!(run(&mut c, 0, 4).is_empty());
    assert!(
        !c.cooldown.ready("c1", TICK * 4),
        "the cooldown starts anyway"
    );
}

#[test]
fn unclassified_stacks_report_none() {
    let p = platform(&["c1"], true);
    set(&p, "c1", states(0, 20));
    let mut c = DloadCollector::new(
        p.clone(),
        DloadConfig::default(),
        None,
        KnownIssues::default(),
    );
    assert_eq!(run(&mut c, 0, 4)[0].body["known_issue"], "none");
}

#[test]
fn the_highest_d_load_is_traced() {
    let p = platform(&["a", "b"], true);
    set(&p, "a", states(0, 15));
    set(&p, "b", states(0, 40));
    let mut c = DloadCollector::new(p.clone(), DloadConfig::default(), None, issues());
    let events = run(&mut c, 0, 5);
    assert_eq!(
        events[0].resource.container.as_ref().unwrap().id.as_deref(),
        Some("b")
    );
}

#[test]
fn vanished_containers_drop_their_state() {
    let p = platform(&["a", "b"], true);
    set(&p, "a", states(0, 1));
    set(&p, "b", states(0, 1));
    let mut c = DloadCollector::new(p.clone(), DloadConfig::default(), None, issues());
    run(&mut c, 0, 2);
    assert_eq!(c.loads.len(), 2);
    p.containers.lock().unwrap().retain(|x| x.id == "a");
    run(&mut c, 2, 1);
    assert_eq!(c.loads.keys().collect::<Vec<_>>(), vec!["a"]);
}

#[test]
fn cooldown_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dload.cooldown.json");
    let p = platform(&["c1"], true);
    set(&p, "c1", states(0, 20));
    let mut first = DloadCollector::new(
        p.clone(),
        DloadConfig::default(),
        Some(path.clone()),
        issues(),
    );
    assert_eq!(run(&mut first, 0, 4).len(), 1);
    let mut restarted =
        DloadCollector::new(p.clone(), DloadConfig::default(), Some(path), issues());
    assert!(
        run(&mut restarted, 0, 10).is_empty(),
        "still cooling after restart"
    );
}
