use super::*;
use crate::cgroup::ContainerRuntime;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn task(root: &Path, pid: u32, comm: &str, state: char, stack: &str) {
    // comm with a space and a paren, like real kernel threads can have.
    write(
        root,
        &format!("proc/{pid}/stat"),
        &format!("{pid} ({comm} (x)) {state} 1 1 1 0 -1 4194560 0 0\n"),
    );
    write(root, &format!("proc/{pid}/comm"), &format!("{comm}\n"));
    write(root, &format!("proc/{pid}/stack"), stack);
}

fn container(version: CgroupVersion) -> Container {
    Container {
        id: "0123456789ab".into(),
        runtime: ContainerRuntime::Docker,
        cgroup_path: "system.slice/docker-x.scope".into(),
        version,
        pod_uid: None,
        qos_class: None,
        name: None,
        pod_name: None,
        namespace: None,
    }
}

const STACK_A: &str = "[<0>] io_schedule+0x46/0x70\n[<0>] folio_wait_bit+0x10e/0x230\n";

fn fixture(root: &Path) {
    write(
        root,
        "sys/fs/cgroup/system.slice/docker-x.scope/cgroup.threads",
        "10\n11\n12\n13\n14\n99\n",
    );
    write(
        root,
        "sys/fs/cgroup/system.slice/docker-x.scope/cgroup.procs",
        "10\n12\n13\n",
    );
    task(root, 10, "mysqld", 'D', STACK_A);
    task(root, 11, "mysqld", 'R', "");
    task(root, 12, "backup", 'D', "");
    task(root, 13, "idle", 'S', "");
    task(root, 14, "kworker", 'I', "");
    // 99 exited mid-walk: no /proc entry.
    task(
        root,
        500,
        "host-d",
        'D',
        "[<0>] nfs_wait_bit_killable+0x20/0x80\n",
    );
}

#[test]
fn counts_states_from_cgroup_threads_v2() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path());
    let states = container_task_states(dir.path(), &container(CgroupVersion::V2)).unwrap();
    assert_eq!(
        states,
        TaskStates {
            running: 1,
            uninterruptible: 2,
            sleeping: 2,
            stopped: 0
        }
    );
}

#[test]
fn v1_reads_the_cpu_hierarchy_tasks_file() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "sys/fs/cgroup/cpu/system.slice/docker-x.scope/tasks",
        "7\n8\n",
    );
    task(dir.path(), 7, "a", 'D', "");
    task(dir.path(), 8, "b", 'T', "");
    let states = container_task_states(dir.path(), &container(CgroupVersion::V1)).unwrap();
    assert_eq!((states.uninterruptible, states.stopped), (1, 1));
}

#[test]
fn container_stacks_use_the_dump_format() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path());
    let c = container(CgroupVersion::V2);
    let dump = uninterruptible_stacks(dir.path(), StackScope::Container(&c)).unwrap();
    // pid 12 is D but its stack is empty: skipped.
    assert_eq!(
        dump,
        format!(
            "\nstacktrace of D task in cgroup:\nComm: mysqld\tPid: 10\n{}\n\n",
            STACK_A.trim_end()
        )
    );
    let host = uninterruptible_stacks(dir.path(), StackScope::Host).unwrap();
    assert!(host.starts_with("\nstacktrace of D task in host:\n"));
    assert!(host.contains("Comm: mysqld\tPid: 10\n"));
    assert!(host.contains("Comm: host-d\tPid: 500\n[<0>] nfs_wait_bit_killable"));
}

#[test]
fn no_d_task_means_an_empty_dump() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "sys/fs/cgroup/system.slice/docker-x.scope/cgroup.procs",
        "13\n",
    );
    task(dir.path(), 13, "idle", 'S', "[<0>] ep_poll\n");
    let c = container(CgroupVersion::V2);
    assert_eq!(
        uninterruptible_stacks(dir.path(), StackScope::Container(&c)).unwrap(),
        ""
    );
}

#[test]
fn dumps_are_capped() {
    let dir = tempfile::tempdir().unwrap();
    let mut procs = String::new();
    let big = "[<0>] frame+0x1/0x2\n".repeat(400);
    for pid in 1000..1020 {
        procs.push_str(&format!("{pid}\n"));
        task(dir.path(), pid, "d", 'D', &big);
    }
    write(
        dir.path(),
        "sys/fs/cgroup/system.slice/docker-x.scope/cgroup.procs",
        &procs,
    );
    let c = container(CgroupVersion::V2);
    let dump = uninterruptible_stacks(dir.path(), StackScope::Container(&c)).unwrap();
    assert!(dump.len() <= STACK_DUMP_CAP + TRUNCATED.len());
    assert!(dump.ends_with(TRUNCATED));
}

#[test]
fn a_vanished_cgroup_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert!(container_task_states(dir.path(), &container(CgroupVersion::V2)).is_err());
}

/// Real cgroup v2 (Linux, root): a container-shaped cgroup with one
/// sleeping and one stopped task.
#[cfg(target_os = "linux")]
#[test]
fn real_cgroup_task_states() {
    if unsafe { libc::geteuid() } != 0 || !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        eprintln!("SKIP: needs root and cgroup v2");
        return;
    }
    let id = format!("{:016x}", 0xd10adu64 << 32 | std::process::id() as u64).repeat(4);
    let rel = format!("system.slice/docker-{id}.scope");
    let dir = Path::new("/sys/fs/cgroup").join(&rel);
    std::fs::create_dir(&dir).unwrap();
    let mut kids: Vec<_> = (0..2)
        .map(|_| {
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap()
        })
        .collect();
    for kid in &kids {
        std::fs::write(dir.join("cgroup.procs"), kid.id().to_string()).unwrap();
    }
    unsafe { libc::kill(kids[1].id() as i32, libc::SIGSTOP) };
    std::thread::sleep(std::time::Duration::from_millis(200));

    let c = Container {
        id: id[..12].into(),
        runtime: ContainerRuntime::Docker,
        cgroup_path: rel,
        version: CgroupVersion::V2,
        pod_uid: None,
        qos_class: None,
        name: None,
        pod_name: None,
        namespace: None,
    };
    let states = container_task_states(Path::new("/"), &c);
    let host = uninterruptible_stacks(Path::new("/"), StackScope::Host);
    for kid in &mut kids {
        let _ = kid.kill();
        let _ = kid.wait();
    }
    for _ in 0..50 {
        if std::fs::remove_dir(&dir).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let states = states.unwrap();
    assert_eq!(
        (states.sleeping, states.stopped, states.running),
        (1, 1, 0),
        "{states:?}"
    );
    let host = host.unwrap();
    assert!(host.is_empty() || host.starts_with("\nstacktrace of D task in host:\n"));
}
