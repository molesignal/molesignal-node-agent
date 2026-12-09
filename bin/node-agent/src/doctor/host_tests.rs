use std::path::Path;

use super::*;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn run(f: impl FnOnce(&mut Vec<Check>)) -> Check {
    let mut checks = Vec::new();
    f(&mut checks);
    assert_eq!(checks.len(), 1);
    checks.remove(0)
}

const MOUNTINFO_OK: &str = "\
22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw
23 1 0:22 / /sys rw,nosuid shared:6 - sysfs sysfs rw
24 23 0:23 / /sys/kernel/tracing rw shared:7 - tracefs tracefs rw
25 23 0:24 / /sys/fs/cgroup rw shared:8 - cgroup2 cgroup2 rw
";

#[test]
fn kernel_baseline() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "proc/sys/kernel/osrelease",
        "6.12.0-124.45.1.el10_1.x86_64\n",
    );
    assert_eq!(run(|c| kernel(dir.path(), c)).status, Status::Pass);
    write(
        dir.path(),
        "proc/sys/kernel/osrelease",
        "4.18.0-553.el8.x86_64\n",
    );
    assert_eq!(
        run(|c| kernel(dir.path(), c)).status,
        Status::Pass,
        "baseline itself"
    );
    write(
        dir.path(),
        "proc/sys/kernel/osrelease",
        "3.10.0-1160.el7.x86_64\n",
    );
    let old = run(|c| kernel(dir.path(), c));
    assert_eq!(old.status, Status::Warn);
    assert!(
        old.detail.contains("below the supported baseline 4.18"),
        "{}",
        old.detail
    );
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(run(|c| kernel(empty.path(), c)).status, Status::Fail);
}

#[test]
fn privileges_from_capeff() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "proc/self/status",
        "Name:\tagent\nCapEff:\t000001ffffffffff\n",
    );
    assert_eq!(run(|c| privileges(dir.path(), c)).status, Status::Pass);
    // CAP_BPF + CAP_PERFMON without CAP_SYS_ADMIN is enough.
    let bpf_perfmon = (1u64 << 39) | (1u64 << 38);
    write(
        dir.path(),
        "proc/self/status",
        &format!("CapEff:\t{bpf_perfmon:016x}\n"),
    );
    assert_eq!(run(|c| privileges(dir.path(), c)).status, Status::Pass);
    write(
        dir.path(),
        "proc/self/status",
        "CapEff:\t0000000000000000\n",
    );
    let unprivileged = run(|c| privileges(dir.path(), c));
    assert_eq!(unprivileged.status, Status::Warn);
    assert!(
        unprivileged
            .detail
            .contains("BPF collectors will be degraded")
    );
}

#[test]
fn btf_and_ksym() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(run(|c| btf(dir.path(), c)).status, Status::Warn);
    write(dir.path(), "sys/kernel/btf/vmlinux", &"x".repeat(4096));
    assert_eq!(run(|c| btf(dir.path(), c)).status, Status::Pass);

    write(
        dir.path(),
        "proc/kallsyms",
        "0000000000000000 T _stext\n0000000000000000 T do_one_initcall\n",
    );
    let hidden = run(|c| ksym(dir.path(), c));
    assert_eq!(hidden.status, Status::Warn);
    assert!(hidden.detail.contains("kptr_restrict"));
    write(dir.path(), "proc/kallsyms", "ffffffff81000000 T _stext\n");
    assert_eq!(run(|c| ksym(dir.path(), c)).status, Status::Pass);
}

#[test]
fn mount_checks() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        run(|c| mount_points(dir.path(), c)).status,
        Status::Fail,
        "no procfs"
    );
    write(dir.path(), "proc/self/mountinfo", MOUNTINFO_OK);
    let ok = run(|c| mount_points(dir.path(), c));
    assert_eq!(ok.status, Status::Pass, "{}", ok.detail);
    assert!(ok.detail.contains("/sys/kernel/tracing") && ok.detail.contains("cgroup2"));
    write(
        dir.path(),
        "proc/self/mountinfo",
        "22 1 0:21 / /proc rw shared:5 - proc proc rw\n",
    );
    let bare = run(|c| mount_points(dir.path(), c));
    assert_eq!(bare.status, Status::Warn);
    assert!(bare.detail.contains("tracefs not mounted"));
    assert!(bare.detail.contains("no cgroup filesystem"));
}

#[test]
fn cgroup_v2_controllers_and_containers() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "sys/fs/cgroup/cgroup.controllers",
        "cpuset cpu io memory pids\n",
    );
    let id = "0123456789abcdef".repeat(4);
    write(
        dir.path(),
        &format!("sys/fs/cgroup/system.slice/docker-{id}.scope/cgroup.procs"),
        "4242\n",
    );
    let mut checks = Vec::new();
    let facts = cgroup(dir.path(), &mut checks);
    assert_eq!(checks[0].status, Status::Pass, "{}", checks[0].detail);
    assert!(checks[0].detail.contains("1 running container"));
    assert_eq!(facts.containers, 1);
    assert_eq!(facts.kubernetes, 0);

    write(
        dir.path(),
        "sys/fs/cgroup/cgroup.controllers",
        "cpuset pids\n",
    );
    let mut checks = Vec::new();
    cgroup(dir.path(), &mut checks);
    assert_eq!(checks[0].status, Status::Warn);
    assert!(
        checks[0].detail.contains("cpu, memory, io"),
        "{}",
        checks[0].detail
    );
}

#[test]
fn runtime_reachability() {
    let dir = tempfile::tempdir().unwrap();
    let none = CgroupFacts {
        containers: 0,
        kubernetes: 0,
    };
    assert_eq!(
        run(|c| runtime(dir.path(), &none, None, c)).status,
        Status::Pass
    );

    let docker_only = CgroupFacts {
        containers: 2,
        kubernetes: 0,
    };
    let blind = run(|c| runtime(dir.path(), &docker_only, None, c));
    assert_eq!(blind.status, Status::Warn);
    assert!(blind.detail.contains("container names will be missing"));

    // A listening docker.sock makes the metadata source reachable.
    std::fs::create_dir_all(dir.path().join("var/run")).unwrap();
    let _listener =
        std::os::unix::net::UnixListener::bind(dir.path().join("var/run/docker.sock")).unwrap();
    let ok = run(|c| runtime(dir.path(), &docker_only, None, c));
    assert_eq!(ok.status, Status::Pass, "{}", ok.detail);

    let pods = CgroupFacts {
        containers: 3,
        kubernetes: 3,
    };
    let no_kubelet = run(|c| runtime(dir.path(), &pods, None, c));
    assert_eq!(no_kubelet.status, Status::Warn);
    assert!(no_kubelet.detail.contains("kubelet"));
}

#[test]
fn kernel_version_parsing() {
    assert_eq!(kernel_version("6.12.0-124.el10"), Some((6, 12)));
    assert_eq!(kernel_version("5.15.0-91-generic"), Some((5, 15)));
    assert_eq!(kernel_version("garbage"), None);
}
