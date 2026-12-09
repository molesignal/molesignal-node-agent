//! Host checks: kernel, privileges, BTF, kernel symbols, mounts, cgroup and
//! container runtime. Every path is resolved under `root` (production
//! `/`) so fixture trees exercise each failure mode.
//!
//! Severity: a problem that only degrades collectors (BPF probes, container
//! metadata) is a WARN naming what degrades; FAIL is reserved for problems
//! that keep the agent from collecting at all (no procfs).

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use super::{Check, Status};

/// Kernel baseline of the capability manifest (RHEL 8 / 4.18).
const MIN_KERNEL: (u32, u32) = (4, 18);
/// Capability bits (`include/uapi/linux/capability.h`).
const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

fn read(root: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(root.join(rel)).ok()
}

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

/// `major.minor` of a kernel release string (`6.12.0-124.el10_1.x86_64`).
fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

pub(super) fn kernel(root: &Path, checks: &mut Vec<Check>) {
    let Some(release) = read(root, "proc/sys/kernel/osrelease") else {
        checks.push(check(
            "kernel",
            Status::Fail,
            "cannot read /proc/sys/kernel/osrelease (procfs not mounted?)",
        ));
        return;
    };
    let release = release.trim().to_string();
    match kernel_version(&release) {
        Some(v) if v >= MIN_KERNEL => {
            checks.push(check("kernel", Status::Pass, release.to_string()));
        }
        Some(_) => checks.push(check(
            "kernel",
            Status::Warn,
            format!(
                "{release} is below the supported baseline {}.{}: BPF collectors are expected to fail",
                MIN_KERNEL.0, MIN_KERNEL.1
            ),
        )),
        None => checks.push(check(
            "kernel",
            Status::Warn,
            format!("unrecognised kernel release {release:?}"),
        )),
    }
}

/// Effective capability set from `/proc/self/status` (`CapEff:` hex).
fn effective_caps(root: &Path) -> Option<u64> {
    let status = read(root, "proc/self/status")?;
    let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
}

pub(super) fn privileges(root: &Path, checks: &mut Vec<Check>) {
    let Some(caps) = effective_caps(root) else {
        checks.push(check(
            "privileges",
            Status::Warn,
            "cannot read CapEff from /proc/self/status",
        ));
        return;
    };
    let has = |bit: u32| caps & (1u64 << bit) != 0;
    if has(CAP_SYS_ADMIN) || (has(CAP_BPF) && has(CAP_PERFMON)) {
        checks.push(check(
            "privileges",
            Status::Pass,
            format!("BPF-capable (CapEff {caps:#x})"),
        ));
    } else {
        checks.push(check(
            "privileges",
            Status::Warn,
            format!(
                "missing CAP_SYS_ADMIN (or CAP_BPF+CAP_PERFMON on 5.8+), CapEff {caps:#x}: \
                 BPF collectors will be degraded, procfs collectors still run"
            ),
        ));
    }
}

pub(super) fn btf(root: &Path, checks: &mut Vec<Check>) {
    match std::fs::metadata(root.join("sys/kernel/btf/vmlinux")) {
        Ok(meta) if meta.len() > 0 => checks.push(check(
            "btf",
            Status::Pass,
            format!("/sys/kernel/btf/vmlinux ({} KiB)", meta.len() / 1024),
        )),
        _ => checks.push(check(
            "btf",
            Status::Warn,
            "kernel BTF (/sys/kernel/btf/vmlinux) missing: CO-RE BPF collectors \
             (oom, dropwatch, tcp_retransmit, ...) will be degraded; needs CONFIG_DEBUG_INFO_BTF",
        )),
    }
}

/// Kernel symbol visibility (stack symbolization for hungtask/softlockup/
/// softirq_tracing/dropwatch).
pub(super) fn ksym(root: &Path, checks: &mut Vec<Check>) {
    let Some(kallsyms) = read(root, "proc/kallsyms") else {
        checks.push(check(
            "ksym",
            Status::Warn,
            "/proc/kallsyms unreadable: kernel stacks stay unsymbolized",
        ));
        return;
    };
    let visible = kallsyms.lines().take(64).any(|l| {
        l.split_whitespace()
            .next()
            .is_some_and(|a| !a.trim_start_matches('0').is_empty())
    });
    if visible {
        checks.push(check(
            "ksym",
            Status::Pass,
            "kernel symbol addresses visible",
        ));
    } else {
        checks.push(check(
            "ksym",
            Status::Warn,
            "/proc/kallsyms addresses are zeroed (kernel.kptr_restrict): kernel stacks stay unsymbolized",
        ));
    }
}

/// `(mount point, fs type)` pairs from mountinfo.
fn mounts(content: &str) -> Vec<(String, String)> {
    content
        .lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let mount_point = left.split_whitespace().nth(4)?;
            let fs_type = right.split_whitespace().next()?;
            Some((mount_point.to_string(), fs_type.to_string()))
        })
        .collect()
}

pub(super) fn mount_points(root: &Path, checks: &mut Vec<Check>) {
    let Some(info) = read(root, "proc/self/mountinfo") else {
        checks.push(check(
            "mounts",
            Status::Fail,
            "cannot read /proc/self/mountinfo: procfs is required for every collector",
        ));
        return;
    };
    let mounts = mounts(&info);
    let has = |point: &str, fs: &str| mounts.iter().any(|(p, f)| p == point && f == fs);
    let mut problems = Vec::new();
    let tracefs = if has("/sys/kernel/tracing", "tracefs") {
        Some("/sys/kernel/tracing")
    } else if has("/sys/kernel/debug", "debugfs") || has("/sys/kernel/debug/tracing", "tracefs") {
        Some("/sys/kernel/debug/tracing")
    } else {
        problems.push("tracefs not mounted (tracepoint attach needs it)");
        None
    };
    let cgroup = if has("/sys/fs/cgroup", "cgroup2") {
        Some("cgroup2")
    } else if mounts.iter().any(|(_, f)| f == "cgroup") {
        Some("cgroup v1")
    } else {
        problems.push("no cgroup filesystem mounted (container metrics need it)");
        None
    };
    if problems.is_empty() {
        checks.push(check(
            "mounts",
            Status::Pass,
            format!(
                "procfs, tracefs at {}, {}",
                tracefs.unwrap_or("-"),
                cgroup.unwrap_or("-")
            ),
        ));
    } else {
        checks.push(check("mounts", Status::Warn, problems.join("; ")));
    }
}

/// Discovered containers (for the runtime check).
pub(super) struct CgroupFacts {
    pub containers: usize,
    pub kubernetes: usize,
}

pub(super) fn cgroup(root: &Path, checks: &mut Vec<Check>) -> CgroupFacts {
    use node_platform::container::{CgroupVersion, detect_cgroup_version, enumerate_containers};
    let version = detect_cgroup_version(root);
    let (label, missing) = match version {
        CgroupVersion::V2 => {
            let controllers = read(root, "sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
            let present: Vec<&str> = controllers.split_whitespace().collect();
            let missing: Vec<&str> = ["cpu", "memory", "io"]
                .into_iter()
                .filter(|c| !present.contains(c))
                .collect();
            ("cgroup v2", missing)
        }
        CgroupVersion::V1 => {
            let missing: Vec<&str> = ["cpu", "cpuacct", "memory", "blkio"]
                .into_iter()
                .filter(|c| !root.join("sys/fs/cgroup").join(c).is_dir())
                .collect();
            ("cgroup v1", missing)
        }
    };
    let containers = enumerate_containers(root).unwrap_or_default();
    let facts = CgroupFacts {
        containers: containers.len(),
        kubernetes: containers.iter().filter(|c| c.pod_uid.is_some()).count(),
    };
    if missing.is_empty() {
        checks.push(check(
            "cgroup",
            Status::Pass,
            format!("{label}, {} running container(s)", facts.containers),
        ));
    } else {
        checks.push(check(
            "cgroup",
            Status::Warn,
            format!(
                "{label} without controller(s) {}: their container metrics are unavailable",
                missing.join(", ")
            ),
        ));
    }
    facts
}

/// Container runtime metadata sources (the runtime_meta resolver):
/// Docker API socket and kubelet read-only port.
pub(super) fn runtime(
    root: &Path,
    facts: &CgroupFacts,
    kubelet: Option<SocketAddr>,
    checks: &mut Vec<Check>,
) {
    let docker = std::os::unix::net::UnixStream::connect(root.join("var/run/docker.sock")).is_ok();
    let kubelet_up = kubelet.is_some_and(|addr| {
        std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
    });
    let reachable: Vec<&str> = [
        (docker, "docker API"),
        (kubelet_up, "kubelet read-only API"),
    ]
    .into_iter()
    .filter_map(|(up, name)| up.then_some(name))
    .collect();

    if facts.containers == 0 {
        checks.push(check(
            "runtime",
            Status::Pass,
            if reachable.is_empty() {
                "no containers and no runtime API (bare metal)".to_string()
            } else {
                format!("{} reachable, no running containers", reachable.join(", "))
            },
        ));
    } else if facts.kubernetes > 0 && !kubelet_up {
        checks.push(check(
            "runtime",
            Status::Warn,
            format!(
                "{} Kubernetes container(s) but the kubelet read-only port (10255) is unreachable: \
                 Pod name/namespace will be missing",
                facts.kubernetes
            ),
        ));
    } else if reachable.is_empty() {
        checks.push(check(
            "runtime",
            Status::Warn,
            format!(
                "{} container(s) but no runtime API reachable (docker.sock, kubelet :10255): \
                 container names will be missing",
                facts.containers
            ),
        ));
    } else {
        checks.push(check(
            "runtime",
            Status::Pass,
            format!(
                "{} reachable, {} container(s)",
                reachable.join(", "),
                facts.containers
            ),
        ));
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
