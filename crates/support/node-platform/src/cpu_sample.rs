//! Container CPU sampling for the cpuidle AutoTracing rule: CPU usage,
//! quota/period and the resulting bound core count.
//!
//! Usage is microseconds of CPU time (user / system / total); capacity is
//! the cores the container may use: `min(effective cpuset, quota/period)`,
//! the host's online CPUs when the cpuset is unreadable, unbounded quota
//! (`max`, `-1`) meaning the cpuset alone.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::{CgroupVersion, Container, PlatformError};

/// Kernel `USER_HZ` (cgroup v1 `cpuacct.stat` ticks).
const USER_HZ: u64 = 100;

/// One CPU sample of a container cgroup.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ContainerCpuSample {
    pub user_us: u64,
    pub system_us: u64,
    pub total_us: u64,
    /// Cores available to the container.
    pub capacity_cores: f64,
}

fn read(path: &Path) -> Result<String, PlatformError> {
    std::fs::read_to_string(path).map_err(|source| PlatformError::Read {
        path: path.to_path_buf(),
        source,
    })
}

fn malformed(path: &Path, detail: String) -> PlatformError {
    PlatformError::Malformed {
        path: path.to_path_buf(),
        detail,
    }
}

fn kv(path: &Path) -> Result<Vec<(String, u64)>, PlatformError> {
    Ok(read(path)?
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(char::is_whitespace)?;
            Some((k.to_string(), v.trim().parse().ok()?))
        })
        .collect())
}

fn kv_get(pairs: &[(String, u64)], key: &str, path: &Path) -> Result<u64, PlatformError> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| *v)
        .ok_or_else(|| malformed(path, format!("missing {key}")))
}

/// Number of CPUs in a cpuset list (`0-3,8,10-11`).
pub fn cpu_list_count(list: &str) -> Option<u64> {
    let mut count = 0;
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b): (u64, u64) = (a.parse().ok()?, b.parse().ok()?);
                count += b.checked_sub(a)? + 1;
            }
            None => {
                part.parse::<u64>().ok()?;
                count += 1;
            }
        }
    }
    Some(count)
}

/// Cores a container may use: `quota` `None` is unbounded.
pub fn bound_cores(
    quota: Option<u64>,
    period: u64,
    effective: u64,
    host: u64,
) -> Result<f64, String> {
    let effective = if effective == 0 { host } else { effective };
    if effective == 0 {
        return Err("effective cpu count is zero".into());
    }
    match quota {
        None => Ok(effective as f64),
        Some(0) => Err("cpu quota is zero".into()),
        Some(_) if period == 0 => Err("cpu period is zero".into()),
        Some(q) => Ok((effective as f64).min(q as f64 / period as f64)),
    }
}

fn dir(root: &Path, c: &Container, controller: &str) -> PathBuf {
    match c.version {
        CgroupVersion::V2 => root.join("sys/fs/cgroup").join(&c.cgroup_path),
        CgroupVersion::V1 => root
            .join("sys/fs/cgroup")
            .join(controller)
            .join(&c.cgroup_path),
    }
}

/// Effective CPUs of the container's cpuset (0: unreadable).
fn effective_cpus(root: &Path, c: &Container) -> u64 {
    let candidates = match c.version {
        CgroupVersion::V2 => vec![dir(root, c, "").join("cpuset.cpus.effective")],
        CgroupVersion::V1 => {
            let d = dir(root, c, "cpuset");
            vec![d.join("cpuset.effective_cpus"), d.join("cpuset.cpus")]
        }
    };
    candidates
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .find_map(|s| cpu_list_count(&s).filter(|n| *n > 0))
        .unwrap_or(0)
}

/// Sample a container's CPU usage and capacity.
pub fn container_cpu_sample(
    root: &Path,
    c: &Container,
    host_cpus: u64,
) -> Result<ContainerCpuSample, PlatformError> {
    let cpu = dir(root, c, "cpu");
    let (user_us, system_us, total_us, quota, period) = match c.version {
        CgroupVersion::V2 => {
            let stat_path = cpu.join("cpu.stat");
            let stat = kv(&stat_path)?;
            let max_path = cpu.join("cpu.max");
            let max = read(&max_path).unwrap_or_else(|_| "max 100000".into());
            let mut fields = max.split_whitespace();
            let quota = match fields.next() {
                Some("max") | None => None,
                Some(q) => Some(
                    q.parse()
                        .map_err(|_| malformed(&max_path, format!("bad quota {q:?}")))?,
                ),
            };
            let period = fields
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or(100_000);
            (
                kv_get(&stat, "user_usec", &stat_path)?,
                kv_get(&stat, "system_usec", &stat_path)?,
                kv_get(&stat, "usage_usec", &stat_path)?,
                quota,
                period,
            )
        }
        CgroupVersion::V1 => {
            let stat_path = cpu.join("cpuacct.stat");
            let stat = kv(&stat_path)?;
            let usage_path = cpu.join("cpuacct.usage");
            let usage: u64 = read(&usage_path)?
                .trim()
                .parse()
                .map_err(|_| malformed(&usage_path, "non-numeric cpuacct.usage".into()))?;
            let quota_raw: i64 = read(&cpu.join("cpu.cfs_quota_us"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(-1);
            let period = read(&cpu.join("cpu.cfs_period_us"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(100_000);
            (
                kv_get(&stat, "user", &stat_path)? * 1_000_000 / USER_HZ,
                kv_get(&stat, "system", &stat_path)? * 1_000_000 / USER_HZ,
                usage / 1000,
                (quota_raw >= 0).then_some(quota_raw as u64),
                period,
            )
        }
    };
    let capacity_cores = bound_cores(quota, period, effective_cpus(root, c), host_cpus)
        .map_err(|e| malformed(&cpu, e))?;
    Ok(ContainerCpuSample {
        user_us,
        system_us,
        total_us,
        capacity_cores,
    })
}

/// Inode of the container's cpu cgroup directory: the kernfs node id the
/// BPF samplers compare against (`task->cgroups->subsys[cpu]->cgroup->kn->id`).
pub fn container_cgroup_ino(root: &Path, c: &Container) -> Result<u64, PlatformError> {
    let d = dir(root, c, "cpu");
    std::fs::metadata(&d)
        .map(|m| m.ino())
        .map_err(|source| PlatformError::Read { path: d, source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ContainerRuntime;

    fn container(version: CgroupVersion) -> Container {
        Container {
            id: "abcdef012345".into(),
            runtime: ContainerRuntime::Docker,
            cgroup_path: "system.slice/docker-abc.scope".into(),
            version,
            pod_uid: None,
            qos_class: None,
            name: None,
            pod_name: None,
            namespace: None,
        }
    }

    fn write(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    #[test]
    fn cpu_lists_and_bounds() {
        assert_eq!(cpu_list_count("0-3,8,10-11\n"), Some(7));
        assert_eq!(cpu_list_count(""), Some(0));
        assert_eq!(cpu_list_count("3-1"), None);
        assert_eq!(bound_cores(None, 100_000, 4, 16), Ok(4.0));
        assert_eq!(bound_cores(Some(150_000), 100_000, 4, 16), Ok(1.5));
        assert_eq!(
            bound_cores(Some(150_000), 100_000, 0, 1),
            Ok(1.0),
            "host fallback"
        );
        assert!(bound_cores(Some(0), 100_000, 4, 16).is_err());
        assert!(bound_cores(Some(1), 0, 4, 16).is_err());
    }

    #[test]
    fn v2_sample_reads_usage_quota_and_cpuset() {
        let root = tempfile::tempdir().unwrap();
        let d = "sys/fs/cgroup/system.slice/docker-abc.scope";
        write(
            root.path(),
            &format!("{d}/cpu.stat"),
            "usage_usec 9000\nuser_usec 6000\nsystem_usec 3000\nnr_periods 0\n",
        );
        write(root.path(), &format!("{d}/cpu.max"), "200000 100000\n");
        write(root.path(), &format!("{d}/cpuset.cpus.effective"), "0-7\n");
        let s = container_cpu_sample(root.path(), &container(CgroupVersion::V2), 16).unwrap();
        assert_eq!((s.user_us, s.system_us, s.total_us), (6000, 3000, 9000));
        assert_eq!(s.capacity_cores, 2.0);
        write(root.path(), &format!("{d}/cpu.max"), "max 100000\n");
        let s = container_cpu_sample(root.path(), &container(CgroupVersion::V2), 16).unwrap();
        assert_eq!(s.capacity_cores, 8.0, "unbounded quota: the cpuset");
        assert!(container_cgroup_ino(root.path(), &container(CgroupVersion::V2)).unwrap() > 0);
    }

    #[test]
    fn v1_sample_converts_ticks_and_nanoseconds() {
        let root = tempfile::tempdir().unwrap();
        let d = "sys/fs/cgroup/cpu/system.slice/docker-abc.scope";
        write(
            root.path(),
            &format!("{d}/cpuacct.stat"),
            "user 150\nsystem 50\n",
        );
        write(root.path(), &format!("{d}/cpuacct.usage"), "2000000000\n");
        write(root.path(), &format!("{d}/cpu.cfs_quota_us"), "-1\n");
        write(root.path(), &format!("{d}/cpu.cfs_period_us"), "100000\n");
        write(
            root.path(),
            "sys/fs/cgroup/cpuset/system.slice/docker-abc.scope/cpuset.effective_cpus",
            "0-1\n",
        );
        let s = container_cpu_sample(root.path(), &container(CgroupVersion::V1), 16).unwrap();
        assert_eq!(
            (s.user_us, s.system_us, s.total_us),
            (1_500_000, 500_000, 2_000_000)
        );
        assert_eq!(s.capacity_cores, 2.0);
    }
}
