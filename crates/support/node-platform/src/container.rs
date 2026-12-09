//! cgroup v1/v2 container discovery: walk the cgroup filesystem and turn
//! container cgroups into typed `Container` entities.
//!
//! Identity (container id, runtime, pod uid, QoS) comes from the cgroup path
//! via `classify_cgroup_path`; the mutable name/pod/namespace fields are
//! filled later by the runtime metadata resolver.

use std::collections::BTreeMap;
use std::path::Path;

use host_observe::resource::{ContainerContext, KubernetesContext};

use crate::PlatformError;
use crate::cgroup::{ContainerRuntime, classify_cgroup_path};

/// cgroup hierarchy version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupVersion {
    /// Legacy cgroup v1: per-controller hierarchies under
    /// `/sys/fs/cgroup/<controller>`.
    V1,
    /// Unified cgroup v2: single hierarchy under `/sys/fs/cgroup`.
    V2,
}

/// Detect the host's cgroup version: the unified hierarchy exposes a
/// `cgroup.controllers` file at its root.
pub fn detect_cgroup_version(root: &Path) -> CgroupVersion {
    if root.join("sys/fs/cgroup/cgroup.controllers").exists() {
        CgroupVersion::V2
    } else {
        CgroupVersion::V1
    }
}

/// A running container discovered from the cgroup filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    /// 12-hex container id (prefix of the full 64-hex runtime id).
    pub id: String,
    pub runtime: ContainerRuntime,
    /// cgroup path relative to the controller root (v1) or the unified root
    /// (v2); used to read `cpu.stat` / `memory.stat`.
    pub cgroup_path: String,
    pub version: CgroupVersion,
    pub pod_uid: Option<String>,
    pub qos_class: Option<String>,
    /// `container.name`; filled by the runtime metadata resolver (None when
    /// no runtime is reachable).
    pub name: Option<String>,
    /// `k8s.pod.name`; filled by the kubelet resolver.
    pub pod_name: Option<String>,
    /// `k8s.namespace.name`; filled by the kubelet resolver.
    pub namespace: Option<String>,
}

impl Container {
    /// Map onto the v1 resource contract's container/Kubernetes contexts.
    pub fn to_host_contexts(&self) -> (Option<ContainerContext>, Option<KubernetesContext>) {
        let container = ContainerContext {
            id: Some(self.id.clone()),
            name: self.name.clone(),
            runtime: Some(self.runtime.as_str().to_string()),
        };
        let kubernetes = self.pod_uid.as_ref().map(|uid| KubernetesContext {
            pod_uid: Some(uid.clone()),
            pod_name: self.pod_name.clone(),
            namespace_name: self.namespace.clone(),
            ..Default::default()
        });
        (Some(container), kubernetes)
    }
}

/// Enumerate running containers by walking the cgroup filesystem.
///
/// v2 walks the unified root; v1 walks the `cpu` controller hierarchy (the
/// per-container relative path is identical across controllers, so it is
/// reused for `cpu.stat` and `memory.stat` reads). A cgroup is a container
/// when `classify_cgroup_path` finds a container id and the cgroup holds at
/// least one process.
pub fn enumerate_containers(root: &Path) -> Result<Vec<Container>, PlatformError> {
    let version = detect_cgroup_version(root);
    let cgroup_root = root.join("sys/fs/cgroup");
    let walk_root = match version {
        CgroupVersion::V2 => cgroup_root,
        CgroupVersion::V1 => root.join("sys/fs/cgroup/cpu"),
    };
    if !walk_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut containers = Vec::new();
    walk_cgroups(&walk_root, &walk_root, version, &mut containers)?;
    Ok(containers)
}

fn walk_cgroups(
    base: &Path,
    dir: &Path,
    version: CgroupVersion,
    out: &mut Vec<Container>,
) -> Result<(), PlatformError> {
    let entries = std::fs::read_dir(dir).map_err(|source| PlatformError::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| PlatformError::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| PlatformError::Read {
            path: entry.path(),
            source,
        })?;
        // Skip symlinks (device nodes etc.) to avoid cycles.
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let sub = entry.path();
        if let Some(container) = classify_dir(base, &sub, version) {
            out.push(container);
        }
        walk_cgroups(base, &sub, version, out)?;
    }
    Ok(())
}

/// Classify one cgroup directory, if it is a running container.
fn classify_dir(base: &Path, dir: &Path, version: CgroupVersion) -> Option<Container> {
    // A running container has at least one process in its cgroup.
    let procs = std::fs::read_to_string(dir.join("cgroup.procs")).ok()?;
    if procs.trim().is_empty() {
        return None;
    }
    let rel = dir.strip_prefix(base).ok()?;
    let path = format!("/{}", rel.to_string_lossy());
    let ctx = classify_cgroup_path(&path);
    let id = ctx.container_id?;
    let runtime = ctx.runtime?;
    Some(Container {
        id,
        runtime,
        cgroup_path: rel.to_string_lossy().to_string(),
        version,
        pod_uid: ctx.pod_uid,
        qos_class: ctx.qos_class,
        name: None,
        pod_name: None,
        namespace: None,
    })
}

/// Size cap for cgroup stat files (`cpu.stat`, `memory.stat`, ...).
const CGROUP_FILE_CAP: usize = 64 * 1024;

/// Relative path of a cgroup stat file under the platform root. v1 reads from
/// a per-controller hierarchy (`/sys/fs/cgroup/<controller>/<path>/<file>`);
/// v2 reads from the unified hierarchy (`/sys/fs/cgroup/<path>/<file>`).
fn cgroup_file_rel(path: &str, version: CgroupVersion, controller: &str, file: &str) -> String {
    match version {
        CgroupVersion::V2 => format!("sys/fs/cgroup/{path}/{file}"),
        CgroupVersion::V1 => format!("sys/fs/cgroup/{controller}/{path}/{file}"),
    }
}

/// Read `cpu.stat` for a container cgroup as a key/value map.
pub fn cgroup_cpu_stat(
    root: &Path,
    path: &str,
    version: CgroupVersion,
) -> Result<BTreeMap<String, i64>, PlatformError> {
    let rel = cgroup_file_rel(path, version, "cpu", "cpu.stat");
    let content = crate::procfs::read_procfs_file_capped(root, &rel, CGROUP_FILE_CAP)?;
    Ok(
        crate::memory::parse_kv(&root.join(&rel).display().to_string(), &content)?
            .into_iter()
            .collect(),
    )
}

/// Total CPU usage of a container cgroup in nanoseconds. v2 reads
/// `cpu.stat`'s `usage_usec` (microseconds) and converts; v1 reads
/// `cpuacct.usage` which is already nanoseconds.
pub fn cgroup_cpu_usage_ns(
    root: &Path,
    path: &str,
    version: CgroupVersion,
) -> Result<i64, PlatformError> {
    match version {
        CgroupVersion::V2 => {
            let stat = cgroup_cpu_stat(root, path, version)?;
            let usage_usec =
                stat.get("usage_usec")
                    .copied()
                    .ok_or_else(|| PlatformError::Malformed {
                        path: root.join(cgroup_file_rel(path, version, "cpu", "cpu.stat")),
                        detail: "missing usage_usec".into(),
                    })?;
            Ok(usage_usec * 1000)
        }
        CgroupVersion::V1 => {
            let rel = cgroup_file_rel(path, version, "cpu", "cpuacct.usage");
            let content = crate::procfs::read_procfs_file_capped(root, &rel, CGROUP_FILE_CAP)?;
            let value = content.trim();
            value.parse::<i64>().map_err(|_| PlatformError::Malformed {
                path: root.join(&rel),
                detail: format!("non-numeric cpuacct.usage `{value}`"),
            })
        }
    }
}

/// Read `memory.stat` for a container cgroup as a key/value map.
pub fn cgroup_memory_stat(
    root: &Path,
    path: &str,
    version: CgroupVersion,
) -> Result<BTreeMap<String, i64>, PlatformError> {
    let rel = cgroup_file_rel(path, version, "memory", "memory.stat");
    let content = crate::procfs::read_procfs_file_capped(root, &rel, CGROUP_FILE_CAP)?;
    Ok(
        crate::memory::parse_kv(&root.join(&rel).display().to_string(), &content)?
            .into_iter()
            .collect(),
    )
}

/// Read `memory.events` for a container cgroup as a key/value map.
pub fn cgroup_memory_events(
    root: &Path,
    path: &str,
    version: CgroupVersion,
) -> Result<BTreeMap<String, i64>, PlatformError> {
    let rel = cgroup_file_rel(path, version, "memory", "memory.events");
    let content = crate::procfs::read_procfs_file_capped(root, &rel, CGROUP_FILE_CAP)?;
    Ok(
        crate::memory::parse_kv(&root.join(&rel).display().to_string(), &content)?
            .into_iter()
            .collect(),
    )
}

/// Current usage and limit of a container memory cgroup, in bytes.
/// `max` is `None` when unlimited (v2 `max`, v1 huge `limit_in_bytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupMemoryUsage {
    pub current: u64,
    pub max: Option<u64>,
}

/// Read the current/limit memory usage of a container cgroup. v2 reads
/// `memory.current` + `memory.max`; v1 reads `memory.usage_in_bytes` +
/// `memory.limit_in_bytes`.
pub fn cgroup_memory_usage(
    root: &Path,
    path: &str,
    version: CgroupVersion,
) -> Result<CgroupMemoryUsage, PlatformError> {
    let (current_file, max_file) = match version {
        CgroupVersion::V2 => ("memory.current", "memory.max"),
        CgroupVersion::V1 => ("memory.usage_in_bytes", "memory.limit_in_bytes"),
    };
    let parse_u64 = |file: &str| -> Result<u64, PlatformError> {
        let rel = cgroup_file_rel(path, version, "memory", file);
        let content = crate::procfs::read_procfs_file_capped(root, &rel, CGROUP_FILE_CAP)?;
        let value = content.trim();
        value.parse::<u64>().map_err(|_| PlatformError::Malformed {
            path: root.join(&rel),
            detail: format!("non-numeric {file} `{value}`"),
        })
    };
    let current = parse_u64(current_file)?;
    let max = match parse_u64(max_file) {
        // v1 "unlimited" is PAGE_COUNTER_MAX (a near-2^63 page-aligned
        // sentinel); any limit beyond half the address space is unlimited.
        Ok(v) if v >= (1 << 62) => None,
        Ok(v) => Some(v),
        // v2 writes the literal `max`.
        Err(_) if max_file == "memory.max" => {
            let rel = cgroup_file_rel(path, version, "memory", max_file);
            let content = crate::procfs::read_procfs_file_capped(root, &rel, CGROUP_FILE_CAP)?;
            if content.trim() == "max" {
                None
            } else {
                return Err(PlatformError::Malformed {
                    path: root.join(&rel),
                    detail: format!("non-numeric memory.max `{}`", content.trim()),
                });
            }
        }
        Err(e) => return Err(e),
    };
    Ok(CgroupMemoryUsage { current, max })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Build a cgroup v2 fixture: a kubepods pod slice with one crio
    /// container and one bare docker container under system.slice.
    fn v2_fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&root).expect("cgroup root");
        std::fs::write(root.join("cgroup.controllers"), "cpu memory\n").expect("controllers");
        let crio = root.join("kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234567890abcdef1234567890abcdef.slice/crio-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd.scope");
        std::fs::create_dir_all(&crio).expect("crio scope");
        std::fs::write(crio.join("cgroup.procs"), "42\n").expect("crio procs");
        let docker = root.join("system.slice/docker-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope");
        std::fs::create_dir_all(&docker).expect("docker scope");
        std::fs::write(docker.join("cgroup.procs"), "7\n").expect("docker procs");
        (dir, root)
    }

    #[test]
    fn detects_v2_via_controllers_file() {
        let (dir, _root) = v2_fixture();
        assert_eq!(detect_cgroup_version(dir.path()), CgroupVersion::V2);
    }

    #[test]
    fn enumerates_v2_containers_with_identity() {
        let (dir, _root) = v2_fixture();
        let mut containers = enumerate_containers(dir.path()).expect("enumerate");
        containers.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(containers.len(), 2);

        let crio = &containers[0];
        assert_eq!(crio.id, "0123456789ab");
        assert_eq!(crio.runtime, ContainerRuntime::Crio);
        assert_eq!(
            crio.pod_uid.as_deref(),
            Some("1234567890abcdef1234567890abcdef")
        );
        assert_eq!(crio.qos_class.as_deref(), Some("burstable"));

        let docker = &containers[1];
        assert_eq!(docker.id, "aaaaaaaaaaaa");
        assert_eq!(docker.runtime, ContainerRuntime::Docker);
        assert!(docker.pod_uid.is_none());
    }

    #[test]
    fn skips_empty_cgroups() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&root).expect("cgroup root");
        std::fs::write(root.join("cgroup.controllers"), "cpu\n").expect("controllers");
        let stopped = root.join("system.slice/docker-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.scope");
        std::fs::create_dir_all(&stopped).expect("stopped scope");
        std::fs::write(stopped.join("cgroup.procs"), "").expect("empty procs");
        assert!(
            enumerate_containers(dir.path())
                .expect("enumerate")
                .is_empty()
        );
    }

    #[test]
    fn v1_fixture_enumerates_from_cpu_controller() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("sys/fs/cgroup");
        // v1 cgroupfs driver: bare 64-hex id under each controller hierarchy.
        let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cpu = root.join(format!("cpu/docker/{id}"));
        let mem = root.join(format!("memory/docker/{id}"));
        std::fs::create_dir_all(&cpu).expect("cpu cgroup");
        std::fs::create_dir_all(&mem).expect("memory cgroup");
        std::fs::write(cpu.join("cgroup.procs"), "11\n").expect("cpu procs");
        std::fs::write(mem.join("cgroup.procs"), "11\n").expect("mem procs");

        let mut containers = enumerate_containers(dir.path()).expect("enumerate");
        assert_eq!(containers.len(), 1);
        let container = containers.pop().expect("one container");
        assert_eq!(container.id, "0123456789ab");
        assert_eq!(container.version, CgroupVersion::V1);
        assert_eq!(container.cgroup_path, format!("docker/{id}"));
    }

    #[test]
    fn missing_cgroup_root_yields_no_containers() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            enumerate_containers(dir.path())
                .expect("enumerate")
                .is_empty()
        );
    }

    #[test]
    fn reads_v2_cgroup_stats() {
        let dir = tempfile::tempdir().expect("tempdir");
        let scope = dir.path().join(
            "sys/fs/cgroup/system.slice/docker-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
        );
        std::fs::create_dir_all(&scope).expect("cgroup");
        std::fs::write(
            scope.join("cpu.stat"),
            "usage_usec 1500\nuser_usec 1000\nnr_throttled 3\nthrottled_usec 2000\n",
        )
        .expect("cpu.stat");
        std::fs::write(scope.join("memory.stat"), "anon 4096\nfile 8192\n").expect("memory.stat");

        let path = "system.slice/docker-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope";
        let cpu = cgroup_cpu_stat(dir.path(), path, CgroupVersion::V2).expect("cpu");
        assert_eq!(cpu.get("usage_usec"), Some(&1500));
        // v2 usage_usec (microseconds) -> nanoseconds.
        assert_eq!(
            cgroup_cpu_usage_ns(dir.path(), path, CgroupVersion::V2).expect("usage"),
            1_500_000
        );
        let mem = cgroup_memory_stat(dir.path(), path, CgroupVersion::V2).expect("mem");
        assert_eq!(mem.get("anon"), Some(&4096));
        assert_eq!(mem.get("file"), Some(&8192));
    }

    #[test]
    fn reads_v1_cgroup_stats() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cpu = dir.path().join(format!("sys/fs/cgroup/cpu/docker/{id}"));
        let mem = dir.path().join(format!("sys/fs/cgroup/memory/docker/{id}"));
        std::fs::create_dir_all(&cpu).expect("cpu cgroup");
        std::fs::create_dir_all(&mem).expect("memory cgroup");
        std::fs::write(
            cpu.join("cpu.stat"),
            "nr_throttled 5\nthrottled_time 7000\n",
        )
        .expect("cpu.stat");
        std::fs::write(cpu.join("cpuacct.usage"), "123456789\n").expect("cpuacct.usage");
        std::fs::write(mem.join("memory.stat"), "anon 2048\n").expect("memory.stat");

        let path = format!("docker/{id}");
        let cpu_stat = cgroup_cpu_stat(dir.path(), &path, CgroupVersion::V1).expect("cpu");
        assert_eq!(cpu_stat.get("nr_throttled"), Some(&5));
        // v1 cpuacct.usage is already nanoseconds; no conversion.
        assert_eq!(
            cgroup_cpu_usage_ns(dir.path(), &path, CgroupVersion::V1).expect("usage"),
            123_456_789
        );
        let mem_stat = cgroup_memory_stat(dir.path(), &path, CgroupVersion::V1).expect("mem");
        assert_eq!(mem_stat.get("anon"), Some(&2048));
    }

    #[test]
    fn reads_v2_memory_usage_with_max_and_literal_max() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = "system.slice/docker-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.scope";
        let scope = dir.path().join(format!("sys/fs/cgroup/{path}"));
        std::fs::create_dir_all(&scope).expect("cgroup");
        std::fs::write(scope.join("memory.current"), "52428800\n").expect("current");
        std::fs::write(scope.join("memory.max"), "104857600\n").expect("max");

        let usage = cgroup_memory_usage(dir.path(), path, CgroupVersion::V2).expect("usage");
        assert_eq!(usage.current, 52_428_800);
        assert_eq!(usage.max, Some(104_857_600));

        // Literal `max` means unlimited.
        std::fs::write(scope.join("memory.max"), "max\n").expect("max literal");
        let usage = cgroup_memory_usage(dir.path(), path, CgroupVersion::V2).expect("usage");
        assert_eq!(usage.max, None);
    }

    #[test]
    fn reads_v1_memory_usage_and_detects_unlimited_sentinel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = "docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mem = dir.path().join(format!("sys/fs/cgroup/memory/{path}"));
        std::fs::create_dir_all(&mem).expect("memory cgroup");
        std::fs::write(mem.join("memory.usage_in_bytes"), "1048576\n").expect("usage");
        std::fs::write(mem.join("memory.limit_in_bytes"), "2097152\n").expect("limit");

        let usage = cgroup_memory_usage(dir.path(), path, CgroupVersion::V1).expect("usage");
        assert_eq!(usage.current, 1_048_576);
        assert_eq!(usage.max, Some(2_097_152));

        // v1 "unlimited" is a near-u64::MAX page-aligned value.
        std::fs::write(mem.join("memory.limit_in_bytes"), "9223372036854771712\n").expect("huge");
        let usage = cgroup_memory_usage(dir.path(), path, CgroupVersion::V1).expect("usage");
        assert_eq!(usage.max, None);
    }
}
