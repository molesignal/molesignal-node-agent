//! Kernel-side identity of a container for event attribution: its network
//! namespace (inum + cookie) and the cgroup files whose reads let the css
//! probe sync the container's cgroup subsystem-state addresses.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::PlatformError;
use crate::container::{CgroupVersion, Container};

/// A container's network namespace as kernel events report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetnsIdentity {
    /// Namespace inode number (`/proc/<pid>/ns/net`).
    pub inum: u32,
    /// `SO_NETNS_COOKIE` (Linux 5.14+); `None` on older kernels.
    pub cookie: Option<u64>,
}

/// v1 controllers whose css addresses attribution uses; the cgroup lives
/// at the same relative path in every hierarchy.
const V1_CONTROLLERS: [&str; 4] = ["cpu", "cpuacct", "memory", "blkio"];

fn cgroup_dir(root: &Path, container: &Container, controller: &str) -> PathBuf {
    match container.version {
        CgroupVersion::V2 => root.join("sys/fs/cgroup").join(&container.cgroup_path),
        CgroupVersion::V1 => root
            .join("sys/fs/cgroup")
            .join(controller)
            .join(&container.cgroup_path),
    }
}

fn read_err(path: &Path, source: std::io::Error) -> PlatformError {
    PlatformError::Read {
        path: path.to_path_buf(),
        source,
    }
}

/// First process of the container's cgroup (any member shares the
/// container's network namespace, so no runtime lookup is needed).
pub fn container_init_pid(root: &Path, container: &Container) -> Result<u32, PlatformError> {
    let path = cgroup_dir(root, container, "cpu").join("cgroup.procs");
    let procs = std::fs::read_to_string(&path).map_err(|e| read_err(&path, e))?;
    procs
        .lines()
        .find_map(|line| line.trim().parse::<u32>().ok())
        .ok_or_else(|| PlatformError::Malformed {
            path,
            detail: "no process in cgroup".into(),
        })
}

/// Network-namespace inode number of a process.
pub fn netns_inum_of_pid(root: &Path, pid: u32) -> Result<u32, PlatformError> {
    use std::os::unix::fs::MetadataExt;
    let path = root.join(format!("proc/{pid}/ns/net"));
    let meta = std::fs::metadata(&path).map_err(|e| read_err(&path, e))?;
    u32::try_from(meta.ino()).map_err(|_| PlatformError::Malformed {
        path,
        detail: format!("netns inode {} exceeds u32", meta.ino()),
    })
}

/// `SO_NETNS_COOKIE` of a process's network namespace: a short-lived thread
/// joins the namespace (`setns` only moves the calling thread, and the
/// thread exits instead of switching back) and reads the cookie from a
/// socket created there. `Ok(None)` when the kernel predates the option.
#[cfg(target_os = "linux")]
pub fn netns_cookie_of_pid(root: &Path, pid: u32) -> Result<Option<u64>, PlatformError> {
    use std::os::fd::AsRawFd;
    const SO_NETNS_COOKIE: libc::c_int = 71;

    let path = root.join(format!("proc/{pid}/ns/net"));
    let ns = std::fs::File::open(&path).map_err(|e| read_err(&path, e))?;
    let worker_path = path.clone();
    let joined = std::thread::Builder::new()
        .name("netns-cookie".into())
        .spawn(move || -> Result<Option<u64>, PlatformError> {
            let io_err = |op: &str| PlatformError::Read {
                path: worker_path.clone(),
                source: std::io::Error::other(format!("{op}: {}", std::io::Error::last_os_error())),
            };
            if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(io_err("setns"));
            }
            let fd =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            if fd < 0 {
                return Err(io_err("socket"));
            }
            let mut cookie: u64 = 0;
            let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    SO_NETNS_COOKIE,
                    &mut cookie as *mut u64 as *mut libc::c_void,
                    &mut len,
                )
            };
            let errno = std::io::Error::last_os_error().raw_os_error();
            unsafe { libc::close(fd) };
            if rc != 0 {
                if errno == Some(libc::ENOPROTOOPT) {
                    return Ok(None);
                }
                return Err(io_err("getsockopt(SO_NETNS_COOKIE)"));
            }
            Ok(Some(cookie))
        })
        .map_err(|e| read_err(&path, e))?
        .join();
    joined.unwrap_or_else(|_| {
        Err(PlatformError::Malformed {
            path,
            detail: "netns cookie worker panicked".into(),
        })
    })
}

/// Network namespace of a container (inum required, cookie best-effort).
#[cfg(target_os = "linux")]
pub fn container_netns(root: &Path, container: &Container) -> Result<NetnsIdentity, PlatformError> {
    let pid = container_init_pid(root, container)?;
    let inum = netns_inum_of_pid(root, pid)?;
    let cookie = netns_cookie_of_pid(root, pid).ok().flatten();
    Ok(NetnsIdentity { inum, cookie })
}

/// Files whose read reports the container's css set to the css probe:
/// `memory.current` (v2, handled by `memory_current_read`) or
/// `cgroup.clone_children` in each attributed v1 hierarchy (handled by
/// `cgroup_clone_children_read`). v1 hierarchies mounted together (e.g.
/// `cpu,cpuacct`) are read once.
pub fn css_sync_files(root: &Path, container: &Container) -> Vec<PathBuf> {
    match container.version {
        CgroupVersion::V2 => vec![cgroup_dir(root, container, "").join("memory.current")],
        CgroupVersion::V1 => {
            let mut seen = BTreeSet::new();
            V1_CONTROLLERS
                .iter()
                .map(|c| cgroup_dir(root, container, c).join("cgroup.clone_children"))
                .filter(|p| {
                    let real = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                    p.exists() && seen.insert(real)
                })
                .collect()
        }
    }
}

/// Read every css sync file of a container; returns how many were read.
pub fn trigger_css_sync(root: &Path, container: &Container) -> Result<usize, PlatformError> {
    let files = css_sync_files(root, container);
    let mut read = 0;
    let mut last_err = None;
    for path in &files {
        match std::fs::read(path) {
            Ok(_) => read += 1,
            Err(e) => last_err = Some(read_err(path, e)),
        }
    }
    match (read, last_err) {
        (0, Some(err)) => Err(err),
        _ => Ok(read),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup::ContainerRuntime;

    fn container(version: CgroupVersion, path: &str) -> Container {
        Container {
            id: "0123456789ab".into(),
            runtime: ContainerRuntime::Docker,
            cgroup_path: path.into(),
            version,
            pod_uid: None,
            qos_class: None,
            name: None,
            pod_name: None,
            namespace: None,
        }
    }

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn init_pid_is_the_first_cgroup_member() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "sys/fs/cgroup/system.slice/docker-x.scope/cgroup.procs",
            "\n4242\n4243\n",
        );
        let c = container(CgroupVersion::V2, "system.slice/docker-x.scope");
        assert_eq!(container_init_pid(dir.path(), &c).unwrap(), 4242);

        write(
            dir.path(),
            "sys/fs/cgroup/cpu/docker/x/cgroup.procs",
            "77\n",
        );
        let c = container(CgroupVersion::V1, "docker/x");
        assert_eq!(container_init_pid(dir.path(), &c).unwrap(), 77);
    }

    #[test]
    fn empty_cgroup_has_no_init_pid() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "sys/fs/cgroup/a/cgroup.procs", "");
        let c = container(CgroupVersion::V2, "a");
        assert!(matches!(
            container_init_pid(dir.path(), &c),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn v2_syncs_through_memory_current() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "sys/fs/cgroup/kubepods.slice/c/memory.current",
            "4096\n",
        );
        let c = container(CgroupVersion::V2, "kubepods.slice/c");
        let files = css_sync_files(dir.path(), &c);
        assert_eq!(
            files,
            vec![
                dir.path()
                    .join("sys/fs/cgroup/kubepods.slice/c/memory.current")
            ]
        );
        assert_eq!(trigger_css_sync(dir.path(), &c).unwrap(), 1);
    }

    #[test]
    fn v1_syncs_each_present_hierarchy_once() {
        let dir = tempfile::tempdir().unwrap();
        for ctrl in ["cpu", "memory", "blkio"] {
            write(
                dir.path(),
                &format!("sys/fs/cgroup/{ctrl}/docker/c/cgroup.clone_children"),
                "0\n",
            );
        }
        // cpuacct co-mounted with cpu: a symlink to the same hierarchy.
        std::os::unix::fs::symlink(
            dir.path().join("sys/fs/cgroup/cpu"),
            dir.path().join("sys/fs/cgroup/cpuacct"),
        )
        .unwrap();
        let c = container(CgroupVersion::V1, "docker/c");
        let files = css_sync_files(dir.path(), &c);
        assert_eq!(files.len(), 3, "cpu/cpuacct deduplicated: {files:?}");
        assert_eq!(trigger_css_sync(dir.path(), &c).unwrap(), 3);
    }

    #[test]
    fn sync_of_a_vanished_cgroup_fails() {
        let dir = tempfile::tempdir().unwrap();
        let c = container(CgroupVersion::V2, "gone");
        assert!(trigger_css_sync(dir.path(), &c).is_err());
    }
}
