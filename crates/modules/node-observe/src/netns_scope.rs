//! Per-container network-namespace iteration shared by `netdev`, `netstat`,
//! `sockstat` and `arp`, reading `/proc/<init pid>/net/*` for every running
//! container.
//!
//! Each running container contributes its init pid and a resource carrying
//! its container/Kubernetes context. Containers sharing a
//! namespace (Pod members, `--network host`) each report it under their
//! own identity. A container that cannot be read (exited
//! between discovery and read, empty cgroup) is skipped and counted rather
//! than failing the whole tick.

use host_observe::resource::HostResource;
use node_platform::Platform;

/// One container's network namespace, addressed through a member pid.
pub(crate) struct ContainerNetns {
    pub pid: u32,
    pub resource: HostResource,
}

/// Every running container with a readable init pid; failures add to
/// `errors`.
pub(crate) fn container_netns(
    platform: &dyn Platform,
    host: &HostResource,
    errors: &mut u64,
) -> Vec<ContainerNetns> {
    let containers = match platform.containers() {
        Ok(containers) => containers,
        Err(_) => {
            *errors += 1;
            return Vec::new();
        }
    };
    containers
        .into_iter()
        .filter_map(|container| match platform.container_init_pid(&container) {
            Ok(pid) => {
                let (container_ctx, k8s_ctx) = container.to_host_contexts();
                let mut resource = host.clone();
                resource.container = container_ctx;
                resource.kubernetes = k8s_ctx;
                Some(ContainerNetns { pid, resource })
            }
            Err(_) => {
                *errors += 1;
                None
            }
        })
        .collect()
}

/// Fixture: host identity files plus one running cgroup v2 docker container
/// whose init pid is [`fixture::CONTAINER_PID`]; tests add the `proc/net/*`
/// and `proc/<pid>/net/*` files they need.
#[cfg(test)]
pub(crate) mod fixture {
    use std::path::Path;

    pub const CONTAINER_PID: u32 = 7;
    const FULL_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    /// Short (12-char) id the container context carries.
    pub const CONTAINER_ID: &str = "aaaaaaaaaaaa";

    /// The container's cgroup directory relative to the fixture root.
    pub fn container_cgroup() -> String {
        format!("sys/fs/cgroup/system.slice/docker-{FULL_ID}.scope")
    }

    pub fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    pub fn host_with_container() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "etc/machine-id", "machine-42\n");
        write(root, "etc/hostname", "node-a\n");
        write(root, "etc/os-release", "PRETTY_NAME=\"AlmaLinux 10\"\n");
        write(root, "proc/sys/kernel/osrelease", "6.12.0\n");
        write(root, "proc/sys/kernel/random/boot_id", "boot-boot-1234\n");
        write(root, "sys/fs/cgroup/cgroup.controllers", "cpu memory\n");
        write(
            root,
            &format!("{}/cgroup.procs", container_cgroup()),
            &format!("{CONTAINER_PID}\n"),
        );
        dir
    }

    /// Container id of a record's resource, `None` for host records.
    pub fn container_of(m: &host_observe::metric::MetricRecord) -> Option<&str> {
        m.resource.container.as_ref().and_then(|c| c.id.as_deref())
    }
}
