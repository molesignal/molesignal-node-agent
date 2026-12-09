//! cgroup discovery: read a process's cgroup path and classify it
//! into bare-metal / systemd / container / Kubernetes-Pod identity.
//!
//! cgroup v2 uses a single unified hierarchy; v1 is still emitted by some
//! runtimes and is tolerated by the parser. The classifier is a pure
//! function over the path so the three fixture families (bare-metal,
//! systemd scope, K8s QoS pod) never cross-attributed.

use crate::PlatformError;

/// Container runtime identified from the cgroup path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerRuntime {
    Docker,
    Containerd,
    Crio,
}

impl ContainerRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerRuntime::Docker => "docker",
            ContainerRuntime::Containerd => "containerd",
            ContainerRuntime::Crio => "crio",
        }
    }
}

/// What the cgroup path says about the process's entity boundary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CgroupContext {
    /// Raw cgroup path (e.g. `/kubepods/burstable/pod<uid>/<container>`).
    pub path: String,
    /// Container runtime, when the path names a container.
    pub runtime: Option<ContainerRuntime>,
    /// Container ID (64-hex suffix of `docker-`/`crio-` scopes etc.).
    pub container_id: Option<String>,
    /// Kubernetes Pod UID (the `pod<uid>` component), when under kubepods.
    pub pod_uid: Option<String>,
    /// K8s QoS class: `guaranteed` / `burstable` / `besteffort`.
    pub qos_class: Option<String>,
}

/// Classify a cgroup path into its entity context. Pure: no IO, so every
/// fixture family is exercised directly.
pub fn classify_cgroup_path(path: &str) -> CgroupContext {
    let mut ctx = CgroupContext {
        path: path.to_string(),
        ..Default::default()
    };

    // Kubernetes pods live under a `kubepods*` hierarchy; the QoS class and
    // the pod UID are explicit path components (search the whole path, the
    // components can be split across `.slice` segments).
    if let Some(qos) = ["guaranteed", "burstable", "besteffort"]
        .iter()
        .find(|q| path.contains(**q))
    {
        ctx.qos_class = Some(qos.to_string());
    }
    if let Some(pod) = path.split('/').find_map(|c| {
        // Pod UID appears as `-pod<uid>` (systemd slice form) or `pod<uid>`
        // (flat form); the UID is the trailing hex run.
        let uid = c
            .split("-pod")
            .nth(1)
            .unwrap_or_else(|| c.strip_prefix("pod").unwrap_or(""));
        let uid = uid.trim_end_matches(".slice").trim_end_matches(".scope");
        (!uid.is_empty() && uid.chars().all(|ch| ch.is_ascii_hexdigit())).then(|| uid.to_string())
    }) {
        ctx.pod_uid = Some(pod);
    }

    // Container ID: a `docker-<id>`, `crio-<id>`, `cri-containerd-<id>` or
    // bare 64-hex component, possibly with a `.scope`/`.slice` suffix. The
    // ID component is the innermost one in the path.
    for component in path.split('/').rev() {
        let component = component
            .trim_end_matches(".scope")
            .trim_end_matches(".slice");
        let (runtime, id) = if let Some(rest) = component.strip_prefix("docker-") {
            (ContainerRuntime::Docker, rest)
        } else if let Some(rest) = component.strip_prefix("crio-") {
            (ContainerRuntime::Crio, rest)
        } else if let Some(rest) = component.strip_prefix("cri-containerd-") {
            (ContainerRuntime::Containerd, rest)
        } else if component.len() == 64 && component.chars().all(|c| c.is_ascii_hexdigit()) {
            // A bare 64-hex component is a container id (Docker/containerd
            // put the bare id in the path); only match the innermost one.
            (ContainerRuntime::Docker, component)
        } else {
            continue;
        };
        if id.len() >= 12 && id.chars().all(|c| c.is_ascii_hexdigit()) {
            ctx.runtime = Some(runtime);
            ctx.container_id = Some(id[..12].to_string());
            break;
        }
    }

    ctx
}

impl CgroupContext {
    /// Map the cgroup-derived identity onto the v1 resource contract's
    /// container/Kubernetes contexts. Fields that need a runtime lookup
    /// (container name, image, Pod name, namespace) are left `None` and are
    /// filled by the metadata resolver when a runtime is reachable.
    pub fn to_host_contexts(
        &self,
    ) -> (
        Option<host_observe::resource::ContainerContext>,
        Option<host_observe::resource::KubernetesContext>,
    ) {
        use host_observe::resource::{ContainerContext, KubernetesContext};
        let container = self.container_id.as_ref().map(|id| ContainerContext {
            id: Some(id.clone()),
            name: None,
            runtime: self.runtime.map(|r| r.as_str().to_string()),
        });
        let kubernetes = self.pod_uid.as_ref().map(|uid| KubernetesContext {
            pod_uid: Some(uid.clone()),
            ..Default::default()
        });
        (container, kubernetes)
    }
}

/// Read `/proc/{pid}/cgroup` and return the effective cgroup path.
///
/// cgroup v2: a single `0::/path` line. cgroup v1: multiple
/// `<hierarchy>:<controllers>:<path>` lines — the memory (or first non-empty)
/// path is used as the identity anchor.
pub fn cgroup_path_of(root: &std::path::Path, pid: u32) -> Result<String, PlatformError> {
    let path = root.join(format!("proc/{pid}/cgroup"));
    let content = crate::procfs::read_procfs_file(root, &format!("proc/{pid}/cgroup"))?;
    parse_cgroup_proc(&content).ok_or_else(|| PlatformError::Malformed {
        path,
        detail: "no cgroup path found in /proc/{pid}/cgroup".into(),
    })
}

/// Parse `/proc/{pid}/cgroup` content into the identity path.
fn parse_cgroup_proc(content: &str) -> Option<String> {
    let mut memory_path: Option<&str> = None;
    for line in content.lines() {
        // v2 unified: `0::/path`. v1: `h:controllers:/path`.
        let mut parts = line.splitn(3, ':');
        let _hierarchy = parts.next()?;
        let controllers = parts.next()?;
        let path = parts.next()?;

        if path.is_empty() {
            continue;
        }
        // Unified hierarchy (v2) has no controllers list; memory in v1 is
        // the most useful anchor for identity.
        if controllers.is_empty() {
            return Some(path.to_string());
        }
        if memory_path.is_none() && controllers.split(',').any(|c| c == "memory") {
            memory_path = Some(path);
        }
    }
    memory_path.map(|p| p.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_metal_is_not_a_container() {
        let ctx = classify_cgroup_path("/");
        assert!(ctx.container_id.is_none());
        assert!(ctx.pod_uid.is_none());
    }

    #[test]
    fn systemd_scope_is_not_a_container() {
        let ctx = classify_cgroup_path("/system.slice/sshd.service");
        assert!(ctx.container_id.is_none());
        assert!(ctx.qos_class.is_none());
    }

    #[test]
    fn kubernetes_pod_is_classified_with_qos_and_uid() {
        let path = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234567890abcdef1234567890abcdef.slice/crio-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd.scope";
        let ctx = classify_cgroup_path(path);
        assert_eq!(ctx.qos_class.as_deref(), Some("burstable"));
        assert_eq!(
            ctx.pod_uid.as_deref(),
            Some("1234567890abcdef1234567890abcdef")
        );
        assert_eq!(ctx.runtime, Some(ContainerRuntime::Crio));
        assert_eq!(
            ctx.container_id.as_deref(),
            Some("0123456789ab") // first 12 hex chars
        );
    }

    #[test]
    fn docker_standalone_container() {
        let ctx = classify_cgroup_path(
            "/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd.scope",
        );
        assert_eq!(ctx.runtime, Some(ContainerRuntime::Docker));
        assert_eq!(ctx.container_id.as_deref(), Some("0123456789ab"));
        assert!(ctx.pod_uid.is_none());
    }

    #[test]
    fn proc_cgroup_v2_unified() {
        assert_eq!(
            parse_cgroup_proc("0::/kubepods/burstable/poduid/crio-abc\n"),
            Some("/kubepods/burstable/poduid/crio-abc".to_string())
        );
    }

    #[test]
    fn proc_cgroup_v1_memory_hierarchy() {
        let content = "11:cpuset:/\n10:memory:/docker/0123456789abcdef\n9:devices:/\n";
        assert_eq!(
            parse_cgroup_proc(content),
            Some("/docker/0123456789abcdef".to_string())
        );
    }
}
