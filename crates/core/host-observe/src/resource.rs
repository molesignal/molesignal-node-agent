//! Entity resource fields.
//!
//! All signals (metric/event/profile) share the same stable entity fields.
//! Container and Pod association is keyed on ID/UID, never on mutable names;
//! command lines, paths and environment variables are not collected in full
//! by default.
//!
//! Field names map to dotted OTLP attribute names (`host.id`, `k8s.pod.uid`,
//! ...); the Rust side uses snake_case with canonical names in the docs.

use serde::{Deserialize, Serialize};

/// Agent identity. `service.name` is fixed to `molesignal-node-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentContext {
    /// `service.name`.
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// `service.version`, identical to the agent release version.
    pub service_version: String,
    /// `molesignal.collector.name`, the collector that produced the signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_name: Option<String>,
}

fn default_service_name() -> String {
    "molesignal-node-agent".to_string()
}

impl AgentContext {
    pub fn new(service_version: impl Into<String>) -> Self {
        Self {
            service_name: default_service_name(),
            service_version: service_version.into(),
            collector_name: None,
        }
    }
}

/// Kubernetes entity context (`k8s.*`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubernetesContext {
    /// `k8s.cluster.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_name: Option<String>,
    /// `k8s.node.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    /// `k8s.namespace.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_name: Option<String>,
    /// `k8s.pod.uid`; the Pod identity is the UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    /// `k8s.pod.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    /// `k8s.container.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
}

/// Container entity context (`container.*`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerContext {
    /// `container.id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `container.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `container.runtime`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
}

/// Process entity context (`process.*`), redacted and length-limited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContext {
    /// `process.pid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    /// `process.executable.name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    /// `process.command` (redacted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// v1 resource contract: host identity and association context shared by
/// all signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostResource {
    /// `host.id`, stable machine identity, unchanged across agent restarts.
    pub host_id: String,
    /// `host.name`.
    pub host_name: String,
    /// `host.arch`, e.g. `x86_64` / `aarch64`.
    pub host_arch: String,
    /// `os.type`, fixed to `linux`.
    pub os_type: String,
    /// `os.version`.
    pub os_version: String,
    /// `kernel.version`.
    pub kernel_version: String,
    /// `host.boot.id`, detects reboot and counter reset; constant within one
    /// cumulative run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_boot_id: Option<String>,
    /// `cloud.region` plus deployment-specific low-cardinality location
    /// labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<KubernetesContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<ContainerContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessContext>,
    /// Agent identity, exported with the resource.
    pub agent: AgentContext,
}

impl HostResource {
    /// Build a host-only resource without container/process context.
    pub fn host_only(
        host_id: impl Into<String>,
        host_name: impl Into<String>,
        host_arch: impl Into<String>,
        os_version: impl Into<String>,
        kernel_version: impl Into<String>,
        service_version: impl Into<String>,
    ) -> Self {
        Self {
            host_id: host_id.into(),
            host_name: host_name.into(),
            host_arch: host_arch.into(),
            os_type: "linux".to_string(),
            os_version: os_version.into(),
            kernel_version: kernel_version.into(),
            host_boot_id: None,
            cloud_region: None,
            kubernetes: None,
            container: None,
            process: None,
            agent: AgentContext::new(service_version),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_resource_round_trip() {
        let resource = HostResource::host_only(
            "host-id-1",
            "node-a",
            "x86_64",
            "ubuntu-24.04",
            "6.8.0-45-generic",
            "0.1.0",
        );
        let json = serde_json::to_string(&resource).expect("serialize");
        let decoded: HostResource = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(resource, decoded);
        // Optional fields are omitted when absent (compact payload).
        assert!(!json.contains("host_boot_id"));
    }

    #[test]
    fn host_resource_with_context_round_trip() {
        let mut resource = HostResource::host_only(
            "host-id-1",
            "node-a",
            "aarch64",
            "alpine-3.20",
            "6.6.32",
            "0.1.0",
        );
        resource.kubernetes = Some(KubernetesContext {
            cluster_name: Some("prod".into()),
            node_name: Some("node-a".into()),
            namespace_name: Some("default".into()),
            pod_uid: Some("uid-123".into()),
            pod_name: Some("app-abc".into()),
            container_name: Some("app".into()),
        });
        resource.container = Some(ContainerContext {
            id: Some("c-456".into()),
            name: Some("app".into()),
            runtime: Some("containerd".into()),
        });

        let json = serde_json::to_string(&resource).expect("serialize");
        let decoded: HostResource = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(resource, decoded);
    }
}
