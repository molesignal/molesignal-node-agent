//! Capability model and capability manifest.
//!
//! Collectors use allowlist/denylist, explicit default states and capability
//! discovery; on startup the agent reports each collector as
//! `enabled/disabled/degraded/unsupported` with a reason.
//!
//! The capability manifest is a versioned, machine-readable data file
//! (`data/capability-manifest-v1.toml`) listing every capability with its
//! dependencies, overhead level, canonical outputs, implementation status and
//! test fixture.

use serde::{Deserialize, Serialize};

/// Current capability manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Capability category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    /// Metric collector (cpu_util, loadavg, netdev, ...).
    MetricCollector,
    /// Kernel event tracer (oom, dropwatch, ...).
    EventTracer,
    /// AutoTracing rule (cpuidle, dload, ...).
    AutotracingRule,
    /// On-demand tool (tcpshark, perf, ...).
    Tool,
    /// Profile mode.
    ProfileMode,
    /// Platform / external SDK (ascend_npu, metax_gpu, ...).
    PlatformSdk,
}

/// Runtime state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    /// Enabled and operating normally.
    Enabled,
    /// Turned off by config or allowlist/denylist.
    Disabled,
    /// Running degraded because an optional dependency is missing (e.g. one
    /// kprobe unavailable).
    Degraded,
    /// Not supported on this platform/hardware/SDK.
    Unsupported,
}

/// Status report for a single collector/tracer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityStatus {
    /// Collector/tracer name, e.g. `loadavg`, `oom`.
    pub name: String,
    pub kind: CapabilityKind,
    pub state: CapabilityState,
    /// Concrete reason for degraded/unsupported (no secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CapabilityStatus {
    pub fn new(
        name: impl Into<String>,
        kind: CapabilityKind,
        state: CapabilityState,
        reason: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            state,
            reason,
        }
    }
}

/// Overhead level of a capability on the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverheadLevel {
    /// No measurable overhead (read procfs once per interval).
    None,
    Low,
    Medium,
    /// BPF perf-event sampling / on-CPU profiling / per-packet hooks.
    High,
}

/// Implementation status of a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplementationStatus {
    /// Listed but not implemented yet.
    Planned,
    Implemented,
    /// Postponed; `status_reason` says why.
    Deferred,
    /// Dropped on purpose; `status_reason` says why.
    Removed,
}

impl ImplementationStatus {
    /// Whether this status must carry a `status_reason`.
    pub fn needs_reason(self) -> bool {
        matches!(self, Self::Deferred | Self::Removed)
    }
}

/// Capability definition: one entry per collector / tracer / tool / profile
/// mode / platform SDK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDef {
    /// Collector/tracer name, e.g. `loadavg`, `oom`.
    pub name: String,
    pub kind: CapabilityKind,
    pub description: String,
    /// Enabled by default.
    pub default_enabled: bool,
    /// May degrade when an optional dependency is missing instead of failing
    /// the whole agent.
    pub optional: bool,
    /// Semantic dependencies: `procfs`, `cgroup`, `bpf:oom.bpf.c`,
    /// `dcmicapi`, `netlink`, `containerd`, ...
    #[serde(default)]
    pub dependencies: Vec<String>,
    pub overhead: OverheadLevel,
    /// Canonical outputs produced by this capability: `molesignal_host_*`
    /// metric names, event names or profile types.
    #[serde(default)]
    pub canonical_output: Vec<String>,
    pub status: ImplementationStatus,
    /// Required for `deferred`/`removed`; shown in `capabilities` output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// Golden fixture path covering this capability, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_fixture: Option<String>,
}

/// v1 capability manifest: versioned machine-readable data file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityManifest {
    pub schema_version: u32,
    pub capabilities: Vec<CapabilityDef>,
}

impl CapabilityManifest {
    pub fn new(capabilities: Vec<CapabilityDef>) -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            capabilities,
        }
    }

    pub fn find(&self, name: &str) -> Option<&CapabilityDef> {
        self.capabilities.iter().find(|c| c.name == name)
    }

    /// Validate manifest invariants:
    /// - schema version must be current;
    /// - names must be unique (duplicates fail);
    /// - every deferred/removed entry must carry a reason.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::UnknownSchemaVersion(self.schema_version));
        }
        let mut seen = std::collections::BTreeSet::new();
        for cap in &self.capabilities {
            if cap.name.is_empty() {
                return Err(ManifestError::EmptyName);
            }
            if !seen.insert(cap.name.as_str()) {
                return Err(ManifestError::DuplicateName(cap.name.clone()));
            }
            if cap.status.needs_reason() && cap.status_reason.is_none() {
                return Err(ManifestError::MissingStatusReason(cap.name.clone()));
            }
        }
        Ok(())
    }
}

/// Manifest validation errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ManifestError {
    #[error("unknown manifest schema version {0}; supported: {MANIFEST_SCHEMA_VERSION}")]
    UnknownSchemaVersion(u32),
    #[error("capability name must not be empty")]
    EmptyName,
    #[error("duplicate capability name `{0}`")]
    DuplicateName(String),
    #[error("capability `{0}` is deferred/removed but has no reason")]
    MissingStatusReason(String),
    #[error(
        "metric collector `{0}` is planned; every metric collector must be implemented or deferred/removed with a reason"
    )]
    UnimplementedMetricCollector(String),
    #[error(
        "event tracer `{capability}` canonical output `{output}` has no event schema registry entry"
    )]
    EventTracerWithoutSchema { capability: String, output: String },
    #[error("event schema `{name}` does not belong to any manifest event tracer")]
    SchemaWithoutManifestTracer { name: String },
    #[error(
        "event schema `{name}` declares body_max_bytes {declared} above the {ceiling}-byte ceiling"
    )]
    BodyCapAboveCeiling {
        name: String,
        declared: usize,
        ceiling: usize,
    },
}

/// Every metric collector must be `implemented`, or `deferred`/`removed` with
/// a reason; a `planned` metric collector is a gap. Accelerator collectors
/// (Ascend/MetaX) are deferred with a hardware reason, not left `planned`.
pub fn check_metric_collectors_complete(
    manifest: &CapabilityManifest,
) -> Result<(), ManifestError> {
    for cap in &manifest.capabilities {
        if cap.kind == CapabilityKind::MetricCollector
            && cap.status == ImplementationStatus::Planned
        {
            return Err(ManifestError::UnimplementedMetricCollector(
                cap.name.clone(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_round_trip() {
        let manifest = CapabilityManifest::new(vec![CapabilityDef {
            name: "loadavg".into(),
            kind: CapabilityKind::MetricCollector,
            description: "system load average".into(),
            default_enabled: true,
            optional: false,
            dependencies: vec!["procfs".into()],
            overhead: OverheadLevel::None,
            canonical_output: vec!["molesignal_host_loadavg_1m".into()],
            status: ImplementationStatus::Planned,
            status_reason: None,
            test_fixture: None,
        }]);
        manifest.validate().expect("valid manifest");
        let json = serde_json::to_string(&manifest).expect("serialize");
        let decoded: CapabilityManifest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, manifest);
        assert_eq!(decoded.find("loadavg").expect("found").name, "loadavg");
    }

    #[test]
    fn duplicate_and_missing_reason_rejected() {
        let mut manifest = CapabilityManifest::new(vec![
            CapabilityDef {
                name: "oom".into(),
                kind: CapabilityKind::EventTracer,
                description: "oom".into(),
                default_enabled: true,
                optional: false,
                dependencies: vec!["bpf:oom.bpf.c".into()],
                overhead: OverheadLevel::Low,
                canonical_output: vec!["oom".into()],
                status: ImplementationStatus::Deferred,
                status_reason: None,
                test_fixture: None,
            },
            CapabilityDef {
                name: "oom".into(),
                kind: CapabilityKind::EventTracer,
                description: "duplicate".into(),
                default_enabled: true,
                optional: false,
                dependencies: vec![],
                overhead: OverheadLevel::Low,
                canonical_output: vec![],
                status: ImplementationStatus::Planned,
                status_reason: None,
                test_fixture: None,
            },
        ]);
        assert_eq!(
            manifest.validate(),
            Err(ManifestError::MissingStatusReason("oom".into()))
        );
        manifest.capabilities[0].status = ImplementationStatus::Planned;
        assert_eq!(
            manifest.validate(),
            Err(ManifestError::DuplicateName("oom".into()))
        );
    }

    #[test]
    fn status_serialization() {
        let status = CapabilityStatus::new(
            "oom",
            CapabilityKind::EventTracer,
            CapabilityState::Degraded,
            Some("tracepoint missing".into()),
        );
        let json = serde_json::to_string(&status).expect("serialize");
        assert!(json.contains("degraded"));
        let decoded: CapabilityStatus = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, status);
    }

    #[test]
    fn planned_metric_collector_is_rejected() {
        let manifest = CapabilityManifest::new(vec![CapabilityDef {
            name: "memory_reclaim".into(),
            kind: CapabilityKind::MetricCollector,
            description: "per-container reclaim stalls".into(),
            default_enabled: true,
            optional: false,
            dependencies: vec!["bpf:memory_reclaim.c".into()],
            overhead: OverheadLevel::Medium,
            canonical_output: vec!["molesignal_host_memory_reclaim_directstall".into()],
            status: ImplementationStatus::Planned,
            status_reason: None,
            test_fixture: None,
        }]);
        assert_eq!(
            check_metric_collectors_complete(&manifest),
            Err(ManifestError::UnimplementedMetricCollector(
                "memory_reclaim".into()
            ))
        );
    }
}
