//! Versioned event schema registry.
//!
//! The registry (`data/event-schemas-v1.toml`) declares every event name the
//! agent may emit: domain, kind, default severity, body limits and the
//! storm-protection policy (rate limit / backoff) per event name. Collectors
//! build events from their schema instead of hardcoding severity, and the
//! event gate rejects events whose name is not registered — an unregistered
//! or malformed event is a bug, never a partial success.
//!
//! Cross-checks against the capability manifest keep the two data files in
//! sync: every `event_tracer` canonical output must have a schema, and every
//! non-`agent.*` schema must belong to a manifest event tracer.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::capability::{CapabilityKind, CapabilityManifest, ManifestError};
use crate::event::{
    DEFAULT_BODY_BYTES, EventDomain, EventKind, HostEvent, MAX_BODY_BYTES, Severity,
};
use crate::resource::HostResource;

/// Built-in event schema registry data file.
pub const BUILTIN_EVENT_SCHEMAS: &str = include_str!("../data/event-schemas-v1.toml");

/// Registry schema version.
pub const EVENT_SCHEMA_REGISTRY_VERSION: u32 = 1;

/// Default body JSON nesting depth cap.
pub const DEFAULT_BODY_MAX_DEPTH: u8 = 8;

/// Post-event suppression policy (cloudflare/backoff semantics: duration
/// doubles per consecutive event up to `max_ms`; halves per elapsed
/// `decay_ms` of idle time, floored at `initial_ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackoffPolicy {
    /// Suppression window after the first event.
    pub initial_ms: u64,
    /// Ceiling for the doubled window.
    pub max_ms: u64,
    /// Idle time after which the window halves (per elapsed window).
    pub decay_ms: u64,
}

/// Schema for one event name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSchema {
    /// Stable event name (`oom`, `lacp`, `agent.spool_drop`, ...). Kernel
    /// tracer names equal the manifest `event_tracer` canonical_output.
    pub name: String,
    pub domain: EventDomain,
    pub kind: EventKind,
    /// Default severity mapping; tracers whose severity varies per event
    /// (e.g. `ras` corrected/uncorrected) override it when building.
    pub severity: Severity,
    /// Top-level body keys every event of this name must carry. Locked by
    /// each tracer's port together with its golden fixture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_body_fields: Vec<String>,
    /// Per-name body cap in bytes (default `DEFAULT_BODY_BYTES`; may not
    /// exceed `MAX_BODY_BYTES`, enforced when the registry loads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_max_bytes: Option<usize>,
    /// Per-name body nesting depth cap (default: `DEFAULT_BODY_MAX_DEPTH`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_max_depth: Option<u8>,
    /// Token-bucket rate limit, events per second (None = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_per_second: Option<u64>,
    /// Post-event suppression window (None = no suppression).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff: Option<BackoffPolicy>,
}

impl EventSchema {
    /// Body cap for this schema: its declared cap, else the default; never
    /// above the hard ceiling.
    pub fn body_limit_bytes(&self) -> usize {
        self.body_max_bytes
            .unwrap_or(DEFAULT_BODY_BYTES)
            .min(MAX_BODY_BYTES)
    }

    /// Depth cap for this schema.
    pub fn body_limit_depth(&self) -> u8 {
        self.body_max_depth.unwrap_or(DEFAULT_BODY_MAX_DEPTH)
    }

    /// Build an `agent.*` health event from this schema: domain, kind and
    /// severity come from the registry, not the call site.
    pub fn health_event(
        &self,
        body: Value,
        time_unix_nano: i64,
        resource: HostResource,
    ) -> HostEvent {
        HostEvent {
            schema_version: crate::event::EVENT_SCHEMA_VERSION,
            id: Uuid::now_v7(),
            domain: self.domain,
            name: self.name.clone(),
            kind: self.kind,
            severity: self.severity,
            time_unix_nano,
            observed_time_unix_nano: time_unix_nano,
            body,
            collector_name: None,
            task_id: None,
            resource,
        }
    }
}

/// Versioned event schema registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventSchemaRegistry {
    pub schema_version: u32,
    pub schemas: Vec<EventSchema>,
}

impl EventSchemaRegistry {
    /// Parse and validate the built-in registry data file.
    pub fn load_builtin() -> Result<Self, EventSchemaRegistryError> {
        let registry: EventSchemaRegistry =
            toml::from_str(BUILTIN_EVENT_SCHEMAS).map_err(|source| {
                EventSchemaRegistryError::Parse {
                    file: "event-schemas-v1.toml",
                    source,
                }
            })?;
        registry
            .validate()
            .map_err(EventSchemaRegistryError::Invalid)?;
        Ok(registry)
    }

    /// Build a registry from schemas, validating invariants (test/embedding
    /// entry point; production loads the built-in file).
    pub fn from_schemas(schemas: Vec<EventSchema>) -> Result<Self, EventSchemaRegistryError> {
        let registry = Self {
            schema_version: EVENT_SCHEMA_REGISTRY_VERSION,
            schemas,
        };
        registry
            .validate()
            .map_err(EventSchemaRegistryError::Invalid)?;
        Ok(registry)
    }

    /// Invariants: current version, unique non-empty names, declared body
    /// caps within the hard ceiling (a larger declaration is an error, not a
    /// silent clamp).
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != EVENT_SCHEMA_REGISTRY_VERSION {
            return Err(ManifestError::UnknownSchemaVersion(self.schema_version));
        }
        for (i, schema) in self.schemas.iter().enumerate() {
            if schema.name.is_empty() {
                return Err(ManifestError::EmptyName);
            }
            if self.schemas[..i].iter().any(|s| s.name == schema.name) {
                return Err(ManifestError::DuplicateName(schema.name.clone()));
            }
            if let Some(declared) = schema.body_max_bytes
                && declared > MAX_BODY_BYTES
            {
                return Err(ManifestError::BodyCapAboveCeiling {
                    name: schema.name.clone(),
                    declared,
                    ceiling: MAX_BODY_BYTES,
                });
            }
        }
        Ok(())
    }

    /// Schema lookup by event name.
    pub fn get(&self, name: &str) -> Option<&EventSchema> {
        self.schemas.iter().find(|s| s.name == name)
    }

    /// Validate one event against its schema: registered name, matching
    /// domain and kind, body size, body depth and required body fields.
    /// Timestamp invariants are checked by `HostEvent::validate` and stay
    /// there (they are version-independent).
    pub fn validate_event(&self, event: &HostEvent) -> Result<(), EventSchemaError> {
        let Some(schema) = self.get(&event.name) else {
            return Err(EventSchemaError::UnregisteredEvent {
                name: event.name.clone(),
            });
        };
        if event.domain != schema.domain {
            return Err(EventSchemaError::DomainMismatch {
                name: schema.name.clone(),
                expected: schema.domain,
                actual: event.domain,
            });
        }
        if event.kind != schema.kind {
            return Err(EventSchemaError::KindMismatch {
                name: schema.name.clone(),
                expected: schema.kind,
                actual: event.kind,
            });
        }
        let encoded =
            serde_json::to_vec(&event.body).map_err(|_| EventSchemaError::BodyTooLarge {
                name: schema.name.clone(),
                limit: schema.body_limit_bytes(),
            })?;
        if encoded.len() > schema.body_limit_bytes() {
            return Err(EventSchemaError::BodyTooLarge {
                name: schema.name.clone(),
                limit: schema.body_limit_bytes(),
            });
        }
        let depth = json_depth(&event.body);
        if depth > schema.body_limit_depth() {
            return Err(EventSchemaError::BodyTooDeep {
                name: schema.name.clone(),
                limit: schema.body_limit_depth(),
                depth,
            });
        }
        if let Some(body) = event.body.as_object() {
            for field in &schema.required_body_fields {
                if !body.contains_key(field) {
                    return Err(EventSchemaError::MissingRequiredField {
                        name: schema.name.clone(),
                        field: field.clone(),
                    });
                }
            }
        } else if !schema.required_body_fields.is_empty() {
            return Err(EventSchemaError::MissingRequiredField {
                name: schema.name.clone(),
                field: schema.required_body_fields[0].clone(),
            });
        }
        Ok(())
    }
}

/// Cross-check the registry against the capability manifest:
/// - every `event_tracer` canonical output, and every output of an implemented
///   `autotracing_rule`, must have a schema;
/// - every non-`agent.*` schema must be a canonical output of some manifest
///   event tracer, AutoTracing rule or tool (tools may emit events but are
///   not required to: tcpshark emits `tcp_retransmit`).
pub fn check_event_schemas_against_manifest(
    registry: &EventSchemaRegistry,
    manifest: &CapabilityManifest,
) -> Result<(), ManifestError> {
    let emits_events = |cap: &crate::capability::CapabilityDef| {
        matches!(
            cap.kind,
            CapabilityKind::EventTracer | CapabilityKind::AutotracingRule | CapabilityKind::Tool
        )
    };
    for cap in &manifest.capabilities {
        let needs_schema = cap.kind == CapabilityKind::EventTracer
            || (cap.kind == CapabilityKind::AutotracingRule
                && cap.status == crate::capability::ImplementationStatus::Implemented);
        if !needs_schema {
            continue;
        }
        for output in &cap.canonical_output {
            if registry.get(output).is_none() {
                return Err(ManifestError::EventTracerWithoutSchema {
                    capability: cap.name.clone(),
                    output: output.clone(),
                });
            }
        }
    }
    for schema in &registry.schemas {
        if schema.name.starts_with("agent.") {
            continue;
        }
        let covered = manifest
            .capabilities
            .iter()
            .any(|cap| emits_events(cap) && cap.canonical_output.contains(&schema.name));
        if !covered {
            return Err(ManifestError::SchemaWithoutManifestTracer {
                name: schema.name.clone(),
            });
        }
    }
    Ok(())
}

/// Load the built-in registry and cross-check it against the built-in
/// capability manifest (startup and CI gate).
pub fn verify_builtin_event_schemas() -> Result<(), EventSchemaRegistryError> {
    let registry = EventSchemaRegistry::load_builtin()?;
    let manifest = CapabilityManifest::load_builtin()
        .map_err(|e| EventSchemaRegistryError::Manifest(Box::new(e.into())))?;
    check_event_schemas_against_manifest(&registry, &manifest)
        .map_err(EventSchemaRegistryError::Invalid)?;
    Ok(())
}

/// The `agent.bpf_lost_samples` schema from the built-in registry: probes
/// without direct registry access build their loss health event from it.
/// Panics only if the built-in data file is corrupt (verified at startup).
pub fn builtin_lost_samples_schema() -> EventSchema {
    let registry = EventSchemaRegistry::load_builtin()
        .expect("builtin event schema registry is valid (verified at startup)");
    registry
        .get("agent.bpf_lost_samples")
        .expect("agent.bpf_lost_samples schema exists (locked by tests)")
        .clone()
}

/// The `agent.spool_drop` schema from the built-in registry (same contract
/// as [`builtin_lost_samples_schema`]).
pub fn builtin_spool_drop_schema() -> EventSchema {
    let registry = EventSchemaRegistry::load_builtin()
        .expect("builtin event schema registry is valid (verified at startup)");
    registry
        .get("agent.spool_drop")
        .expect("agent.spool_drop schema exists (locked by tests)")
        .clone()
}

/// The `agent.event_throttled` schema from the built-in registry (same
/// contract as [`builtin_lost_samples_schema`]).
pub fn builtin_event_throttled_schema() -> EventSchema {
    let registry = EventSchemaRegistry::load_builtin()
        .expect("builtin event schema registry is valid (verified at startup)");
    registry
        .get("agent.event_throttled")
        .expect("agent.event_throttled schema exists (locked by tests)")
        .clone()
}

/// JSON nesting depth of a body value (scalars = 0).
fn json_depth(value: &Value) -> u8 {
    match value {
        Value::Object(map) => map.values().map(json_depth).max().unwrap_or(0) + 1,
        Value::Array(items) => items.iter().map(json_depth).max().unwrap_or(0) + 1,
        _ => 0,
    }
}

/// Per-event schema validation error: the event gate rejects the whole
/// event (no partial success) and counts it.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EventSchemaError {
    #[error("event name `{name}` is not in the schema registry")]
    UnregisteredEvent { name: String },
    #[error("event `{name}` domain must be {expected:?}, got {actual:?}")]
    DomainMismatch {
        name: String,
        expected: EventDomain,
        actual: EventDomain,
    },
    #[error("event `{name}` kind must be {expected:?}, got {actual:?}")]
    KindMismatch {
        name: String,
        expected: EventKind,
        actual: EventKind,
    },
    #[error("event `{name}` body exceeds {limit} bytes")]
    BodyTooLarge { name: String, limit: usize },
    #[error("event `{name}` body depth {depth} exceeds {limit}")]
    BodyTooDeep { name: String, limit: u8, depth: u8 },
    #[error("event `{name}` body is missing required field `{field}`")]
    MissingRequiredField { name: String, field: String },
}

/// Registry-level load/validation error.
#[derive(Debug, thiserror::Error)]
pub enum EventSchemaRegistryError {
    #[error("failed to parse {file}: {source}")]
    Parse {
        file: &'static str,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid event schema registry: {0}")]
    Invalid(#[from] ManifestError),
    #[error("invalid capability manifest: {0}")]
    Manifest(#[from] Box<ManifestLoadErrorLike>),
}

/// Opaque manifest load failure (kept behind a box so the error enum stays
/// small; the message is preserved).
#[derive(Debug)]
pub struct ManifestLoadErrorLike(crate::manifest::ManifestLoadError);

impl std::fmt::Display for ManifestLoadErrorLike {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ManifestLoadErrorLike {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

impl From<crate::manifest::ManifestLoadError> for ManifestLoadErrorLike {
    fn from(e: crate::manifest::ManifestLoadError) -> Self {
        Self(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityManifest;

    fn event(name: &str, domain: EventDomain, kind: EventKind, body: Value) -> HostEvent {
        HostEvent {
            schema_version: crate::event::EVENT_SCHEMA_VERSION,
            id: Uuid::now_v7(),
            domain,
            name: name.to_string(),
            kind,
            severity: Severity::Error,
            time_unix_nano: 1_000,
            observed_time_unix_nano: 1_100,
            body,
            collector_name: Some(name.to_string()),
            task_id: None,
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        }
    }

    fn oom_body() -> Value {
        serde_json::json!({
            "trigger": {
                "memory_cgroup_css_addr": "0x0000000000000001",
                "pid": 1,
                "comm": "sh",
            },
            "victim": {
                "memory_cgroup_css_addr": "0x0000000000000002",
                "pid": 2,
                "comm": "java",
            },
            "mem_limit_pages": 256,
            "mem_usage_pages": 300,
            "memory_snapshot": {
                "host_meminfo": { "MemTotal": 16_649_216 },
            },
        })
    }

    #[test]
    fn builtin_registry_cross_checks_against_manifest() {
        verify_builtin_event_schemas().expect("builtin registry matches manifest");
    }

    #[test]
    fn builtin_registry_covers_expected_names() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        for name in [
            "oom",
            "dropwatch",
            "tcp_retransmit",
            "hungtask",
            "softlockup",
            "softirq_tracing",
            "memory_reclaim",
            "net_rx_latency",
            "netdev_events",
            "netdev_txqueue_timeout",
            "lacp",
            "ras",
            "agent.spool_drop",
            "agent.event_throttled",
            "agent.bpf_lost_samples",
        ] {
            assert!(registry.get(name).is_some(), "missing schema {name}");
        }
        // Policy seeds from the legacy Go defaults.
        let dropwatch = registry.get("dropwatch").unwrap();
        assert_eq!(dropwatch.rate_limit_per_second, Some(100));
        assert!(dropwatch.backoff.is_none());
        let ras = registry.get("ras").unwrap();
        assert_eq!(
            ras.backoff,
            Some(BackoffPolicy {
                initial_ms: 1_800_000,
                max_ms: 1_800_000,
                decay_ms: 3_600_000,
            })
        );
        let oom = registry.get("oom").unwrap();
        assert_eq!(oom.rate_limit_per_second, None);
        assert_eq!(oom.backoff, None);
        assert_eq!(oom.required_body_fields.len(), 4);
    }

    #[test]
    fn valid_oom_event_passes() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let event = event(
            "oom",
            EventDomain::HostKernel,
            EventKind::Anomaly,
            oom_body(),
        );
        registry.validate_event(&event).expect("valid oom event");
    }

    #[test]
    fn unregistered_event_rejected() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let event = event(
            "bogus",
            EventDomain::HostKernel,
            EventKind::Anomaly,
            oom_body(),
        );
        assert_eq!(
            registry.validate_event(&event),
            Err(EventSchemaError::UnregisteredEvent {
                name: "bogus".into()
            })
        );
    }

    #[test]
    fn domain_and_kind_mismatch_rejected() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let domain_event = event("oom", EventDomain::HostTool, EventKind::Anomaly, oom_body());
        assert!(matches!(
            registry.validate_event(&domain_event),
            Err(EventSchemaError::DomainMismatch { .. })
        ));
        let kind_event = event(
            "oom",
            EventDomain::HostKernel,
            EventKind::Sample,
            oom_body(),
        );
        assert!(matches!(
            registry.validate_event(&kind_event),
            Err(EventSchemaError::KindMismatch { .. })
        ));
    }

    #[test]
    fn missing_required_field_rejected() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let mut body = oom_body();
        body.as_object_mut().unwrap().remove("victim");
        let event = event("oom", EventDomain::HostKernel, EventKind::Anomaly, body);
        assert_eq!(
            registry.validate_event(&event),
            Err(EventSchemaError::MissingRequiredField {
                name: "oom".into(),
                field: "victim".into(),
            })
        );
    }

    fn sized(name: &str, body_max_bytes: Option<usize>) -> EventSchema {
        EventSchema {
            name: name.into(),
            domain: EventDomain::HostKernel,
            kind: EventKind::Anomaly,
            severity: Severity::Warn,
            required_body_fields: Vec::new(),
            body_max_bytes,
            body_max_depth: None,
            rate_limit_per_second: None,
            backoff: None,
        }
    }

    #[test]
    fn declared_body_cap_above_default_takes_effect() {
        let registry = EventSchemaRegistry::from_schemas(vec![
            sized("big", Some(128 * 1024)),
            sized("plain", None),
        ])
        .unwrap();
        let body = serde_json::json!({"stack": "x".repeat(100 * 1024)});
        let big = event(
            "big",
            EventDomain::HostKernel,
            EventKind::Anomaly,
            body.clone(),
        );
        assert_eq!(
            registry.validate_event(&big),
            Ok(()),
            "128 KiB declared: a 100 KiB body passes"
        );
        let plain = event("plain", EventDomain::HostKernel, EventKind::Anomaly, body);
        assert_eq!(
            registry.validate_event(&plain),
            Err(EventSchemaError::BodyTooLarge {
                name: "plain".into(),
                limit: DEFAULT_BODY_BYTES
            }),
            "undeclared: the 64 KiB default"
        );
    }

    #[test]
    fn body_cap_above_the_ceiling_is_rejected_at_load() {
        let err = EventSchemaRegistry::from_schemas(vec![sized("huge", Some(MAX_BODY_BYTES + 1))])
            .unwrap_err();
        assert!(err.to_string().contains("ceiling"), "{err}");
    }

    #[test]
    fn builtin_large_schemas_get_their_declared_cap() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        for name in ["dload", "iotracing"] {
            assert_eq!(
                registry.get(name).unwrap().body_limit_bytes(),
                128 * 1024,
                "{name}"
            );
        }
        assert_eq!(
            registry.get("oom").unwrap().body_limit_bytes(),
            DEFAULT_BODY_BYTES
        );
    }

    #[test]
    fn per_schema_body_cap_enforced_below_global_limit() {
        let registry = EventSchemaRegistry::from_schemas(vec![EventSchema {
            name: "tiny".into(),
            domain: EventDomain::HostKernel,
            kind: EventKind::Anomaly,
            severity: Severity::Warn,
            required_body_fields: Vec::new(),
            body_max_bytes: Some(64),
            body_max_depth: None,
            rate_limit_per_second: None,
            backoff: None,
        }])
        .unwrap();
        let event = event(
            "tiny",
            EventDomain::HostKernel,
            EventKind::Anomaly,
            serde_json::json!({"padding": "x".repeat(128)}),
        );
        assert_eq!(
            registry.validate_event(&event),
            Err(EventSchemaError::BodyTooLarge {
                name: "tiny".into(),
                limit: 64,
            })
        );
    }

    #[test]
    fn deeply_nested_body_rejected() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        // Build a body nested deeper than DEFAULT_BODY_MAX_DEPTH.
        let mut body = serde_json::json!({"leaf": 1});
        for _ in 0..DEFAULT_BODY_MAX_DEPTH {
            body = serde_json::json!({ "inner": body });
        }
        let event = event("oom", EventDomain::HostKernel, EventKind::Anomaly, body);
        assert!(matches!(
            registry.validate_event(&event),
            Err(EventSchemaError::BodyTooDeep { .. })
        ));
    }

    #[test]
    fn duplicate_schema_name_rejected() {
        let schema = EventSchema {
            name: "dup".into(),
            domain: EventDomain::HostKernel,
            kind: EventKind::Anomaly,
            severity: Severity::Warn,
            required_body_fields: Vec::new(),
            body_max_bytes: None,
            body_max_depth: None,
            rate_limit_per_second: None,
            backoff: None,
        };
        let result = EventSchemaRegistry::from_schemas(vec![schema.clone(), schema]);
        assert!(result.is_err());
    }

    #[test]
    fn implemented_autotracing_rules_need_schemas() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let manifest = CapabilityManifest::load_builtin().unwrap();
        // memburst is implemented: dropping its schema is caught.
        let mut pruned = registry.clone();
        pruned.schemas.retain(|s| s.name != "memburst");
        assert!(matches!(
            check_event_schemas_against_manifest(&pruned, &manifest),
            Err(ManifestError::EventTracerWithoutSchema { .. })
        ));
        // An implemented rule (cpuidle) without its schema fails the gate; the
        // same rule not started yet needs none.
        let mut without = registry.clone();
        without.schemas.retain(|s| s.name != "cpuidle");
        assert!(check_event_schemas_against_manifest(&registry, &manifest).is_ok());
        assert!(matches!(
            check_event_schemas_against_manifest(&without, &manifest),
            Err(ManifestError::EventTracerWithoutSchema { .. })
        ));
        let mut planned = manifest.clone();
        for cap in &mut planned.capabilities {
            if cap.name == "cpuidle" {
                cap.status = crate::capability::ImplementationStatus::Planned;
            }
        }
        let mut unused = without.clone();
        unused.schemas.retain(|s| s.name != "cpuidle");
        assert!(check_event_schemas_against_manifest(&unused, &planned).is_ok());
    }

    #[test]
    fn tracer_without_schema_detected() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let mut manifest = CapabilityManifest::load_builtin().unwrap();
        // Drop the oom schema from the registry; the manifest still declares
        // the oom tracer.
        let mut pruned = registry.clone();
        pruned.schemas.retain(|s| s.name != "oom");
        let err = check_event_schemas_against_manifest(&pruned, &manifest);
        assert!(matches!(
            err,
            Err(ManifestError::EventTracerWithoutSchema { .. })
        ));
        // And a schema no tracer claims.
        manifest.capabilities.retain(|c| c.name != "oom");
        let err = check_event_schemas_against_manifest(&registry, &manifest);
        assert!(matches!(
            err,
            Err(ManifestError::SchemaWithoutManifestTracer { .. })
        ));
    }

    #[test]
    fn health_event_uses_schema_domain_kind_severity() {
        let registry = EventSchemaRegistry::load_builtin().unwrap();
        let schema = registry.get("agent.event_throttled").unwrap();
        let health_event = schema.health_event(
            serde_json::json!({"throttled": {"dropwatch": 3}}),
            1_000,
            HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        );
        assert_eq!(health_event.domain, EventDomain::HostTool);
        assert_eq!(health_event.kind, EventKind::Anomaly);
        assert_eq!(health_event.severity, Severity::Warn);
        registry
            .validate_event(&health_event)
            .expect("health event valid");
    }
}
