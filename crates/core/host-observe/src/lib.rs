//! MoleSignal Node Agent domain contract (core).
//!
//! Stable domain types and validation rules only: entity resource, metrics,
//! events, profiles and the capability model. This crate does not depend on
//! Linux, Tokio, Tonic or any concrete storage/transport; collectors, BPF,
//! platform and exporter code depend on these types only (through their own
//! trait ports).
//!
//! Every record type carries `validate()`; missing fields, unknown versions,
//! oversized bodies and invalid time ranges produce actionable errors.

pub mod capability;
pub mod event;
pub mod event_schema;
pub mod manifest;
pub mod metric;
pub mod profile;
pub mod promql;
pub mod resource;

pub use capability::{
    CapabilityDef, CapabilityKind, CapabilityManifest, CapabilityState, CapabilityStatus,
    ImplementationStatus, OverheadLevel,
};
pub use event::{
    DEFAULT_BODY_BYTES, EventDomain, EventError, EventKind, HostEvent, MAX_BODY_BYTES, Severity,
};
pub use event_schema::{
    BackoffPolicy, EventSchema, EventSchemaError, EventSchemaRegistry, EventSchemaRegistryError,
    builtin_event_throttled_schema, builtin_lost_samples_schema, builtin_spool_drop_schema,
    check_event_schemas_against_manifest, verify_builtin_event_schemas,
};
pub use manifest::verify_builtin;
pub use metric::{MetricError, MetricKind, MetricRecord, MetricValue, Temporality};
pub use profile::{
    ArtifactFormat, ArtifactReference, ProfileArtifact, ProfileError, ProfileLanguage, ProfileType,
};
pub use promql::{RateFunc, RateSemantics, SamplePoint, rate_like, rate_like_over_records};
pub use resource::{
    AgentContext, ContainerContext, HostResource, KubernetesContext, ProcessContext,
};
