//! Golden fixture tests.
//!
//! Every JSON file under `tests/fixtures/` is a contract snapshot. Valid
//! fixtures must deserialize, round-trip and pass validation; invalid ones
//! must fail with the exact actionable error (field name, schema version,
//! body-size cap, time-interval rule). Any drift in either direction fails
//! the build.

use std::path::PathBuf;

use host_observe::event::{EventError, HostEvent};
use host_observe::metric::{MetricError, MetricRecord};
use host_observe::profile::{ProfileArtifact, ProfileError};
use host_observe::resource::HostResource;

fn fixture(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel);
    std::fs::read_to_string(&path).expect("fixture file must exist")
}

/// Deserialize, re-encode, re-deserialize; the record must survive the round
/// trip unchanged, then be returned for validation.
fn round_trip<T>(json: &str) -> T
where
    T: serde::de::DeserializeOwned + serde::Serialize + std::fmt::Debug + PartialEq,
{
    let decoded: T = serde_json::from_str(json).expect("fixture must deserialize");
    let encoded = serde_json::to_string(&decoded).expect("re-encode");
    let decoded_again: T = serde_json::from_str(&encoded).expect("re-decode");
    assert_eq!(
        decoded, decoded_again,
        "round trip must preserve the record"
    );
    decoded
}

/// Missing required fields must fail deserialization with an error that names
/// the field — an actionable diagnostic, not a silent default.
fn assert_missing_field<T>(json: &str, field: &str)
where
    T: serde::de::DeserializeOwned + std::fmt::Debug,
{
    let err = serde_json::from_str::<T>(json).expect_err("missing field must fail");
    assert!(
        err.to_string().contains(field),
        "error `{err}` must name missing field `{field}`"
    );
}

// ---------------------------------------------------------------------------
// resource
// ---------------------------------------------------------------------------

#[test]
fn resource_valid_round_trips() {
    let resource: HostResource = round_trip(&fixture("resource/valid.json"));
    assert_eq!(resource.host_id, "machine-id-9f2c");
}

#[test]
fn resource_missing_host_id_names_the_field() {
    assert_missing_field::<HostResource>(&fixture("resource/missing-host-id.json"), "host_id");
}

// ---------------------------------------------------------------------------
// metric
// ---------------------------------------------------------------------------

#[test]
fn metric_valid_gauge_round_trips() {
    let record: MetricRecord = round_trip(&fixture("metric/valid-gauge.json"));
    record.validate().expect("valid gauge");
}

#[test]
fn metric_valid_cumulative_sum_round_trips() {
    let record: MetricRecord = round_trip(&fixture("metric/valid-cumulative-sum.json"));
    record.validate().expect("valid cumulative sum");
}

#[test]
fn metric_valid_delta_sum_round_trips() {
    let record: MetricRecord = round_trip(&fixture("metric/valid-delta-sum.json"));
    record.validate().expect("valid delta sum");
}

#[test]
fn metric_gauge_with_aggregation_rejected() {
    let record: MetricRecord = serde_json::from_str(&fixture("metric/gauge-with-aggregation.json"))
        .expect("fixture deserializes");
    assert!(matches!(
        record.validate(),
        Err(MetricError::GaugeWithAggregation(_))
    ));
}

#[test]
fn metric_sum_missing_aggregation_rejected() {
    let record: MetricRecord =
        serde_json::from_str(&fixture("metric/sum-missing-aggregation.json"))
            .expect("fixture deserializes");
    assert!(matches!(
        record.validate(),
        Err(MetricError::SumMissingAggregation(_))
    ));
}

#[test]
fn metric_delta_empty_interval_rejected() {
    let record: MetricRecord = serde_json::from_str(&fixture("metric/delta-empty-interval.json"))
        .expect("fixture deserializes");
    assert!(matches!(
        record.validate(),
        Err(MetricError::EmptyDeltaInterval(_))
    ));
}

#[test]
fn metric_start_after_point_rejected() {
    let record: MetricRecord = serde_json::from_str(&fixture("metric/start-after-point.json"))
        .expect("fixture deserializes");
    assert!(matches!(
        record.validate(),
        Err(MetricError::InvalidTimeInterval(_))
    ));
}

#[test]
fn metric_missing_name_names_the_field() {
    assert_missing_field::<MetricRecord>(&fixture("metric/missing-name.json"), "name");
}

// ---------------------------------------------------------------------------
// event
// ---------------------------------------------------------------------------

#[test]
fn event_valid_round_trips() {
    let event: HostEvent = round_trip(&fixture("event/valid.json"));
    event.validate().expect("valid event");
}

#[test]
fn event_unknown_schema_version_rejected() {
    let event: HostEvent =
        serde_json::from_str(&fixture("event/unknown-schema-version.json")).expect("deserialize");
    assert_eq!(event.validate(), Err(EventError::UnknownSchemaVersion(2)));
}

#[test]
fn event_oversized_body_rejected() {
    // A 65 KB `oom` body: within the hard ceiling, over oom's per-name cap
    // (the 64 KiB default), which the schema registry enforces.
    let event: HostEvent =
        serde_json::from_str(&fixture("event/oversized-body.json")).expect("deserialize");
    assert_eq!(
        event.validate(),
        Ok(()),
        "below the hard MAX_BODY_BYTES ceiling"
    );
    let registry = host_observe::EventSchemaRegistry::load_builtin().expect("builtin registry");
    assert_eq!(
        registry.validate_event(&event),
        Err(host_observe::event_schema::EventSchemaError::BodyTooLarge {
            name: "oom".into(),
            limit: host_observe::DEFAULT_BODY_BYTES,
        })
    );
}

#[test]
fn event_observed_before_occurrence_rejected() {
    let event: HostEvent = serde_json::from_str(&fixture("event/observed-before-occurrence.json"))
        .expect("deserialize");
    assert_eq!(event.validate(), Err(EventError::ObservedBeforeOccurrence));
}

#[test]
fn event_missing_name_names_the_field() {
    assert_missing_field::<HostEvent>(&fixture("event/missing-name.json"), "name");
}

// ---------------------------------------------------------------------------
// profile
// ---------------------------------------------------------------------------

#[test]
fn profile_valid_native_cpu_round_trips() {
    let profile: ProfileArtifact = round_trip(&fixture("profile/valid-native-cpu.json"));
    profile.validate().expect("valid native cpu profile");
}

#[test]
fn profile_valid_python_round_trips() {
    let profile: ProfileArtifact = round_trip(&fixture("profile/valid-python.json"));
    profile.validate().expect("valid python cpu profile");
}

#[test]
fn profile_unknown_schema_version_rejected() {
    let profile: ProfileArtifact =
        serde_json::from_str(&fixture("profile/unknown-schema-version.json")).expect("deserialize");
    assert_eq!(
        profile.validate(),
        Err(ProfileError::UnknownSchemaVersion(2))
    );
}

#[test]
fn profile_invalid_language_type_rejected() {
    let profile: ProfileArtifact =
        serde_json::from_str(&fixture("profile/invalid-language-type.json")).expect("deserialize");
    assert!(matches!(
        profile.validate(),
        Err(ProfileError::TypeLanguageMismatch { .. })
    ));
}

#[test]
fn profile_invalid_time_range_rejected() {
    let profile: ProfileArtifact =
        serde_json::from_str(&fixture("profile/invalid-time-range.json")).expect("deserialize");
    assert_eq!(profile.validate(), Err(ProfileError::InvalidTimeRange));
}

// ---------------------------------------------------------------------------
// capability
// ---------------------------------------------------------------------------

#[test]
fn capability_status_degraded_round_trips() {
    use host_observe::capability::{CapabilityKind, CapabilityState, CapabilityStatus};
    let status: CapabilityStatus = round_trip(&fixture("capability/status-degraded.json"));
    assert_eq!(status.name, "net_rx_latency");
    assert_eq!(status.kind, CapabilityKind::EventTracer);
    assert_eq!(status.state, CapabilityState::Degraded);
    assert!(status.reason.is_some());
}
