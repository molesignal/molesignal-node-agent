//! Metric record contract.
//!
//! Semantics:
//! - instantaneous values are Gauges and carry no temporality/monotonic;
//! - kernel counters that only grow since boot are Sums with
//!   `is_monotonic=true`, `AGGREGATION_TEMPORALITY_CUMULATIVE` and a start
//!   time matching the real cumulative interval;
//! - only collector-computed interval deltas are DELTA, each point must carry
//!   the exact interval start and point time;
//! - totals that can go up and down use non-monotonic Sum, never a counter.
//!
//! Metric names use the `molesignal_host_*` prefix.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::resource::HostResource;

/// Metric kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    /// Instantaneous value, no temporality/monotonic.
    Gauge,
    /// Monotonic or non-monotonic accumulated value.
    Sum,
}

/// Aggregation temporality (Sum only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Temporality {
    /// Cumulative interval since agent start / boot.
    Cumulative,
    /// Collector-computed interval delta.
    Delta,
}

/// Metric value.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MetricValue {
    Int(i64),
    Float(f64),
}

impl MetricValue {
    pub fn as_f64(self) -> f64 {
        match self {
            MetricValue::Int(v) => v as f64,
            MetricValue::Float(v) => v,
        }
    }
}

/// v1 metric record.
///
/// `name` is the canonical name (`molesignal_host_*`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricRecord {
    /// Canonical metric name, e.g. `molesignal_host_loadavg_1m`.
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub kind: MetricKind,
    /// Required for Sum; always `None` for Gauge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporality: Option<Temporality>,
    /// Whether the Sum is monotonic (kernel counters are).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monotonic: Option<bool>,
    pub value: MetricValue,
    /// Low-cardinality labels; high-cardinality container/process fields are
    /// separately budgeted.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Point time (unix nanos).
    pub time_unix_nano: i64,
    /// Cumulative interval start / Delta interval start. Always `None` for
    /// Gauge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_unix_nano: Option<i64>,
    /// Entity resource the point belongs to.
    pub resource: HostResource,
}

impl MetricRecord {
    /// Build an instantaneous Gauge.
    pub fn gauge(
        name: impl Into<String>,
        description: impl Into<String>,
        value: MetricValue,
        time_unix_nano: i64,
        resource: HostResource,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            unit: None,
            kind: MetricKind::Gauge,
            temporality: None,
            monotonic: None,
            value,
            labels: BTreeMap::new(),
            time_unix_nano,
            start_time_unix_nano: None,
            resource,
        }
    }

    /// Build a cumulative Sum (kernel counters etc.).
    pub fn cumulative_sum(
        name: impl Into<String>,
        description: impl Into<String>,
        value: MetricValue,
        monotonic: bool,
        time_unix_nano: i64,
        start_time_unix_nano: i64,
        resource: HostResource,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            unit: None,
            kind: MetricKind::Sum,
            temporality: Some(Temporality::Cumulative),
            monotonic: Some(monotonic),
            value,
            labels: BTreeMap::new(),
            time_unix_nano,
            start_time_unix_nano: Some(start_time_unix_nano),
            resource,
        }
    }

    /// Build a Delta Sum (collector-computed interval delta).
    pub fn delta_sum(
        name: impl Into<String>,
        description: impl Into<String>,
        value: MetricValue,
        monotonic: bool,
        interval_start_unix_nano: i64,
        time_unix_nano: i64,
        resource: HostResource,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            unit: None,
            kind: MetricKind::Sum,
            temporality: Some(Temporality::Delta),
            monotonic: Some(monotonic),
            value,
            labels: BTreeMap::new(),
            time_unix_nano,
            start_time_unix_nano: Some(interval_start_unix_nano),
            resource,
        }
    }

    /// Validate semantic invariants:
    /// - Gauge must not carry temporality/monotonic/start time;
    /// - Sum must carry temporality and start time;
    /// - Delta start time must be strictly before the point time;
    /// - Cumulative start time must not be after the point time.
    pub fn validate(&self) -> Result<(), MetricError> {
        match self.kind {
            MetricKind::Gauge => {
                if self.temporality.is_some() || self.monotonic.is_some() {
                    return Err(MetricError::GaugeWithAggregation(self.name.clone()));
                }
                if self.start_time_unix_nano.is_some() {
                    return Err(MetricError::GaugeWithStartTime(self.name.clone()));
                }
            }
            MetricKind::Sum => {
                let (temporality, start) = match (self.temporality, self.start_time_unix_nano) {
                    (Some(t), Some(s)) => (t, s),
                    _ => {
                        return Err(MetricError::SumMissingAggregation(self.name.clone()));
                    }
                };
                if start > self.time_unix_nano {
                    return Err(MetricError::InvalidTimeInterval(self.name.clone()));
                }
                if temporality == Temporality::Delta && start == self.time_unix_nano {
                    return Err(MetricError::EmptyDeltaInterval(self.name.clone()));
                }
            }
        }
        if self.name.is_empty() {
            return Err(MetricError::EmptyName);
        }
        Ok(())
    }
}

/// Metric record validation errors (actionable, point at the offending field).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MetricError {
    #[error("gauge `{0}` must not carry temporality/monotonic")]
    GaugeWithAggregation(String),
    #[error("gauge `{0}` must not carry start_time_unix_nano")]
    GaugeWithStartTime(String),
    #[error("sum `{0}` requires temporality and start_time_unix_nano")]
    SumMissingAggregation(String),
    #[error("sum `{0}` has start_time_unix_nano after time_unix_nano")]
    InvalidTimeInterval(String),
    #[error("delta sum `{0}` has an empty interval (start == point time)")]
    EmptyDeltaInterval(String),
    #[error("metric name must not be empty")]
    EmptyName,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::HostResource;

    fn resource() -> HostResource {
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
    }

    #[test]
    fn gauge_rejects_aggregation() {
        let mut record = MetricRecord::gauge(
            "molesignal_host_loadavg_1m",
            "loadavg",
            MetricValue::Float(0.5),
            1_000,
            resource(),
        );
        record.temporality = Some(Temporality::Cumulative);
        assert_eq!(
            record.validate(),
            Err(MetricError::GaugeWithAggregation(
                "molesignal_host_loadavg_1m".into()
            ))
        );
    }

    #[test]
    fn cumulative_sum_round_trip_and_validate() {
        let record = MetricRecord::cumulative_sum(
            "molesignal_host_vmstat_pgfault",
            "total pgfault",
            MetricValue::Int(42),
            true,
            2_000,
            1_000,
            resource(),
        );
        record.validate().expect("valid cumulative sum");

        let json = serde_json::to_string(&record).expect("serialize");
        let decoded: MetricRecord = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(record, decoded);
    }

    #[test]
    fn delta_requires_non_empty_interval() {
        let record = MetricRecord::delta_sum(
            "molesignal_host_netdev_rx_bytes_delta",
            "delta",
            MetricValue::Int(10),
            true,
            1_000,
            1_000,
            resource(),
        );
        assert_eq!(
            record.validate(),
            Err(MetricError::EmptyDeltaInterval(
                "molesignal_host_netdev_rx_bytes_delta".into()
            ))
        );
    }
}
