//! Domain records -> OTLP protobuf encoding.
//!
//! Pure functions (no IO, no runtime): the mapping follows the MoleSignal
//! OTLP storage contract (`docs/otlp-metrics.md` in the main repo) and the
//! intake flattening rules — resource/scope/record attributes become
//! queryable fields, `metric_*` reserved metadata comes from the standard
//! OTLP Metric fields, and event bodies are sent as structured KV lists so
//! the intake stores them as nested JSON.

use std::collections::BTreeMap;

use host_observe::event::HostEvent;
use host_observe::metric::{MetricKind, MetricRecord, MetricValue, Temporality};
use host_observe::resource::HostResource;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, KeyValueList};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, Gauge, Metric, NumberDataPoint, ResourceMetrics, Sum,
};
use opentelemetry_proto::tonic::resource::v1::Resource;

/// Instrumentation scope name (the agent, not the collector; collector is an
/// attribute).
const SCOPE_NAME: &str = "molesignal-node-agent";

fn kv(key: &str, value: AnyValue) -> KeyValue {
    KeyValue {
        key: key.to_string(),
        value: Some(value),
    }
}

fn kv_str(key: &str, value: &str) -> KeyValue {
    kv(
        key,
        AnyValue {
            value: Some(
                opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(
                    value.to_string(),
                ),
            ),
        },
    )
}

fn kv_int(key: &str, value: i64) -> KeyValue {
    kv(
        key,
        AnyValue {
            value: Some(opentelemetry_proto::tonic::common::v1::any_value::Value::IntValue(value)),
        },
    )
}

/// Resource attributes from the v1 resource contract (`host.*`, `os.*`,
/// `k8s.*`, `container.*`, `process.*`, `service.*`). Absent optional
/// context is skipped, never sent as empty strings.
fn resource_attributes(resource: &HostResource) -> Vec<KeyValue> {
    let mut attrs = vec![
        kv_str("host.id", &resource.host_id),
        kv_str("host.name", &resource.host_name),
        kv_str("host.arch", &resource.host_arch),
        kv_str("os.type", &resource.os_type),
        kv_str("os.version", &resource.os_version),
        kv_str("kernel.version", &resource.kernel_version),
        kv_str("service.name", &resource.agent.service_name),
        kv_str("service.version", &resource.agent.service_version),
    ];
    if let Some(boot_id) = &resource.host_boot_id {
        attrs.push(kv_str("host.boot.id", boot_id));
    }
    if let Some(region) = &resource.cloud_region {
        attrs.push(kv_str("cloud.region", region));
    }
    if let Some(k8s) = &resource.kubernetes {
        if let Some(v) = &k8s.cluster_name {
            attrs.push(kv_str("k8s.cluster.name", v));
        }
        if let Some(v) = &k8s.node_name {
            attrs.push(kv_str("k8s.node.name", v));
        }
        if let Some(v) = &k8s.namespace_name {
            attrs.push(kv_str("k8s.namespace.name", v));
        }
        if let Some(v) = &k8s.pod_uid {
            attrs.push(kv_str("k8s.pod.uid", v));
        }
        if let Some(v) = &k8s.pod_name {
            attrs.push(kv_str("k8s.pod.name", v));
        }
        if let Some(v) = &k8s.container_name {
            attrs.push(kv_str("k8s.container.name", v));
        }
    }
    if let Some(c) = &resource.container {
        if let Some(v) = &c.id {
            attrs.push(kv_str("container.id", v));
        }
        if let Some(v) = &c.name {
            attrs.push(kv_str("container.name", v));
        }
        if let Some(v) = &c.runtime {
            attrs.push(kv_str("container.runtime", v));
        }
    }
    if let Some(p) = &resource.process {
        if let Some(pid) = p.pid {
            attrs.push(kv_int("process.pid", pid));
        }
        if let Some(v) = &p.executable_name {
            attrs.push(kv_str("process.executable.name", v));
        }
        if let Some(v) = &p.command {
            attrs.push(kv_str("process.command", v));
        }
    }
    attrs
}

fn labels_to_attributes(labels: &BTreeMap<String, String>) -> Vec<KeyValue> {
    labels.iter().map(|(k, v)| kv_str(k, v)).collect()
}

/// Encode one Gauge / Sum record into one `Metric`.
fn encode_metric(record: &MetricRecord) -> Metric {
    let name = record.name.as_str();
    let data_point = NumberDataPoint {
        attributes: labels_to_attributes(&record.labels),
        start_time_unix_nano: record.start_time_unix_nano.unwrap_or(0) as u64,
        time_unix_nano: record.time_unix_nano as u64,
        value: match record.value {
            MetricValue::Int(v) => {
                Some(opentelemetry_proto::tonic::metrics::v1::number_data_point::Value::AsInt(v))
            }
            MetricValue::Float(v) => {
                Some(opentelemetry_proto::tonic::metrics::v1::number_data_point::Value::AsDouble(v))
            }
        },
        exemplars: Vec::new(),
        flags: 0,
    };

    let data = match record.kind {
        MetricKind::Gauge => opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(Gauge {
            data_points: vec![data_point],
        }),
        MetricKind::Sum => opentelemetry_proto::tonic::metrics::v1::metric::Data::Sum(Sum {
            data_points: vec![data_point],
            aggregation_temporality: match record.temporality {
                Some(Temporality::Delta) => AggregationTemporality::Delta as i32,
                _ => AggregationTemporality::Cumulative as i32,
            },
            is_monotonic: record.monotonic.unwrap_or(false),
        }),
    };

    Metric {
        name: name.to_string(),
        description: record.description.clone(),
        unit: record.unit.clone().unwrap_or_default(),
        data: Some(data),
        ..Default::default()
    }
}

/// Encode a metric batch into `ResourceMetrics`, grouped by resource so each
/// distinct entity lands in its own resource scope.
pub fn metrics_to_resource_metrics(records: &[MetricRecord]) -> Vec<ResourceMetrics> {
    let mut by_resource: BTreeMap<String, (HostResource, Vec<&MetricRecord>)> = BTreeMap::new();
    for record in records {
        let key = serde_json::to_string(&record.resource).unwrap_or_default();
        by_resource
            .entry(key)
            .or_insert_with(|| (record.resource.clone(), Vec::new()))
            .1
            .push(record);
    }

    by_resource
        .into_values()
        .map(|(resource, records)| ResourceMetrics {
            resource: Some(Resource {
                attributes: resource_attributes(&resource),
                dropped_attributes_count: 0,
            }),
            scope_metrics: vec![opentelemetry_proto::tonic::metrics::v1::ScopeMetrics {
                scope: Some(
                    opentelemetry_proto::tonic::common::v1::InstrumentationScope {
                        name: SCOPE_NAME.to_string(),
                        ..Default::default()
                    },
                ),
                metrics: records.iter().map(|r| encode_metric(r)).collect(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .collect()
}

/// Encode a JSON body into a structured KV list (nested AnyValue), so the
/// intake stores it as nested JSON instead of an opaque string.
fn json_to_kvlist(value: &serde_json::Value) -> AnyValue {
    use opentelemetry_proto::tonic::common::v1::any_value::Value as Av;

    fn any(value: &serde_json::Value) -> AnyValue {
        let value = match value {
            serde_json::Value::Null => Av::StringValue(String::new()),
            serde_json::Value::Bool(b) => Av::BoolValue(*b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Av::IntValue(i)
                } else {
                    Av::DoubleValue(n.as_f64().unwrap_or(0.0))
                }
            }
            serde_json::Value::String(s) => Av::StringValue(s.clone()),
            serde_json::Value::Array(items) => {
                Av::ArrayValue(opentelemetry_proto::tonic::common::v1::ArrayValue {
                    values: items.iter().map(any).collect(),
                })
            }
            serde_json::Value::Object(map) => Av::KvlistValue(KeyValueList {
                values: map
                    .iter()
                    .map(|(k, v)| KeyValue {
                        key: k.clone(),
                        value: Some(any(v)),
                    })
                    .collect(),
            }),
        };
        AnyValue { value: Some(value) }
    }
    any(value)
}

/// Encode one event into its OTLP `LogRecord`.
fn encode_log_record(event: &HostEvent) -> LogRecord {
    let mut attributes = vec![
        kv_int("event.schema_version", event.schema_version as i64),
        kv_str("event.id", &event.id.to_string()),
        kv_str("event.name", &event.name),
        kv_str("event.kind", &event.kind.to_string()),
        kv_str("event.domain", &event.domain.to_string()),
    ];
    if let Some(collector) = &event.collector_name {
        attributes.push(kv_str("molesignal.collector.name", collector));
    }
    if let Some(task_id) = event.task_id {
        attributes.push(kv_str("molesignal.task.id", &task_id.to_string()));
    }

    LogRecord {
        time_unix_nano: event.time_unix_nano as u64,
        observed_time_unix_nano: event.observed_time_unix_nano as u64,
        severity_number: event.severity.as_number(),
        severity_text: event.severity.as_text().to_string(),
        body: Some(json_to_kvlist(&event.body)),
        attributes,
        ..Default::default()
    }
}

/// Encode an event batch into `ResourceLogs`, grouped by resource.
pub fn events_to_resource_logs(events: &[HostEvent]) -> Vec<ResourceLogs> {
    let mut by_resource: BTreeMap<String, (HostResource, Vec<&HostEvent>)> = BTreeMap::new();
    for event in events {
        let key = serde_json::to_string(&event.resource).unwrap_or_default();
        by_resource
            .entry(key)
            .or_insert_with(|| (event.resource.clone(), Vec::new()))
            .1
            .push(event);
    }

    by_resource
        .into_values()
        .map(|(resource, events)| ResourceLogs {
            resource: Some(Resource {
                attributes: resource_attributes(&resource),
                dropped_attributes_count: 0,
            }),
            scope_logs: vec![ScopeLogs {
                scope: Some(
                    opentelemetry_proto::tonic::common::v1::InstrumentationScope {
                        name: SCOPE_NAME.to_string(),
                        ..Default::default()
                    },
                ),
                log_records: events.iter().map(|e| encode_log_record(e)).collect(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use host_observe::event::{EventDomain, EventKind, Severity};
    use uuid::Uuid;

    fn resource() -> HostResource {
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
    }

    #[test]
    fn gauge_encodes_without_temporality() {
        let record = MetricRecord::gauge(
            "molesignal_host_loadavg_load1",
            "1-minute load average",
            MetricValue::Float(0.52),
            1_000,
            resource(),
        );
        let rms = metrics_to_resource_metrics(&[record]);
        assert_eq!(rms.len(), 1);
        let metric = &rms[0].scope_metrics[0].metrics[0];
        assert_eq!(metric.name, "molesignal_host_loadavg_load1");
        assert!(matches!(
            metric.data,
            Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(_))
        ));

        let attrs = rms[0].resource.as_ref().unwrap().attributes.clone();
        let key = |k: &str| {
            attrs
                .iter()
                .find(|a| a.key == k)
                .unwrap_or_else(|| panic!("missing attribute {k}"))
                .value
                .clone()
                .unwrap()
        };
        assert_eq!(key("host.id"), kv_str("host.id", "h").value.unwrap());
        assert_eq!(
            key("service.name"),
            kv_str("service.name", "molesignal-node-agent")
                .value
                .unwrap()
        );
    }

    #[test]
    fn cumulative_sum_encodes_temporality_and_monotonicity() {
        let record = MetricRecord::cumulative_sum(
            "molesignal_host_vmstat_pgfault",
            "total pgfault",
            MetricValue::Int(42),
            true,
            2_000,
            1_000,
            resource(),
        );
        let rms = metrics_to_resource_metrics(&[record]);
        let metric = &rms[0].scope_metrics[0].metrics[0];
        let opentelemetry_proto::tonic::metrics::v1::metric::Data::Sum(sum) =
            metric.data.as_ref().unwrap()
        else {
            panic!("expected sum");
        };
        assert!(sum.is_monotonic);
        assert_eq!(
            sum.aggregation_temporality,
            AggregationTemporality::Cumulative as i32
        );
        let point = &sum.data_points[0];
        assert_eq!(point.start_time_unix_nano, 1_000);
        assert_eq!(point.time_unix_nano, 2_000);
    }

    #[test]
    fn delta_sum_encodes_delta_temporality() {
        let record = MetricRecord::delta_sum(
            "molesignal_host_netdev_rx_delta",
            "delta",
            MetricValue::Int(10),
            true,
            1_000,
            2_000,
            resource(),
        );
        let rms = metrics_to_resource_metrics(&[record]);
        let metric = &rms[0].scope_metrics[0].metrics[0];
        let opentelemetry_proto::tonic::metrics::v1::metric::Data::Sum(sum) =
            metric.data.as_ref().unwrap()
        else {
            panic!("expected sum");
        };
        assert!(sum.is_monotonic);
        assert_eq!(
            sum.aggregation_temporality,
            AggregationTemporality::Delta as i32
        );
    }

    #[test]
    fn non_monotonic_sum_encodes_monotonic_false() {
        let record = MetricRecord::cumulative_sum(
            "molesignal_host_some_total",
            "total",
            MetricValue::Int(42),
            false,
            2_000,
            1_000,
            resource(),
        );
        let rms = metrics_to_resource_metrics(&[record]);
        let metric = &rms[0].scope_metrics[0].metrics[0];
        let opentelemetry_proto::tonic::metrics::v1::metric::Data::Sum(sum) =
            metric.data.as_ref().unwrap()
        else {
            panic!("expected sum");
        };
        assert!(!sum.is_monotonic);
        assert_eq!(
            sum.aggregation_temporality,
            AggregationTemporality::Cumulative as i32
        );
    }

    #[test]
    fn batch_groups_by_resource() {
        let a = MetricRecord::gauge("m1", "d", MetricValue::Int(1), 1_000, resource());
        let mut b = a.clone();
        b.resource.host_id = "other-host".into();
        b.name = "m2".into();
        let rms = metrics_to_resource_metrics(&[a, b]);
        assert_eq!(rms.len(), 2, "one ResourceMetrics per distinct resource");
    }

    #[test]
    fn event_encodes_structured_body_and_contract_attributes() {
        let event = HostEvent {
            schema_version: 1,
            id: Uuid::now_v7(),
            domain: EventDomain::HostKernel,
            name: "oom".into(),
            kind: EventKind::Anomaly,
            severity: Severity::Error,
            time_unix_nano: 1_000,
            observed_time_unix_nano: 1_100,
            body: serde_json::json!({"victim_pid": 1337, "victim_comm": "oom-alloc"}),
            collector_name: Some("oom".into()),
            task_id: None,
            resource: resource(),
        };
        let rls = events_to_resource_logs(&[event]);
        assert_eq!(rls.len(), 1);
        let lr = &rls[0].scope_logs[0].log_records[0];
        assert_eq!(lr.time_unix_nano, 1_000);
        assert_eq!(lr.observed_time_unix_nano, 1_100);
        assert_eq!(lr.severity_text, "ERROR");
        // Body is a KV list: nested JSON on the intake side.
        let body = lr.body.as_ref().expect("body present");
        let opentelemetry_proto::tonic::common::v1::any_value::Value::KvlistValue(kvs) =
            body.value.as_ref().expect("kvlist body")
        else {
            panic!("body must be a structured KV list");
        };
        assert!(kvs.values.iter().any(|kv| kv.key == "victim_pid"));
        // Contract attributes survive as queryable fields.
        let attr = |k: &str| {
            lr.attributes
                .iter()
                .find(|a| a.key == k)
                .unwrap_or_else(|| panic!("missing attribute {k}"))
        };
        assert_eq!(attr("event.name").value, kv_str("event.name", "oom").value);
        assert_eq!(
            attr("molesignal.collector.name").value,
            kv_str("molesignal.collector.name", "oom").value
        );
    }
}
