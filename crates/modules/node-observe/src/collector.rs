//! Collector domain types and port.

use host_observe::event::HostEvent;
use host_observe::metric::MetricRecord;

/// Stable collector identifier (`loadavg`, `oom`, ...), named identically to
/// the capability manifest entries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CollectorId(String);

impl CollectorId {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CollectorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Collector output category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectorKind {
    /// Metric collector.
    Metric,
    /// Kernel event tracer.
    Event,
    /// AutoTracing rule.
    AutotracingRule,
    /// On-demand tool.
    Tool,
    /// Profile sampling.
    Profile,
}

/// One tick of collector output: metrics or events (profiles go through the
/// artifact channel).
#[derive(Debug, Clone, PartialEq)]
pub enum CollectedRecord {
    Metric(MetricRecord),
    Event(HostEvent),
    /// An encoded profile for the profile intake (boxed: payloads are large).
    Profile(Box<crate::pprof::ProfileUpload>),
}

impl From<MetricRecord> for CollectedRecord {
    fn from(record: MetricRecord) -> Self {
        CollectedRecord::Metric(record)
    }
}

impl From<HostEvent> for CollectedRecord {
    fn from(event: HostEvent) -> Self {
        CollectedRecord::Event(event)
    }
}

/// Collector port: collectors produce domain types only and never depend on
/// concrete platform/BPF/exporter implementations; platform, probe and export
/// capabilities are injected through traits. Scheduling and failure isolation
/// are the runtime's job (independent degradation: a missing optional
/// dependency only becomes degraded/unsupported).
pub trait Collector: std::fmt::Debug + Send + Sync {
    /// Stable identifier, identical to the capability manifest name.
    fn id(&self) -> &CollectorId;

    fn kind(&self) -> CollectorKind;

    /// Run one collection pass. An empty output means no data this tick
    /// (allowed). Errors are expressed via the return type and isolated by
    /// the scheduler, counted into self-monitoring.
    fn tick(&mut self) -> Vec<CollectedRecord>;
}

/// Placeholder collector: empty output, used for registry and assembly tests.
#[derive(Debug)]
pub struct NoopCollector {
    id: CollectorId,
    kind: CollectorKind,
}

impl NoopCollector {
    pub fn new(id: impl Into<String>, kind: CollectorKind) -> Self {
        Self {
            id: CollectorId::new(id),
            kind,
        }
    }
}

impl Collector for NoopCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        self.kind
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_id_display_and_eq() {
        let a = CollectorId::new("loadavg");
        let b = CollectorId::new("loadavg");
        assert_eq!(a, b);
        assert_eq!(a.to_string(), "loadavg");
        assert_eq!(a.as_str(), "loadavg");
    }
}
