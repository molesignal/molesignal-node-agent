//! Agent self-monitoring counters: per-collector duration/error and
//! global tick/record accounting, keyed only by the low-cardinality collector
//! name — never org/host/container, so the counters stay bounded and safe to
//! export as first-class metrics.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Cumulative self-monitoring state. All maps are keyed by collector name
/// (a fixed, low-cardinality set from the capability manifest).
#[derive(Debug, Default)]
pub struct SelfMonitoring {
    started: Option<Instant>,
    /// Total ticks executed.
    pub ticks: u64,
    /// Ticks realigned past their deadline (the scheduler's missed-tick).
    pub missed_ticks: u64,
    /// Records produced across all collectors.
    pub records_collected: u64,
    /// Cumulative per-collector tick duration, in microseconds.
    pub collector_duration_us: BTreeMap<String, u64>,
    /// Cumulative per-collector tick failures.
    pub collector_errors: BTreeMap<String, u64>,
}

/// A point-in-time snapshot for logging/export (owned, no interior state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfMonitoringSnapshot {
    pub uptime_secs: u64,
    pub ticks: u64,
    pub missed_ticks: u64,
    pub records_collected: u64,
    pub collectors: Vec<CollectorMetric>,
}

/// One collector's rolled-up counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorMetric {
    pub name: String,
    pub duration_us: u64,
    pub errors: u64,
}

impl SelfMonitoring {
    pub fn new() -> Self {
        Self {
            started: Some(Instant::now()),
            ..Default::default()
        }
    }

    /// Record one collector tick (its duration and record count); a failed
    /// tick is recorded separately so errors stay visible.
    pub fn record_tick(&mut self, collector: &str, duration: Duration, records: usize) {
        self.ticks += 1;
        self.records_collected += records as u64;
        *self
            .collector_duration_us
            .entry(collector.to_string())
            .or_default() += duration.as_micros() as u64;
    }

    pub fn record_error(&mut self, collector: &str) {
        *self
            .collector_errors
            .entry(collector.to_string())
            .or_default() += 1;
    }

    pub fn record_missed_tick(&mut self) {
        self.missed_ticks += 1;
    }

    /// Snapshot for logging/export. `uptime_secs` is monotonic (from the
    /// scheduler's clock), never wall time.
    pub fn snapshot(&self) -> SelfMonitoringSnapshot {
        let uptime_secs = self.started.map(|s| s.elapsed().as_secs()).unwrap_or(0);
        let mut names: BTreeSet<String> = BTreeSet::new();
        names.extend(self.collector_duration_us.keys().cloned());
        names.extend(self.collector_errors.keys().cloned());
        SelfMonitoringSnapshot {
            uptime_secs,
            ticks: self.ticks,
            missed_ticks: self.missed_ticks,
            records_collected: self.records_collected,
            collectors: names
                .into_iter()
                .map(|name| CollectorMetric {
                    duration_us: self.collector_duration_us.get(&name).copied().unwrap_or(0),
                    errors: self.collector_errors.get(&name).copied().unwrap_or(0),
                    name,
                })
                .collect(),
        }
    }
}

use std::collections::BTreeSet;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_roll_up_by_low_cardinality_collector_name() {
        let mut mon = SelfMonitoring::new();
        mon.record_tick("loadavg", Duration::from_millis(2), 3);
        mon.record_tick("loadavg", Duration::from_millis(3), 3);
        mon.record_tick("oom", Duration::from_millis(1), 0);
        mon.record_error("oom");

        let snap = mon.snapshot();
        assert_eq!(snap.ticks, 3);
        assert_eq!(snap.records_collected, 6);
        assert_eq!(snap.collectors.len(), 2);

        let loadavg = snap
            .collectors
            .iter()
            .find(|c| c.name == "loadavg")
            .unwrap();
        assert_eq!(loadavg.duration_us, 5000);
        assert_eq!(loadavg.errors, 0);

        let oom = snap.collectors.iter().find(|c| c.name == "oom").unwrap();
        assert_eq!(oom.duration_us, 1000);
        assert_eq!(oom.errors, 1);
    }

    #[test]
    fn missed_ticks_are_counted_separately() {
        let mut mon = SelfMonitoring::new();
        mon.record_missed_tick();
        mon.record_missed_tick();
        assert_eq!(mon.snapshot().missed_ticks, 2);
    }
}
