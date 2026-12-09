//! PromQL `rate` / `irate` / `increase` semantics, mirrored from the
//! MoleSignal query engine so the agent can lock down the query result of
//! every metric it emits without depending on a running intake.
//!
//! This is a pure, dependency-free mirror of the query engine's rate-window
//! logic. It encodes exactly four query-time semantics (the temporality x
//! monotonic quadrant), the cumulative-counter reset rule, the non-monotonic
//! signed-delta rule, and the DELTA sum/irate rules. Gauge metrics carry no
//! temporality and never participate in a rate-like function.
//!
//! The mirror exists so the four metric classes the agent emits — Gauge,
//! cumulative counter, DELTA, non-monotonic Sum — have a fixed, testable
//! `rate`/`irate`/`increase` result after server-side compaction, including
//! counter reset, mixed temporality and same-timestamp replay.

use crate::metric::{MetricRecord, Temporality};

/// Query-time semantics of one sample: the temporality x monotonic quadrant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateSemantics {
    /// Cumulative monotonic Sum (kernel counter that only grows).
    CumulativeCounter,
    /// Cumulative non-monotonic Sum (total that can go up and down).
    CumulativeGauge,
    /// Delta monotonic Sum (collector-computed interval delta).
    DeltaCounter,
    /// Delta non-monotonic Sum.
    DeltaGauge,
}

impl RateSemantics {
    /// Map OTLP aggregation fields to the query-time quadrant. Mirrors the
    /// query engine: `monotonic = None` is treated as monotonic — only an
    /// explicit `false` marks a non-monotonic total.
    pub fn from_components(temporality: Option<Temporality>, monotonic: Option<bool>) -> Self {
        match (temporality, monotonic) {
            (Some(Temporality::Cumulative), Some(false)) => Self::CumulativeGauge,
            (Some(Temporality::Delta), Some(false)) => Self::DeltaGauge,
            (Some(Temporality::Delta), _) => Self::DeltaCounter,
            (Some(Temporality::Cumulative), _) => Self::CumulativeCounter,
            // Gauge (no temporality) is not rate-able; the engine's default
            // metadata is cumulative counter, but rate functions only ever
            // apply to Sum metrics.
            (None, _) => Self::CumulativeCounter,
        }
    }

    fn is_delta(self) -> bool {
        matches!(self, Self::DeltaCounter | Self::DeltaGauge)
    }

    fn is_monotonic(self) -> bool {
        matches!(self, Self::CumulativeCounter | Self::DeltaCounter)
    }
}

/// One sample plus its query-time semantics.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SamplePoint {
    /// Point time in Unix nanoseconds.
    pub ts_ns: i64,
    pub value: f64,
    pub semantics: RateSemantics,
    /// Delta interval start in Unix nanoseconds; unused for cumulative.
    pub start_time_ns: Option<i64>,
}

impl SamplePoint {
    /// Convert an emitted metric record into a rate-able sample. Gauges (no
    /// temporality) yield `None`: rate functions only apply to Sum metrics.
    pub fn from_record(record: &MetricRecord) -> Option<Self> {
        let temporality = record.temporality?;
        Some(Self {
            ts_ns: record.time_unix_nano,
            value: record.value.as_f64(),
            semantics: RateSemantics::from_components(Some(temporality), record.monotonic),
            start_time_ns: record.start_time_unix_nano,
        })
    }
}

/// The three rate-like query functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateFunc {
    /// `rate(v[range])`: per-second average over the window.
    Rate,
    /// `increase(v[range])`: total delta over the window.
    Increase,
    /// `irate(v[range])`: per-second rate from the last two samples.
    Irate,
}

/// Compute a rate-like function over a time-ascending window of samples.
/// `range_secs` is the query range width (clamped to >= 1s, matching the
/// engine). Returns `None` when the window has too few samples or no finite
/// transition to measure.
pub fn rate_like(func: RateFunc, samples: &[SamplePoint], range_secs: f64) -> Option<f64> {
    let range_secs = range_secs.max(1.0);
    let (samples, semantics) = semantic_suffix(samples);
    if semantics.is_delta() {
        delta_rate_value(func, samples, semantics.is_monotonic(), range_secs)
    } else {
        cumulative_rate_value(func, samples, semantics.is_monotonic(), range_secs)
    }
}

/// Convenience: rate-like over a time-ascending series of emitted records.
/// Gauges are skipped; an empty rate-able window yields `None`.
pub fn rate_like_over_records(
    func: RateFunc,
    records: &[MetricRecord],
    range_secs: f64,
) -> Option<f64> {
    let samples: Vec<SamplePoint> = records
        .iter()
        .filter_map(SamplePoint::from_record)
        .collect();
    rate_like(func, &samples, range_secs)
}

/// Keep only the latest contiguous run of identical semantics so a temporality
/// change is not mistaken for either a counter reset or a DELTA sample.
fn semantic_suffix(samples: &[SamplePoint]) -> (&[SamplePoint], RateSemantics) {
    if samples.is_empty() {
        return (samples, RateSemantics::CumulativeCounter);
    }
    let semantics = samples[samples.len() - 1].semantics;
    let mut start = samples.len() - 1;
    while start > 0 && samples[start - 1].semantics == semantics {
        start -= 1;
    }
    (&samples[start..], semantics)
}

fn cumulative_rate_value(
    func: RateFunc,
    samples: &[SamplePoint],
    monotonic: bool,
    range_secs: f64,
) -> Option<f64> {
    if samples.len() < 2 {
        return None;
    }
    let samples = match func {
        RateFunc::Irate => &samples[samples.len() - 2..],
        RateFunc::Rate | RateFunc::Increase => samples,
    };
    let first_ts = samples.first()?.ts_ns;
    let last_ts = samples.last()?.ts_ns;
    if last_ts <= first_ts {
        return None;
    }
    let delta = if monotonic {
        counter_delta(samples)?
    } else {
        signed_delta(samples)?
    };
    match func {
        RateFunc::Rate => Some(delta / range_secs),
        RateFunc::Irate => {
            let elapsed_secs = (last_ts - first_ts) as f64 / 1_000_000_000.0;
            Some(delta / elapsed_secs.max(1e-9))
        }
        RateFunc::Increase => Some(delta),
    }
}

fn delta_rate_value(
    func: RateFunc,
    samples: &[SamplePoint],
    monotonic: bool,
    range_secs: f64,
) -> Option<f64> {
    match func {
        RateFunc::Rate | RateFunc::Increase => {
            let mut seen = false;
            let delta = samples
                .iter()
                .filter_map(|s| {
                    if s.value.is_finite() && (!monotonic || s.value >= 0.0) {
                        seen = true;
                        Some(s.value)
                    } else {
                        None
                    }
                })
                .sum::<f64>();
            if !seen {
                return None;
            }
            match func {
                RateFunc::Rate => Some(delta / range_secs),
                _ => Some(delta),
            }
        }
        RateFunc::Irate => delta_irate(samples, monotonic),
    }
}

fn delta_irate(samples: &[SamplePoint], monotonic: bool) -> Option<f64> {
    for index in (0..samples.len()).rev() {
        let s = samples[index];
        if !s.value.is_finite() || (monotonic && s.value < 0.0) {
            continue;
        }
        let start = s
            .start_time_ns
            .filter(|start| *start < s.ts_ns)
            .or_else(|| {
                samples[..index]
                    .iter()
                    .rev()
                    .map(|previous| previous.ts_ns)
                    .find(|previous| *previous < s.ts_ns)
            })?;
        let elapsed_secs = (s.ts_ns - start) as f64 / 1_000_000_000.0;
        return Some(s.value / elapsed_secs.max(1e-9));
    }
    None
}

fn signed_delta(samples: &[SamplePoint]) -> Option<f64> {
    let mut iter = samples.iter().copied().filter(|s| s.value.is_finite());
    let first = iter.next()?;
    let mut previous_ts = first.ts_ns;
    let mut last_value = first.value;
    let mut transitions = 0usize;
    for s in iter {
        if s.ts_ns <= previous_ts {
            continue;
        }
        previous_ts = s.ts_ns;
        last_value = s.value;
        transitions += 1;
    }
    (transitions > 0).then_some(last_value - first.value)
}

/// Counter reset handling shared by cumulative `rate`, `irate` and `increase`.
fn counter_delta(samples: &[SamplePoint]) -> Option<f64> {
    let mut iter = samples.iter().copied().filter(|s| s.value.is_finite());
    let first = iter.next()?;
    let mut previous_ts = first.ts_ns;
    let mut previous_value = first.value;
    let mut delta = 0.0;
    let mut transitions = 0usize;

    for s in iter {
        if s.ts_ns <= previous_ts {
            continue;
        }
        delta += if s.value >= previous_value {
            s.value - previous_value
        } else {
            s.value.max(0.0)
        };
        previous_ts = s.ts_ns;
        previous_value = s.value;
        transitions += 1;
    }

    (transitions > 0).then_some(delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::HostResource;

    fn resource() -> HostResource {
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0")
    }

    fn sample(ts_ns: i64, value: f64, semantics: RateSemantics) -> SamplePoint {
        SamplePoint {
            ts_ns,
            value,
            semantics,
            start_time_ns: None,
        }
    }

    fn delta_sample(ts_ns: i64, value: f64, start_ns: i64) -> SamplePoint {
        SamplePoint {
            ts_ns,
            value,
            semantics: RateSemantics::DeltaCounter,
            start_time_ns: Some(start_ns),
        }
    }

    const S: i64 = 1_000_000_000; // one second in nanos

    #[test]
    fn semantics_quadrant_maps_monotonic_none_to_monotonic() {
        assert_eq!(
            RateSemantics::from_components(Some(Temporality::Cumulative), Some(true)),
            RateSemantics::CumulativeCounter
        );
        assert_eq!(
            RateSemantics::from_components(Some(Temporality::Cumulative), None),
            RateSemantics::CumulativeCounter
        );
        assert_eq!(
            RateSemantics::from_components(Some(Temporality::Cumulative), Some(false)),
            RateSemantics::CumulativeGauge
        );
        assert_eq!(
            RateSemantics::from_components(Some(Temporality::Delta), Some(true)),
            RateSemantics::DeltaCounter
        );
        assert_eq!(
            RateSemantics::from_components(Some(Temporality::Delta), None),
            RateSemantics::DeltaCounter
        );
        assert_eq!(
            RateSemantics::from_components(Some(Temporality::Delta), Some(false)),
            RateSemantics::DeltaGauge
        );
    }

    #[test]
    fn gauge_record_is_not_rateable() {
        let record = MetricRecord::gauge(
            "molesignal_host_loadavg_load1",
            "d",
            crate::metric::MetricValue::Float(0.5),
            1_000,
            resource(),
        );
        assert!(SamplePoint::from_record(&record).is_none());
    }

    #[test]
    fn cumulative_counter_rate_increase_irate() {
        let samples = [
            sample(0, 100.0, RateSemantics::CumulativeCounter),
            sample(10 * S, 150.0, RateSemantics::CumulativeCounter),
            sample(20 * S, 160.0, RateSemantics::CumulativeCounter),
        ];
        assert_eq!(rate_like(RateFunc::Increase, &samples, 10.0), Some(60.0));
        assert_eq!(rate_like(RateFunc::Rate, &samples, 10.0), Some(6.0));
        // irate uses only the last two samples: (160-150)/10s.
        assert_eq!(rate_like(RateFunc::Irate, &samples, 10.0), Some(1.0));
    }

    #[test]
    fn cumulative_counter_reset_is_split_into_new_run() {
        let samples = [
            sample(0, 100.0, RateSemantics::CumulativeCounter),
            sample(10 * S, 150.0, RateSemantics::CumulativeCounter),
            sample(20 * S, 50.0, RateSemantics::CumulativeCounter), // reset
            sample(30 * S, 80.0, RateSemantics::CumulativeCounter),
        ];
        // 50 + (reset: 50) + 30.
        assert_eq!(rate_like(RateFunc::Increase, &samples, 10.0), Some(130.0));
    }

    #[test]
    fn non_monotonic_sum_uses_signed_delta() {
        let samples = [
            sample(0, 100.0, RateSemantics::CumulativeGauge),
            sample(10 * S, 120.0, RateSemantics::CumulativeGauge),
            sample(20 * S, 90.0, RateSemantics::CumulativeGauge),
        ];
        assert_eq!(rate_like(RateFunc::Increase, &samples, 10.0), Some(-10.0));
    }

    #[test]
    fn delta_sum_rate_increase_and_irate() {
        let samples = [
            delta_sample(10 * S, 10.0, 0),
            delta_sample(20 * S, 20.0, 10 * S),
            delta_sample(30 * S, 5.0, 20 * S),
        ];
        // rate/increase sum every delta value.
        assert_eq!(rate_like(RateFunc::Increase, &samples, 10.0), Some(35.0));
        assert_eq!(rate_like(RateFunc::Rate, &samples, 10.0), Some(3.5));
        // irate uses the last sample's value over its interval start.
        // last sample: value 5, start 20s, ts 30s -> elapsed 10s.
        assert_eq!(rate_like(RateFunc::Irate, &samples, 10.0), Some(0.5));
    }

    #[test]
    fn mixed_temporality_uses_latest_contiguous_semantics() {
        let mut samples = vec![
            sample(0, 100.0, RateSemantics::CumulativeCounter),
            sample(10 * S, 150.0, RateSemantics::CumulativeCounter),
        ];
        samples.push(delta_sample(20 * S, 10.0, 10 * S));
        samples.push(delta_sample(30 * S, 20.0, 20 * S));
        // The latest contiguous run is the two DELTA samples: 10 + 20.
        assert_eq!(rate_like(RateFunc::Increase, &samples, 10.0), Some(30.0));
    }

    #[test]
    fn same_timestamp_replay_does_not_double_count() {
        let samples = [
            sample(0, 100.0, RateSemantics::CumulativeCounter),
            sample(10 * S, 150.0, RateSemantics::CumulativeCounter),
            sample(10 * S, 150.0, RateSemantics::CumulativeCounter), // replay
            sample(20 * S, 160.0, RateSemantics::CumulativeCounter),
        ];
        assert_eq!(rate_like(RateFunc::Increase, &samples, 10.0), Some(60.0));
    }

    #[test]
    fn window_with_too_few_samples_yields_none() {
        let samples = [sample(0, 100.0, RateSemantics::CumulativeCounter)];
        assert_eq!(rate_like(RateFunc::Increase, &samples, 10.0), None);
        assert_eq!(rate_like(RateFunc::Rate, &[], 10.0), None);
    }

    #[test]
    fn records_to_rate_like_skips_gauges() {
        let records = vec![
            MetricRecord::cumulative_sum(
                "molesignal_host_vmstat_pgfault",
                "d",
                crate::metric::MetricValue::Int(100),
                true,
                0,
                0,
                resource(),
            ),
            MetricRecord::cumulative_sum(
                "molesignal_host_vmstat_pgfault",
                "d",
                crate::metric::MetricValue::Int(150),
                true,
                10 * S,
                0,
                resource(),
            ),
        ];
        assert_eq!(
            rate_like_over_records(RateFunc::Increase, &records, 10.0),
            Some(50.0)
        );
    }
}
