//! Clock-safe percentages from cumulative counters (used by the cpuidle
//! rule).
//!
//! Counters are microseconds of a resource (CPU time); a sample at
//! monotonic time `at` turns the counter deltas into percent of
//! `capacity` (cores). The first sample only seeds; the second yields
//! percentages with a zero delta; later samples also yield the change
//! since the previous percentages. A counter going backwards (reset,
//! cgroup recreated) or a non-positive / sub-microsecond elapsed time
//! discards the percentages instead of producing garbage.

use std::time::Duration;

/// Percentages of one sample and their change since the previous one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rates<const N: usize> {
    pub percent: [i64; N],
    pub delta: [i64; N],
}

/// Per-entity counter state for `N` dimensions.
#[derive(Debug, Clone, Default)]
pub struct CounterRates<const N: usize> {
    previous: Option<([u64; N], Duration)>,
    last_percent: Option<[i64; N]>,
}

impl<const N: usize> CounterRates<N> {
    pub fn new() -> Self {
        Self {
            previous: None,
            last_percent: None,
        }
    }

    /// Forget everything (entity identity changed).
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Feed one sample; `at` is a monotonic timestamp.
    pub fn update(&mut self, counters: [u64; N], capacity: f64, at: Duration) -> Option<Rates<N>> {
        let previous = self.previous.replace((counters, at));
        let (prev_counters, prev_at) = previous?;
        let rolled_back = counters.iter().zip(&prev_counters).any(|(c, p)| c < p);
        let elapsed_us = at.checked_sub(prev_at).map(|d| d.as_micros()).unwrap_or(0);
        if rolled_back || elapsed_us == 0 || capacity <= 0.0 {
            self.last_percent = None;
            return None;
        }
        let mut percent = [0i64; N];
        for i in 0..N {
            let delta = (counters[i] - prev_counters[i]) as f64;
            percent[i] = (delta * 100.0 / elapsed_us as f64 / capacity) as i64;
        }
        let delta = match self.last_percent.replace(percent) {
            Some(last) => std::array::from_fn(|i| percent[i] - last[i]),
            None => [0; N],
        };
        Some(Rates { percent, delta })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    /// Seed, then percentages, then deltas (user/system/total, 0.5 cores).
    #[test]
    fn seeds_then_percent_then_delta() {
        let mut r = CounterRates::<3>::new();
        assert_eq!(r.update([0, 0, 0], 0.5, s(100)), None, "first sample seeds");
        let second = r.update([250_000, 100_000, 500_000], 0.5, s(101)).unwrap();
        assert_eq!(second.percent, [50, 20, 100]);
        assert_eq!(second.delta, [0, 0, 0], "first percentages: zero delta");
        let third = r.update([300_000, 100_000, 600_000], 0.5, s(102)).unwrap();
        assert_eq!(third.percent, [10, 0, 20]);
        assert_eq!(third.delta, [-40, -20, -80]);
    }

    /// Invalid samples discard the percentages and reseed.
    #[test]
    fn invalid_samples_discard_the_percentages() {
        let start = s(100);
        for (name, first, second, second_at) in [
            (
                "counter rollback",
                [100, 50, 200],
                [10, 5, 20],
                start + s(1),
            ),
            ("zero elapsed time", [0, 0, 0], [10, 0, 10], start),
            (
                "sub-microsecond",
                [0, 0, 0],
                [10, 0, 10],
                start + Duration::from_nanos(1),
            ),
        ] {
            let mut r = CounterRates::<3>::new();
            r.update([0, 0, 0], 1.0, start - s(2));
            r.update([0, 0, 0], 1.0, start - s(1));
            r.update(first, 1.0, start);
            assert_eq!(r.update(second, 1.0, second_at), None, "{name}");
            // The invalid sample re-seeds: the next valid one has no
            // percentages history, so its delta is zero.
            let next = r.update(second, 1.0, second_at + s(1)).unwrap();
            assert_eq!(next.delta, [0, 0, 0], "{name}: history discarded");
        }
    }

    #[test]
    fn monotonic_time_going_backwards_is_invalid() {
        let mut r = CounterRates::<1>::new();
        r.update([0], 1.0, s(10));
        assert_eq!(r.update([10], 1.0, s(9)), None);
    }

    #[test]
    fn non_positive_capacity_is_invalid() {
        let mut r = CounterRates::<1>::new();
        r.update([0], 0.0, s(1));
        assert_eq!(r.update([10], 0.0, s(2)), None);
    }
}
