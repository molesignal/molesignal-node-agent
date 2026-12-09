//! Monotonic tick scheduler.
//!
//! Scheduling is anchored to `std::time::Instant` (a monotonic clock), never
//! wall time, so a clock jump cannot produce a negative interval or a bogus
//! DELTA. A missed tick (the previous tick overran its interval) realigns to
//! the next boundary instead of bursting a backlog — a slow collector must
//! not accumulate unbounded catch-up work.

use std::time::{Duration, Instant};

/// Fixed-interval scheduler with monotonic anchoring and a no-catch-up
/// missed-tick policy.
pub struct Scheduler {
    interval: Duration,
    /// Next instant a tick is due; `None` means "tick immediately".
    next_due: Option<Instant>,
}

impl Scheduler {
    pub fn new(interval: Duration) -> Self {
        Self::new_at(interval, Instant::now())
    }

    /// Construct with an explicit "now" (tests inject a fixed instant).
    /// The first tick waits one interval: a just-started agent responds to
    /// SIGTERM immediately (before the first export can block on a slow or
    /// unreachable intake and hold the shutdown window).
    pub fn new_at(interval: Duration, now: Instant) -> Self {
        Self {
            interval,
            next_due: Some(now + interval),
        }
    }

    /// Whether a tick is due at `now`. On a due tick, the next deadline is
    /// set to `now + interval` — a late call does not burst a backlog of
    /// missed ticks, it just realigns forward.
    pub fn tick_due(&mut self, now: Instant) -> bool {
        let due = match self.next_due {
            None => true,
            Some(next) => now >= next,
        };
        if due {
            self.next_due = Some(now + self.interval);
        }
        due
    }

    /// Time to sleep until the next tick (never negative).
    pub fn time_until_next(&self, now: Instant) -> Duration {
        self.next_due
            .map(|next| next.saturating_duration_since(now))
            .unwrap_or(Duration::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_tick_waits_one_interval() {
        let start = Instant::now();
        let mut sched = Scheduler::new_at(Duration::from_secs(1), start);
        assert!(!sched.tick_due(start), "first tick waits one interval");
        assert!(sched.tick_due(start + Duration::from_secs(1)));
    }

    #[test]
    fn ticks_are_interval_spaced() {
        let start = Instant::now();
        let mut sched = Scheduler::new_at(Duration::from_secs(1), start);
        assert!(!sched.tick_due(start));
        assert!(!sched.tick_due(start + Duration::from_millis(500)));
        assert!(sched.tick_due(start + Duration::from_secs(1)));
        assert!(!sched.tick_due(start + Duration::from_millis(1500)));
        assert!(sched.tick_due(start + Duration::from_secs(2)));
    }

    #[test]
    fn missed_tick_realigns_without_catching_up() {
        let start = Instant::now();
        let mut sched = Scheduler::new_at(Duration::from_secs(1), start);
        assert!(sched.tick_due(start + Duration::from_secs(1)));

        // A slow tick: the next check happens 3.5 intervals after the first
        // due point. It is due exactly once, then realigns forward.
        let late = start + Duration::from_millis(4500);
        assert!(sched.tick_due(late));
        assert!(!sched.tick_due(late + Duration::from_millis(1)));
        // Next tick is one full interval after the realigned point.
        assert!(sched.tick_due(late + Duration::from_secs(1)));
    }

    #[test]
    fn time_until_next_is_never_negative() {
        let start = Instant::now();
        let mut sched = Scheduler::new_at(Duration::from_secs(1), start);
        sched.tick_due(start + Duration::from_secs(1));
        // Already past the deadline: zero, not a negative duration.
        assert_eq!(
            sched.time_until_next(start + Duration::from_secs(3)),
            Duration::ZERO
        );
    }
}
