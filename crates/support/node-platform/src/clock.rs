//! Kernel monotonic time -> wall-clock time.
//!
//! BPF programs stamp events with `bpf_ktime_get_ns()` (CLOCK_MONOTONIC)
//! at the moment they happen; collectors drain perf buffers once per tick,
//! so stamping at drain time would put every event up to one collection
//! interval late. [`MonotonicToWall`] samples the current
//! `CLOCK_REALTIME - CLOCK_MONOTONIC` offset and maps kernel timestamps
//! onto Unix time; the offset only drifts by NTP slew since the event.

/// One sampled `CLOCK_REALTIME - CLOCK_MONOTONIC` offset (sample it once
/// per drain and convert every event of that drain with it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonotonicToWall {
    /// Wall-clock now, ns since the Unix epoch.
    now_unix_ns: i64,
    /// Monotonic now, ns.
    now_mono_ns: i64,
}

// `time_t` / `c_long` are i32 on some 32-bit targets: keep the widening.
#[allow(clippy::useless_conversion)]
fn clock_ns(clock: libc::clockid_t) -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes into the provided timespec.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return 0;
    }
    i64::from(ts.tv_sec)
        .saturating_mul(1_000_000_000)
        .saturating_add(i64::from(ts.tv_nsec))
}

impl MonotonicToWall {
    /// Sample both clocks now.
    pub fn sample() -> Self {
        // Monotonic first: the realtime read follows within nanoseconds.
        let now_mono_ns = clock_ns(libc::CLOCK_MONOTONIC);
        let now_unix_ns = clock_ns(libc::CLOCK_REALTIME);
        Self {
            now_unix_ns,
            now_mono_ns,
        }
    }

    /// Fixed clocks (tests).
    pub fn at(now_unix_ns: i64, now_mono_ns: i64) -> Self {
        Self {
            now_unix_ns,
            now_mono_ns,
        }
    }

    /// The sampled wall-clock time (the drain's observed time).
    pub fn now_unix_ns(&self) -> i64 {
        self.now_unix_ns
    }

    /// The sampled monotonic time (what `bpf_ktime_get_ns()` returned at
    /// the sample; fixtures build kernel timestamps from it).
    pub fn now_monotonic_ns(&self) -> u64 {
        u64::try_from(self.now_mono_ns).unwrap_or(0)
    }

    /// Unix time of a kernel monotonic timestamp. A missing (0) or future
    /// timestamp, which a correct probe never produces, falls back to the
    /// sampled now so a bad record cannot carry a bogus time.
    pub fn to_unix_ns(self, mono_ns: u64) -> i64 {
        let Ok(mono) = i64::try_from(mono_ns) else {
            return self.now_unix_ns;
        };
        if mono == 0 || mono > self.now_mono_ns {
            return self.now_unix_ns;
        }
        self.now_unix_ns - (self.now_mono_ns - mono)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_monotonic_onto_wall_clock() {
        let clock = MonotonicToWall::at(1_700_000_000_000_000_000, 50_000_000_000);
        // 4.4 s before the drain.
        assert_eq!(
            clock.to_unix_ns(45_600_000_000),
            1_700_000_000_000_000_000 - 4_400_000_000
        );
        assert_eq!(clock.to_unix_ns(50_000_000_000), 1_700_000_000_000_000_000);
    }

    #[test]
    fn missing_or_future_timestamps_fall_back_to_now() {
        let clock = MonotonicToWall::at(1_700_000_000_000_000_000, 50_000_000_000);
        assert_eq!(clock.to_unix_ns(0), clock.now_unix_ns());
        assert_eq!(clock.to_unix_ns(60_000_000_000), clock.now_unix_ns());
        assert_eq!(clock.to_unix_ns(u64::MAX), clock.now_unix_ns());
    }

    #[test]
    fn sampled_clocks_agree_with_system_time() {
        let clock = MonotonicToWall::sample();
        let system = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i64;
        assert!((system - clock.now_unix_ns()).abs() < 1_000_000_000);
        let mono_now = clock_ns(libc::CLOCK_MONOTONIC) as u64;
        // A timestamp taken after the sample is "future": clamps to now.
        assert_eq!(clock.to_unix_ns(mono_now + 1_000), clock.now_unix_ns());
    }
}
