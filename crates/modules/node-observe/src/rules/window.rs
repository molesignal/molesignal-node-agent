//! Sliding window and burst detection (used by the memburst rule).
//!
//! The window keeps the last `len` samples; once full, each new sample is
//! compared with the oldest one still in the window (`len - 1` samples
//! back). A burst is `current >= ratio * oldest` and `current >= floor`.

use std::collections::VecDeque;

/// Fixed-length sample window.
#[derive(Debug, Clone)]
pub struct SlidingWindow {
    len: usize,
    samples: VecDeque<f64>,
}

impl SlidingWindow {
    /// `len >= 2` (a window of one has nothing to compare with).
    pub fn new(len: usize) -> Result<Self, String> {
        if len < 2 {
            return Err(format!(
                "sliding window length must be at least 2, got {len}"
            ));
        }
        Ok(Self {
            len,
            samples: VecDeque::with_capacity(len),
        })
    }

    /// Record a sample; returns the oldest sample in the window once full.
    pub fn push(&mut self, value: f64) -> Option<f64> {
        if self.samples.len() == self.len {
            self.samples.pop_front();
        }
        self.samples.push_back(value);
        (self.samples.len() == self.len).then(|| self.samples[0])
    }

    pub fn is_full(&self) -> bool {
        self.samples.len() == self.len
    }

    pub fn clear(&mut self) {
        self.samples.clear();
    }
}

/// Growth over the window (growth percent + absolute floor).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BurstRule {
    /// `1 + growth_percent / 100`.
    pub ratio: f64,
    /// Minimum absolute value for a burst to count.
    pub floor: f64,
}

impl BurstRule {
    pub fn from_percent(growth_percent: f64, floor: f64) -> Self {
        Self {
            ratio: 1.0 + growth_percent / 100.0,
            floor,
        }
    }

    pub fn is_burst(&self, current: f64, oldest: f64) -> bool {
        current >= self.ratio * oldest && current >= self.floor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_with_the_sample_len_minus_one_back() {
        let mut w = SlidingWindow::new(3).unwrap();
        assert_eq!(w.push(1.0), None);
        assert_eq!(w.push(2.0), None);
        assert_eq!(w.push(3.0), Some(1.0), "full: oldest is two samples back");
        assert_eq!(w.push(4.0), Some(2.0));
        assert!(w.is_full());
        w.clear();
        assert_eq!(w.push(5.0), None);
        assert!(SlidingWindow::new(1).is_err());
    }

    /// Defaults: 100 % growth (doubling) with a floor of 70 % of MemTotal.
    #[test]
    fn burst_needs_growth_and_floor() {
        let mem_total = 1000.0;
        let rule = BurstRule::from_percent(100.0, 0.70 * mem_total);
        assert!(rule.is_burst(800.0, 400.0), "doubled and above the floor");
        assert!(!rule.is_burst(800.0, 401.0), "below ratio");
        assert!(!rule.is_burst(600.0, 300.0), "doubled but below the floor");
        assert!(rule.is_burst(700.0, 350.0), "boundaries are inclusive");
    }
}
