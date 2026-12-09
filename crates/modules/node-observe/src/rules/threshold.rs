//! Absolute + delta thresholds and trigger scoring (shared by the
//! cpuidle, cpusys and dload rules).
//!
//! A dimension triggers when its value is strictly above the absolute
//! threshold and, when a delta threshold is set, its change since the last
//! sample is strictly above the delta threshold (equal values do not
//! trigger). The score is the summed excess; across dimensions the highest
//! triggering score wins.

/// One dimension's thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Threshold {
    pub absolute: i64,
    /// `None`: absolute-only (dload).
    pub delta: Option<i64>,
}

impl Threshold {
    pub const fn absolute(absolute: i64) -> Self {
        Self {
            absolute,
            delta: None,
        }
    }

    pub const fn with_delta(absolute: i64, delta: i64) -> Self {
        Self {
            absolute,
            delta: Some(delta),
        }
    }

    /// Trigger score of one sample (`None`: not triggering).
    pub fn score(&self, value: i64, delta: i64) -> Option<i64> {
        if value <= self.absolute {
            return None;
        }
        let excess = value - self.absolute;
        match self.delta {
            None => Some(excess),
            Some(limit) if delta > limit => Some(excess + delta - limit),
            Some(_) => None,
        }
    }
}

/// Highest score over `(threshold, value, delta)` dimensions; `None` when
/// no dimension triggers.
pub fn max_score<'a>(
    dimensions: impl IntoIterator<Item = (&'a Threshold, i64, i64)>,
) -> Option<i64> {
    dimensions
        .into_iter()
        .filter_map(|(threshold, value, delta)| threshold.score(value, delta))
        .max()
}

/// Validate a percentage threshold.
pub fn validate_percent(name: &str, value: i64) -> Result<(), String> {
    if (0..=100).contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{name}: percentage must be between 0 and 100, got {value}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both absolute and delta must exceed (thresholds 45 / delta 20).
    #[test]
    fn absolute_and_delta_must_both_exceed() {
        let t = Threshold::with_delta(45, 20);
        assert_eq!(t.score(52, 25), Some(7 + 5), "both exceed");
        assert_eq!(t.score(52, 10), None, "only usage exceeds");
        assert_eq!(t.score(40, 25), None, "only delta exceeds");
        assert_eq!(t.score(45, 20), None, "values equal thresholds");
    }

    /// Score is the triggering maximum: user 80/45 over 75/40 -> 10;
    /// system and total below their thresholds do not trigger.
    #[test]
    fn multi_dimension_score_is_the_triggering_maximum() {
        let user = Threshold::with_delta(75, 40);
        let system = Threshold::with_delta(45, 20);
        let total = Threshold::with_delta(90, 50);
        assert_eq!(
            max_score([(&user, 80, 45), (&system, 0, 0), (&total, 0, 0)]),
            Some(10)
        );
        assert_eq!(
            max_score([(&user, 80, 45), (&system, 60, 30), (&total, 0, 0)]),
            Some(25),
            "system scores 15 + 10"
        );
        assert_eq!(max_score([(&user, 10, 0), (&system, 0, 0)]), None);
    }

    /// Absolute-only threshold, boundary excluded.
    #[test]
    fn absolute_only_threshold() {
        let t = Threshold::absolute(5);
        assert_eq!(t.score(6, 0), Some(1));
        assert_eq!(t.score(5, 0), None, "threshold boundary is not exceeded");
        assert_eq!(t.score(6, -100), Some(1), "delta ignored");
    }

    #[test]
    fn percent_validation() {
        assert!(validate_percent("user", 0).is_ok());
        assert!(validate_percent("user", 100).is_ok());
        assert!(validate_percent("user", 101).unwrap_err().contains("user"));
        assert!(validate_percent("user", -1).is_err());
    }
}
