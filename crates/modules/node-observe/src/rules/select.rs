//! Trace target selection: the highest
//! score wins, ties go to the lexicographically smallest key, and keys in
//! cooldown are skipped.

use std::time::Duration;

use super::cooldown::Cooldown;

/// Pick the key to trace among `(key, score)` candidates at monotonic
/// time `now`; `None` when every candidate is cooling down.
pub fn select_target<K, I>(candidates: I, cooldown: &Cooldown, now: Duration) -> Option<(K, i64)>
where
    K: AsRef<str> + Ord,
    I: IntoIterator<Item = (K, i64)>,
{
    candidates
        .into_iter()
        .filter(|(key, _)| cooldown.ready(key.as_ref(), now))
        .fold(None, |best: Option<(K, i64)>, (key, score)| match best {
            Some((best_key, best_score))
                if best_score > score || (best_score == score && best_key <= key) =>
            {
                Some((best_key, best_score))
            }
            _ => Some((key, score)),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    /// b (score higher) wins; equal scores go to the smallest key.
    #[test]
    fn highest_score_wins_ties_go_to_the_smallest_key() {
        let cooldown = Cooldown::new(s(1800));
        assert_eq!(
            select_target(vec![("a", 30), ("b", 50)], &cooldown, s(100)),
            Some(("b", 50))
        );
        assert_eq!(
            select_target(vec![("b", 50), ("a", 50)], &cooldown, s(100)),
            Some(("a", 50))
        );
        assert_eq!(
            select_target(Vec::<(&str, i64)>::new(), &cooldown, s(100)),
            None
        );
    }

    /// Keys still in cooldown are not selected.
    #[test]
    fn cooling_keys_are_skipped() {
        let mut cooldown = Cooldown::new(s(30 * 60));
        cooldown.trigger("b", s(100));
        let at_29min = s(100 + 29 * 60);
        assert_eq!(
            select_target(vec![("a", 10), ("b", 50)], &cooldown, at_29min),
            Some(("a", 10)),
            "b is cooling down"
        );
        let at_30min = s(100 + 30 * 60);
        assert_eq!(
            select_target(vec![("a", 10), ("b", 50)], &cooldown, at_30min),
            Some(("b", 50)),
            "cooldown elapsed exactly at the interval"
        );
    }
}
