//! Network-device allowlist shared by the netdev collectors.
//!
//! Patterns are full-match regular expressions (`^(?:pattern)$`), so a
//! literal name such as `eth0` keeps exact-match behaviour and `eth.*`
//! selects a family. A configured list that is empty matches **no**
//! device. An explicit "unconfigured" state matches every device: a fixed
//! example list (`eth0`, `eth1`, ...) does not fit modern interface
//! naming, and an unset option must not silently disable a collector.

use regex::Regex;

/// Which network devices a collector covers.
#[derive(Debug, Clone, Default)]
pub enum DeviceFilter {
    /// Unconfigured: every device.
    #[default]
    All,
    /// Configured list: devices matching any pattern (empty list: none).
    Patterns(Vec<Regex>),
}

impl DeviceFilter {
    /// Compile a configured pattern list. Blank entries are skipped; an
    /// invalid pattern is an error naming it.
    pub fn from_patterns<S: AsRef<str>>(patterns: &[S]) -> Result<Self, String> {
        patterns
            .iter()
            .map(AsRef::as_ref)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| Regex::new(&format!("^(?:{p})$")).map_err(|e| format!("pattern {p:?}: {e}")))
            .collect::<Result<Vec<_>, _>>()
            .map(DeviceFilter::Patterns)
    }

    /// Whether `device` is covered.
    pub fn matches(&self, device: &str) -> bool {
        match self {
            DeviceFilter::All => true,
            DeviceFilter::Patterns(patterns) => patterns.iter().any(|p| p.is_match(device)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfigured_matches_everything() {
        let filter = DeviceFilter::default();
        assert!(filter.matches("eth0"));
        assert!(filter.matches("enp3s0f1"));
    }

    #[test]
    fn literal_names_are_exact_matches() {
        let filter = DeviceFilter::from_patterns(&["eth0", "bond4"]).unwrap();
        assert!(filter.matches("eth0"));
        assert!(filter.matches("bond4"));
        assert!(!filter.matches("eth01"), "full match, not prefix");
        assert!(!filter.matches("veth0"), "full match, not suffix");
    }

    #[test]
    fn regex_patterns_select_families() {
        let filter = DeviceFilter::from_patterns(&["eth[0-9]+", "en.*"]).unwrap();
        assert!(filter.matches("eth12"));
        assert!(filter.matches("enp3s0"));
        assert!(!filter.matches("lo"));
    }

    #[test]
    fn configured_empty_list_matches_nothing() {
        let filter = DeviceFilter::from_patterns(&["", "  "]).unwrap();
        assert!(!filter.matches("eth0"), "empty list = no devices");
    }

    #[test]
    fn invalid_pattern_is_rejected_with_its_text() {
        let err = DeviceFilter::from_patterns(&["eth(0"]).unwrap_err();
        assert!(err.contains("eth(0"), "{err}");
    }
}
