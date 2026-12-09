//! Include/exclude regex filter for metric keys, device names and mount
//! points, used by `memory_vmstat`, `memory_events`, `netstat`, `netdev`,
//! `netdev_qdisc` and `mountpoint_perm`.
//!
//! Semantics: patterns are RE2-syntax regexes (the `regex` crate) matched
//! **unanchored** (a search, not a full match), so `^(lo)|(docker\w*)$`
//! keeps its alternation quirks; an empty pattern is no rule; a value must
//! match the include rule (when set) and must not match the exclude rule
//! (when set) — exclude wins.

use regex::Regex;

/// A compiled include/exclude pair; the default matches everything.
#[derive(Debug, Clone, Default)]
pub struct ValueFilter {
    include: Option<Regex>,
    exclude: Option<Regex>,
}

impl ValueFilter {
    /// Compile a pair; blank strings are "no rule". An invalid pattern is
    /// an error naming which side it came from.
    pub fn new(include: &str, exclude: &str) -> Result<Self, String> {
        let compile = |side: &str, p: &str| -> Result<Option<Regex>, String> {
            if p.is_empty() {
                return Ok(None);
            }
            Regex::new(p)
                .map(Some)
                .map_err(|e| format!("{side} pattern {p:?}: {e}"))
        };
        Ok(Self {
            include: compile("include", include)?,
            exclude: compile("exclude", exclude)?,
        })
    }

    /// Whether `value` passes the filter.
    pub fn matches(&self, value: &str) -> bool {
        if let Some(re) = &self.include
            && !re.is_match(value)
        {
            return false;
        }
        !self.exclude.as_ref().is_some_and(|re| re.is_match(value))
    }

    /// Whether any rule is configured.
    pub fn is_active(&self) -> bool {
        self.include.is_some() || self.exclude.is_some()
    }
}

/// Shipped default patterns, applied when the corresponding filter is not
/// configured.
pub mod defaults {
    /// Device exclusion for `netdev` and `netdev_qdisc`.
    pub const NETDEV_DEVICE_EXCLUDED: &str = r"^(lo)|(docker\w*)|(veth\w*)$";
    /// Host `/proc/vmstat` key inclusion.
    pub const VMSTAT_INCLUDED_ON_HOST: &str = "allocstall|nr_active_anon|nr_active_file|nr_boost_pages|nr_dirty|nr_free_pages|nr_inactive_anon|nr_inactive_file|nr_kswapd_boost|nr_mlock|nr_shmem|nr_slab_reclaimable|nr_slab_unreclaimable|nr_unevictable|nr_writeback|numa_pages_migrated|pgdeactivate|pgrefill|pgscan_direct|pgscan_kswapd|pgsteal_direct|pgsteal_kswapd";
    /// vmstat key exclusion (host and containers).
    pub const VMSTAT_EXCLUDED: &str = "total";
    /// Container `memory.stat` key inclusion.
    pub const VMSTAT_INCLUDED_ON_CONTAINER: &str = "active_anon|active_file|dirty|inactive_anon|inactive_file|pgdeactivate|pgrefill|pgscan_direct|pgscan_kswapd|pgsteal_direct|pgsteal_kswapd|shmem|unevictable|writeback|pgscan_globaldirect|pgscan_globalkswapd|pgscan_cswapd|pgsteal_cswapd|pgsteal_globaldirect|pgsteal_globalkswapd";
    /// `memory.events` key inclusion.
    pub const MEMORY_EVENTS_INCLUDED: &str = "watermark_inc|watermark_dec";
    /// Mount point inclusion.
    pub const MOUNTPOINTS_INCLUDED: &str = "(^/home$)|(^/$)|(^/boot$)";
}

#[cfg(test)]
mod tests {
    use super::defaults::*;
    use super::*;

    #[test]
    fn default_and_blank_match_everything() {
        assert!(ValueFilter::default().matches("anything"));
        let f = ValueFilter::new("", "").unwrap();
        assert!(!f.is_active());
        assert!(f.matches(""));
    }

    #[test]
    fn include_is_an_unanchored_search() {
        let f = ValueFilter::new("pgscan_direct", "").unwrap();
        assert!(f.matches("pgscan_direct"));
        assert!(
            f.matches("pgscan_direct_throttle"),
            "matching is an unanchored search"
        );
        assert!(!f.matches("pgsteal_direct"));
    }

    #[test]
    fn exclude_wins_over_include() {
        let f = ValueFilter::new(VMSTAT_INCLUDED_ON_CONTAINER, VMSTAT_EXCLUDED).unwrap();
        assert!(f.matches("active_anon"));
        assert!(
            !f.matches("total_active_anon"),
            "cgroup v1 hierarchical totals"
        );
        assert!(!f.matches("pgfault"));
    }

    #[test]
    fn default_netdev_exclusion_keeps_its_alternation() {
        let f = ValueFilter::new("", NETDEV_DEVICE_EXCLUDED).unwrap();
        for dropped in ["lo", "docker0", "veth1a2b", "loopback9"] {
            assert!(!f.matches(dropped), "{dropped}");
        }
        for kept in ["eth0", "ens3", "bond4", "enp1s0f0"] {
            assert!(f.matches(kept), "{kept}");
        }
    }

    #[test]
    fn default_mountpoint_and_memory_event_patterns() {
        let m = ValueFilter::new(MOUNTPOINTS_INCLUDED, "").unwrap();
        assert!(m.matches("/") && m.matches("/home") && m.matches("/boot"));
        assert!(!m.matches("/boot/efi") && !m.matches("/var"));
        let e = ValueFilter::new(MEMORY_EVENTS_INCLUDED, "").unwrap();
        assert!(e.matches("watermark_inc") && !e.matches("oom_kill"));
    }

    #[test]
    fn invalid_pattern_names_its_side() {
        let err = ValueFilter::new("", "eth(0").unwrap_err();
        assert!(err.starts_with("exclude pattern"), "{err}");
        assert!(
            ValueFilter::new("[bad", "")
                .unwrap_err()
                .starts_with("include")
        );
    }
}
