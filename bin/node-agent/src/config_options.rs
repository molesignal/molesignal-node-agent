//! Per-collector options (event tracer and metric collector knobs), read
//! from `MS_*` env vars like the rest of the config.
//!
//! Device lists (`MS_NETDEV_EVENTS_DEVICES`, `MS_NETDEV_HW_DEVICES`,
//! `MS_NETDEV_DCB_DEVICES`) are comma-separated full-match regexes (a
//! pattern therefore cannot contain `,`). Unset means every device; set to
//! an empty value means no device.
//!
//! Include/exclude filters are one unanchored regex each, see
//! [`VALUE_PATTERNS`]. They default to the shipped patterns, which keep the
//! series set focused; set one to an empty value to drop that rule (an
//! empty rule lets everything pass).
//!
//! `MS_DROPWATCH_FILTER` is a tcpdump-subset expression (default `tcp`);
//! an empty value reports every drop.
//!
//! `MS_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS`: direct reclaim runs longer
//! than this become `memory_reclaim` events (default 900 ms).
//!
//! Continuous native profiling (`profile_native`) is off unless
//! `MS_PROFILING_CPU_ENABLED=true` (on-CPU sampling) and / or
//! `MS_PROFILING_OFFCPU_ENABLED=true` (off-CPU tracing);
//! `MS_PROFILING_CPU_INTERVAL_SECS` (window, default 10),
//! `MS_PROFILING_CPU_FREQUENCY_HZ` (default 99),
//! `MS_PROFILING_CPU_MAX_WORKLOADS` (container profiles per window and
//! mode, default 32) and `MS_PROFILING_OFFCPU_MIN_DURATION_US` (default
//! 1000) tune it.

use std::time::Duration;

use node_observe::cpu_profile::continuous::ContinuousCpuConfig;
use node_observe::packet::filter::PacketFilter;
use node_observe::value_filter::defaults;
use node_observe::{DeviceFilter, ValueFilter};

use crate::config::ConfigError;

/// Default `dropwatch` packet filter.
pub const DEFAULT_DROPWATCH_FILTER: &str = "tcp";

/// Default `memory_reclaim_events` blocked threshold (900 ms).
pub const DEFAULT_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS: u64 = 900_000_000;

/// Collector-specific options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorOptionsSection {
    /// `dropwatch` packet filter expression.
    pub dropwatch_filter: String,
    /// `memory_reclaim_events` blocked threshold, ns.
    pub memory_reclaim_blocked_threshold_ns: u64,
    /// `netdev_events` device list.
    pub netdev_events_devices: Option<Vec<String>>,
    /// `netdev_hw` device list.
    pub netdev_hw_devices: Option<Vec<String>>,
    /// `netdev_dcb` device list.
    pub netdev_dcb_devices: Option<Vec<String>>,
    /// Include/exclude regexes, indexed like [`VALUE_PATTERNS`].
    pub value_patterns: [String; VALUE_PATTERNS.len()],
    /// Continuous profiling modes (both off by default), window and limits.
    pub profiling_cpu: ContinuousCpuConfig,
}

/// One include/exclude regex: env suffix (after `MS_`) and default (the
/// shipped pattern).
pub struct ValuePattern {
    pub env: &'static str,
    pub default: &'static str,
}

/// Which pattern; the discriminant indexes [`VALUE_PATTERNS`].
#[derive(Debug, Clone, Copy)]
pub enum Pattern {
    NetdevDeviceIncluded,
    NetdevDeviceExcluded,
    QdiscDeviceIncluded,
    QdiscDeviceExcluded,
    VmstatIncludedOnHost,
    VmstatExcludedOnHost,
    VmstatIncludedOnContainer,
    VmstatExcludedOnContainer,
    MemoryEventsIncluded,
    MemoryEventsExcluded,
    NetstatIncluded,
    NetstatExcluded,
    MountpointsIncluded,
}

const fn vp(env: &'static str, default: &'static str) -> ValuePattern {
    ValuePattern { env, default }
}

/// Every include/exclude regex, in [`Pattern`] order.
pub const VALUE_PATTERNS: [ValuePattern; 13] = [
    vp("NETDEV_DEVICE_INCLUDED", ""),
    vp("NETDEV_DEVICE_EXCLUDED", defaults::NETDEV_DEVICE_EXCLUDED),
    vp("QDISC_DEVICE_INCLUDED", ""),
    vp("QDISC_DEVICE_EXCLUDED", defaults::NETDEV_DEVICE_EXCLUDED),
    vp("VMSTAT_INCLUDED_ON_HOST", defaults::VMSTAT_INCLUDED_ON_HOST),
    vp("VMSTAT_EXCLUDED_ON_HOST", defaults::VMSTAT_EXCLUDED),
    vp(
        "VMSTAT_INCLUDED_ON_CONTAINER",
        defaults::VMSTAT_INCLUDED_ON_CONTAINER,
    ),
    vp("VMSTAT_EXCLUDED_ON_CONTAINER", defaults::VMSTAT_EXCLUDED),
    vp("MEMORY_EVENTS_INCLUDED", defaults::MEMORY_EVENTS_INCLUDED),
    vp("MEMORY_EVENTS_EXCLUDED", ""),
    vp("NETSTAT_INCLUDED", ""),
    vp("NETSTAT_EXCLUDED", ""),
    vp("MOUNTPOINTS_INCLUDED", defaults::MOUNTPOINTS_INCLUDED),
];

impl Default for CollectorOptionsSection {
    fn default() -> Self {
        Self {
            dropwatch_filter: DEFAULT_DROPWATCH_FILTER.to_string(),
            memory_reclaim_blocked_threshold_ns: DEFAULT_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS,
            netdev_events_devices: None,
            netdev_hw_devices: None,
            netdev_dcb_devices: None,
            value_patterns: VALUE_PATTERNS.map(|p| p.default.to_string()),
            profiling_cpu: ContinuousCpuConfig {
                oncpu: false,
                offcpu: false,
                ..ContinuousCpuConfig::default()
            },
        }
    }
}

/// (env suffix, config field) of each device list.
const DEVICE_LISTS: [(&str, &str); 3] = [
    (
        "NETDEV_EVENTS_DEVICES",
        "collector_options.netdev_events_devices",
    ),
    ("NETDEV_HW_DEVICES", "collector_options.netdev_hw_devices"),
    ("NETDEV_DCB_DEVICES", "collector_options.netdev_dcb_devices"),
];

impl CollectorOptionsSection {
    fn device_list_mut(&mut self, index: usize) -> &mut Option<Vec<String>> {
        match index {
            0 => &mut self.netdev_events_devices,
            1 => &mut self.netdev_hw_devices,
            _ => &mut self.netdev_dcb_devices,
        }
    }

    fn device_list(&self, index: usize) -> &Option<Vec<String>> {
        match index {
            0 => &self.netdev_events_devices,
            1 => &self.netdev_hw_devices,
            _ => &self.netdev_dcb_devices,
        }
    }

    /// Apply `MS_*` overrides (`get` takes the suffix after `MS_`);
    /// unparseable numbers and booleans become errors.
    pub(crate) fn apply_env(
        &mut self,
        get: &dyn Fn(&str) -> Option<String>,
        errors: &mut Vec<ConfigError>,
    ) {
        for (suffix, mode) in [
            ("PROFILING_CPU_ENABLED", &mut self.profiling_cpu.oncpu),
            ("PROFILING_OFFCPU_ENABLED", &mut self.profiling_cpu.offcpu),
        ] {
            if let Some(v) = get(suffix) {
                match v.trim().parse::<bool>() {
                    Ok(b) => *mode = b,
                    Err(_) => errors.push(ConfigError::new(
                        format!("MS_{suffix}"),
                        format!("must be `true` or `false` (got {v:?})"),
                    )),
                }
            }
        }
        let mut number = |suffix: &str| -> Option<u64> {
            let v = get(suffix)?;
            match v.trim().parse::<u64>() {
                Ok(n) => Some(n),
                Err(_) => {
                    errors.push(ConfigError::new(
                        format!("MS_{suffix}"),
                        format!("not a u64: {v:?}"),
                    ));
                    None
                }
            }
        };
        if let Some(n) = number("PROFILING_CPU_INTERVAL_SECS") {
            self.profiling_cpu.interval = Duration::from_secs(n);
        }
        if let Some(n) = number("PROFILING_CPU_FREQUENCY_HZ") {
            self.profiling_cpu.frequency_hz = n;
        }
        if let Some(n) = number("PROFILING_CPU_MAX_WORKLOADS") {
            self.profiling_cpu.max_workloads = n as usize;
        }
        if let Some(n) = number("PROFILING_OFFCPU_MIN_DURATION_US") {
            self.profiling_cpu.offcpu_min_duration = Duration::from_micros(n);
        }
        if let Some(n) = number("MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS") {
            self.memory_reclaim_blocked_threshold_ns = n;
        }
        if let Some(v) = get("DROPWATCH_FILTER") {
            self.dropwatch_filter = v.trim().to_string();
        }
        for (slot, pattern) in self.value_patterns.iter_mut().zip(&VALUE_PATTERNS) {
            if let Some(v) = get(pattern.env) {
                *slot = v.trim().to_string();
            }
        }
        for (index, (suffix, _)) in DEVICE_LISTS.iter().enumerate() {
            if let Some(v) = get(suffix) {
                *self.device_list_mut(index) = Some(
                    v.split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect(),
                );
            }
        }
    }

    /// Every pattern must compile; profiling limits must be in range.
    pub(crate) fn validate(&self, errors: &mut Vec<ConfigError>) {
        if self.profiling_enabled()
            && let Err(e) = self.profiling_cpu.validate()
        {
            errors.push(ConfigError::new("collector_options.profiling_cpu", e));
        }
        if self.memory_reclaim_blocked_threshold_ns == 0 {
            errors.push(ConfigError::new(
                "MS_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS",
                "must be > 0 (0 would report every direct reclaim)",
            ));
        }
        if let Err(e) = PacketFilter::compile(&self.dropwatch_filter) {
            errors.push(ConfigError::new(
                "collector_options.dropwatch_filter",
                format!("invalid filter expression: {e}"),
            ));
        }
        for (value, pattern) in self.value_patterns.iter().zip(&VALUE_PATTERNS) {
            if let Err(e) = ValueFilter::new(value, "") {
                errors.push(ConfigError::new(
                    format!("MS_{}", pattern.env),
                    format!("invalid regex: {e}"),
                ));
            }
        }
        for (index, (_, field)) in DEVICE_LISTS.iter().enumerate() {
            if let Some(list) = self.device_list(index)
                && let Err(e) = DeviceFilter::from_patterns(list)
            {
                errors.push(ConfigError::new(
                    *field,
                    format!("invalid device regex: {e}"),
                ));
            }
        }
    }

    fn filter(list: &Option<Vec<String>>) -> DeviceFilter {
        match list {
            // Validated at load; a failure here cannot happen at runtime.
            Some(patterns) => DeviceFilter::from_patterns(patterns).unwrap_or_default(),
            None => DeviceFilter::All,
        }
    }

    /// Continuous profiling has at least one mode on.
    pub fn profiling_enabled(&self) -> bool {
        self.profiling_cpu.oncpu || self.profiling_cpu.offcpu
    }

    /// Compiled dropwatch filter (validated at load).
    pub fn dropwatch_packet_filter(&self) -> PacketFilter {
        PacketFilter::compile(&self.dropwatch_filter)
            .unwrap_or_else(|_| PacketFilter::compile("").expect("empty filter"))
    }

    pub fn netdev_events_filter(&self) -> DeviceFilter {
        Self::filter(&self.netdev_events_devices)
    }

    pub fn netdev_hw_filter(&self) -> DeviceFilter {
        Self::filter(&self.netdev_hw_devices)
    }

    pub fn netdev_dcb_filter(&self) -> DeviceFilter {
        Self::filter(&self.netdev_dcb_devices)
    }

    /// Compiled include/exclude pair (validated at load).
    pub fn value_filter(&self, include: Pattern, exclude: Option<Pattern>) -> ValueFilter {
        let pattern = |p: Pattern| self.value_patterns[p as usize].as_str();
        ValueFilter::new(pattern(include), exclude.map_or("", pattern)).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_with_errors(vars: &[(&str, &str)]) -> (CollectorOptionsSection, Vec<ConfigError>) {
        let mut section = CollectorOptionsSection::default();
        let mut errors = Vec::new();
        section.apply_env(
            &|suffix| {
                vars.iter()
                    .find(|(k, _)| *k == suffix)
                    .map(|(_, v)| v.to_string())
            },
            &mut errors,
        );
        (section, errors)
    }

    fn apply(vars: &[(&str, &str)]) -> CollectorOptionsSection {
        let (section, errors) = apply_with_errors(vars);
        assert!(errors.is_empty(), "{errors:?}");
        section
    }

    #[test]
    fn value_filters_default_to_the_shipped_patterns() {
        let default = apply(&[]);
        let vmstat = default.value_filter(
            Pattern::VmstatIncludedOnHost,
            Some(Pattern::VmstatExcludedOnHost),
        );
        assert!(vmstat.matches("nr_free_pages") && !vmstat.matches("pgfault"));
        let netdev = default.value_filter(
            Pattern::NetdevDeviceIncluded,
            Some(Pattern::NetdevDeviceExcluded),
        );
        assert!(netdev.matches("eth0") && !netdev.matches("veth01"));
        let mounts = default.value_filter(Pattern::MountpointsIncluded, None);
        assert!(mounts.matches("/boot") && !mounts.matches("/var"));
        let netstat =
            default.value_filter(Pattern::NetstatIncluded, Some(Pattern::NetstatExcluded));
        assert!(!netstat.is_active(), "no netstat rule ships by default");

        // An empty value drops the rule; a set value replaces it.
        let custom = apply(&[
            ("VMSTAT_INCLUDED_ON_HOST", ""),
            ("NETSTAT_INCLUDED", "^TcpExt_"),
        ]);
        let vmstat = custom.value_filter(
            Pattern::VmstatIncludedOnHost,
            Some(Pattern::VmstatExcludedOnHost),
        );
        assert!(vmstat.matches("pgfault") && !vmstat.matches("nr_total"));
        let netstat = custom.value_filter(Pattern::NetstatIncluded, Some(Pattern::NetstatExcluded));
        assert!(netstat.matches("TcpExt_ListenDrops") && !netstat.matches("Tcp_RetransSegs"));
    }

    #[test]
    fn invalid_value_regex_is_a_config_error() {
        let section = apply(&[("NETDEV_DEVICE_EXCLUDED", "eth(0")]);
        let mut errors = Vec::new();
        section.validate(&mut errors);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(format!("{:?}", errors[0]).contains("MS_NETDEV_DEVICE_EXCLUDED"));
    }

    #[test]
    fn continuous_profiling_is_off_by_default_and_tunable() {
        let default = apply(&[]);
        assert!(!default.profiling_enabled());
        let mut errors = Vec::new();
        default.validate(&mut errors);
        assert!(errors.is_empty(), "disabled profiling is not validated");
        let on = apply(&[
            ("PROFILING_CPU_ENABLED", "true"),
            ("PROFILING_CPU_INTERVAL_SECS", "30"),
            ("PROFILING_CPU_FREQUENCY_HZ", "49"),
            ("PROFILING_CPU_MAX_WORKLOADS", "8"),
        ]);
        assert!(on.profiling_enabled());
        assert!(on.profiling_cpu.oncpu && !on.profiling_cpu.offcpu);
        let off = apply(&[
            ("PROFILING_OFFCPU_ENABLED", "true"),
            ("PROFILING_OFFCPU_MIN_DURATION_US", "500"),
        ]);
        assert!(off.profiling_cpu.offcpu && !off.profiling_cpu.oncpu);
        assert_eq!(
            off.profiling_cpu.offcpu_min_duration,
            Duration::from_micros(500)
        );
        assert_eq!(on.profiling_cpu.interval, Duration::from_secs(30));
        assert_eq!(on.profiling_cpu.frequency_hz, 49);
        assert_eq!(on.profiling_cpu.max_workloads, 8);

        let (_, errors) = apply_with_errors(&[
            ("PROFILING_CPU_ENABLED", "yes"),
            ("PROFILING_CPU_FREQUENCY_HZ", "fast"),
        ]);
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(
            fields,
            vec!["MS_PROFILING_CPU_ENABLED", "MS_PROFILING_CPU_FREQUENCY_HZ"]
        );

        let out_of_range = apply(&[
            ("PROFILING_CPU_ENABLED", "true"),
            ("PROFILING_CPU_INTERVAL_SECS", "0"),
        ]);
        let mut errors = Vec::new();
        out_of_range.validate(&mut errors);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "collector_options.profiling_cpu");
    }

    #[test]
    fn unset_lists_cover_every_device() {
        let section = apply(&[]);
        assert!(section.netdev_events_filter().matches("enp3s0"));
        assert!(section.netdev_hw_filter().matches("eth0"));
    }

    #[test]
    fn lists_are_comma_separated_full_match_regexes() {
        let section = apply(&[("NETDEV_EVENTS_DEVICES", "eth[0-9]+, bond4")]);
        assert_eq!(
            section.netdev_events_devices,
            Some(vec!["eth[0-9]+".to_string(), "bond4".to_string()])
        );
        let filter = section.netdev_events_filter();
        assert!(filter.matches("eth3"));
        assert!(filter.matches("bond4"));
        assert!(!filter.matches("lo"));
        // Other lists stay unset.
        assert!(section.netdev_dcb_filter().matches("lo"));
    }

    #[test]
    fn empty_value_means_no_device() {
        let section = apply(&[("NETDEV_HW_DEVICES", "")]);
        assert_eq!(section.netdev_hw_devices, Some(vec![]));
        assert!(!section.netdev_hw_filter().matches("eth0"));
    }

    #[test]
    fn memory_reclaim_threshold_has_a_default_and_is_validated() {
        assert_eq!(
            CollectorOptionsSection::default().memory_reclaim_blocked_threshold_ns,
            900_000_000
        );
        let options = apply(&[("MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS", "1000000")]);
        assert_eq!(options.memory_reclaim_blocked_threshold_ns, 1_000_000);
        let mut errors = Vec::new();
        apply(&[("MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS", "0")]).validate(&mut errors);
        assert!(errors.iter().any(|e| {
            e.to_string()
                .contains("MS_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS")
        }));
        let (_, errors) = apply_with_errors(&[("MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS", "x")]);
        assert!(!errors.is_empty());
    }

    #[test]
    fn dropwatch_filter_defaults_to_tcp_and_is_validated() {
        assert_eq!(apply(&[]).dropwatch_filter, "tcp");
        let all = apply(&[("DROPWATCH_FILTER", "")]);
        assert_eq!(all.dropwatch_packet_filter().source(), "");
        let custom = apply(&[("DROPWATCH_FILTER", "tcp and port 443")]);
        assert_eq!(
            custom.dropwatch_packet_filter().source(),
            "tcp and port 443"
        );
        let bad = apply(&[("DROPWATCH_FILTER", "tcp[13] & 2 != 0")]);
        let mut errors = Vec::new();
        bad.validate(&mut errors);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "collector_options.dropwatch_filter");
    }

    #[test]
    fn invalid_regex_is_a_config_error() {
        let section = apply(&[("NETDEV_DCB_DEVICES", "eth(0")]);
        let mut errors = Vec::new();
        section.validate(&mut errors);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "collector_options.netdev_dcb_devices");
        assert!(errors[0].message.contains("eth(0"));
    }
}
