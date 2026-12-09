//! Memory procfs parsing: `/proc/buddyinfo` free-page blocks and
//! `/proc/vmstat` counters.
//!
//! One buddyinfo line per (node, zone) describes the number of free
//! contiguous page blocks at each order; the collector turns each order into
//! a labelled Gauge. vmstat is a flat `key value` list of kernel-defined
//! counters. A short or non-numeric field is `Malformed`, never silently
//! zeroed.

use crate::PlatformError;

/// One `(node, zone)` line of `/proc/buddyinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuddyInfoEntry {
    /// NUMA node id, e.g. `"0"`.
    pub node: String,
    /// Zone name, e.g. `"DMA"`, `"DMA32"`, `"Normal"`.
    pub zone: String,
    /// Free page blocks per order (index = order, 0..MAX_ORDER-1).
    pub blocks: Vec<u64>,
}

/// Parse `/proc/buddyinfo` content.
///
/// Line layout: `Node <N>, zone <ZoneName> <order0> <order1> ...`. The order
/// count is not fixed across architectures/kernels, so the block list is
/// whatever the line carries after the zone name.
pub fn parse_buddyinfo(content: &str) -> Result<Vec<BuddyInfoEntry>, PlatformError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let malformed = |detail: String| PlatformError::Malformed {
            path: "/proc/buddyinfo".into(),
            detail,
        };

        if fields.next() != Some("Node") {
            return Err(malformed("expected `Node`".into()));
        }
        let node = fields
            .next()
            .ok_or_else(|| malformed("missing node id".into()))?
            .trim_end_matches(',')
            .to_string();
        if fields.next() != Some("zone") {
            return Err(malformed("expected `zone`".into()));
        }
        let zone = fields
            .next()
            .ok_or_else(|| malformed("missing zone name".into()))?
            .to_string();

        let mut blocks = Vec::new();
        for field in fields {
            blocks.push(
                field
                    .parse::<u64>()
                    .map_err(|_| malformed(format!("non-numeric block count `{field}`")))?,
            );
        }
        entries.push(BuddyInfoEntry { node, zone, blocks });
    }
    Ok(entries)
}

/// Size cap for `/proc/vmstat`: large NUMA hosts carry several hundred
/// per-node/per-zone counters.
pub const VMSTAT_FILE_CAP: usize = 64 * 1024;

/// One `/proc/vmstat` line: a kernel-defined key and its integer counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmstatEntry {
    pub key: String,
    pub value: i64,
}

/// Parse a flat `key value` file into ordered pairs, used for `/proc/vmstat`
/// and cgroup `cpu.stat`/`memory.stat`/`memory.events` (all kernel-defined
/// keys). A line without exactly two fields or with a non-numeric value is
/// `Malformed`, never silently zeroed.
pub fn parse_kv(path: &str, content: &str) -> Result<Vec<(String, i64)>, PlatformError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let malformed = |detail: String| PlatformError::Malformed {
            path: path.into(),
            detail,
        };
        let mut fields = line.split_whitespace();
        let key = fields
            .next()
            .ok_or_else(|| malformed("missing key".into()))?;
        let value = fields
            .next()
            .ok_or_else(|| malformed(format!("missing value for `{key}`")))?;
        if fields.next().is_some() {
            return Err(malformed(format!("extra fields after `{key}`")));
        }
        let value = value
            .parse::<i64>()
            .map_err(|_| malformed(format!("non-numeric value `{value}` for `{key}`")))?;
        entries.push((key.to_string(), value));
    }
    Ok(entries)
}

/// Parse `/proc/vmstat` content into typed entries.
pub fn parse_vmstat(content: &str) -> Result<Vec<VmstatEntry>, PlatformError> {
    Ok(parse_kv("/proc/vmstat", content)?
        .into_iter()
        .map(|(key, value)| VmstatEntry { key, value })
        .collect())
}

/// `/proc/meminfo` entry (value in bytes; the kernel reports kB, the
/// snapshot contract uses bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemInfoEntry {
    pub key: String,
    pub value_bytes: u64,
}

/// Parse `/proc/meminfo` content. `required` filters the keys; a listed key
/// absent from the file is simply not reported (kernel version differences
/// must not fail the OOM snapshot), and a malformed line is skipped rather
/// than failing the whole snapshot — the OOM event must not be lost because
/// one meminfo line was odd.
pub fn parse_meminfo(
    content: &str,
    required: &std::collections::BTreeSet<&str>,
) -> Vec<MemInfoEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if !required.contains(key) {
            continue;
        }
        // `<value> kB` — tolerate a missing unit and extra whitespace.
        let Some(first) = value.split_whitespace().next() else {
            continue;
        };
        let Ok(kib) = first.parse::<u64>() else {
            continue;
        };
        entries.push(MemInfoEntry {
            key: key.to_string(),
            value_bytes: kib.saturating_mul(1024),
        });
    }
    entries
}

/// Keys the OOM host-memory snapshot reports (allowlist).
pub const OOM_MEMINFO_KEYS: &[&str] = &[
    "MemTotal",
    "MemFree",
    "MemAvailable",
    "Buffers",
    "Cached",
    "SwapCached",
    "Active(anon)",
    "Inactive(anon)",
    "Active(file)",
    "Inactive(file)",
    "Unevictable",
    "Slab",
    "SReclaimable",
    "SUnreclaim",
    "SwapTotal",
    "SwapFree",
    "CommitLimit",
    "Committed_AS",
];

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
Node 0, zone      DMA      1      1      1      0      2      1      1      0      1      1      3
Node 0, zone    DMA32     10     20     30     40     50     60     70     80     90    100    110
Node 1, zone   Normal    999      0      0      0      0      0      0      0      0      0      0
";

    #[test]
    fn parses_node_zone_and_per_order_blocks() {
        let entries = parse_buddyinfo(FIXTURE).expect("valid buddyinfo");
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].node, "0");
        assert_eq!(entries[0].zone, "DMA");
        assert_eq!(entries[0].blocks.len(), 11);
        assert_eq!(entries[0].blocks[0], 1);
        assert_eq!(entries[0].blocks[10], 3);

        assert_eq!(entries[1].zone, "DMA32");
        assert_eq!(entries[2].node, "1");
        assert_eq!(entries[2].zone, "Normal");
        assert_eq!(entries[2].blocks[0], 999);
    }

    #[test]
    fn empty_content_is_no_entries() {
        assert_eq!(parse_buddyinfo("").expect("empty"), Vec::new());
    }

    #[test]
    fn rejects_malformed_lines() {
        assert!(matches!(
            parse_buddyinfo("NotNode 0, zone DMA 1 1\n"),
            Err(PlatformError::Malformed { .. })
        ));
        assert!(matches!(
            parse_buddyinfo("Node 0, nozone DMA 1 1\n"),
            Err(PlatformError::Malformed { .. })
        ));
        assert!(matches!(
            parse_buddyinfo("Node 0, zone DMA 1 not-a-number\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn parses_vmstat_key_value_pairs() {
        let content = "\
pgfault 123456
pgmajfault 42
nr_free_pages 100000
nr_dirty_threshold 0
";
        let entries = parse_vmstat(content).expect("valid vmstat");
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].key, "pgfault");
        assert_eq!(entries[0].value, 123456);
        assert_eq!(entries[1].key, "pgmajfault");
        assert_eq!(entries[1].value, 42);
        assert_eq!(entries[3].key, "nr_dirty_threshold");
        assert_eq!(entries[3].value, 0);
    }

    #[test]
    fn vmstat_skips_empty_lines_and_preserves_order() {
        let content = "\npgfault 1\n\npgmajfault 2\n";
        let entries = parse_vmstat(content).expect("valid vmstat");
        assert_eq!(
            entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
            vec!["pgfault", "pgmajfault"]
        );
    }

    #[test]
    fn rejects_malformed_vmstat() {
        // Missing value.
        assert!(matches!(
            parse_vmstat("pgfault\n"),
            Err(PlatformError::Malformed { .. })
        ));
        // Extra field.
        assert!(matches!(
            parse_vmstat("pgfault 1 2\n"),
            Err(PlatformError::Malformed { .. })
        ));
        // Non-numeric value.
        assert!(matches!(
            parse_vmstat("pgfault not-a-number\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn parses_meminfo_whitelist_in_bytes() {
        let content = "\
MemTotal:       16264 kB
MemFree:         1024 kB
MemAvailable:    8192 kB
HugePages_Total:       0
Active(anon):      512 kB
";
        let required: std::collections::BTreeSet<&str> = OOM_MEMINFO_KEYS.iter().copied().collect();
        let entries = parse_meminfo(content, &required);
        // Whitelisted keys only: HugePages_Total dropped.
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].key, "MemTotal");
        assert_eq!(entries[0].value_bytes, 16264 * 1024);
        assert_eq!(entries[1].value_bytes, 1024 * 1024);
        assert_eq!(entries[2].value_bytes, 8192 * 1024);
        // Parens inside keys survive.
        assert_eq!(entries[3].key, "Active(anon)");
        assert_eq!(entries[3].value_bytes, 512 * 1024);
    }

    #[test]
    fn meminfo_malformed_line_is_skipped_not_fatal() {
        // The OOM event must not be lost because one meminfo line was odd.
        let required: std::collections::BTreeSet<&str> =
            ["MemTotal", "MemFree"].into_iter().collect();
        let entries = parse_meminfo("MemTotal: not-a-number kB\nMemFree: 5 kB\n", &required);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "MemFree");
    }

    #[test]
    fn meminfo_missing_required_key_is_not_an_error() {
        // Kernel version differences must not fail the OOM snapshot.
        let required: std::collections::BTreeSet<&str> = ["Committed_AS"].into_iter().collect();
        let entries = parse_meminfo("MemTotal: 1 kB\n", &required);
        assert!(entries.is_empty());
    }
}
