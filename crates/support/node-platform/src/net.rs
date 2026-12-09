//! `/proc/net/*` and network sysctl parsing.
//!
//! Typed parsers with the same malformed-content tolerance as the other
//! procfs readers: a short or non-numeric field is `Malformed`, never
//! silently zeroed.

use crate::PlatformError;

/// Linux page size assumed by the tcp_memory collector (the kernel's
/// `PAGE_SIZE` on x86_64/aarch64; the sysctl and sockstat counters are
/// reported in pages).
pub const PAGE_SIZE: u64 = 4096;

/// Parse the `net.ipv4.tcp_mem` sysctl (`low pressure high`, in pages) and
/// return the `high` watermark — the value the tcp_memory collector uses as
/// the memory limit.
pub fn parse_tcp_mem_limit(content: &str) -> Result<u64, PlatformError> {
    let mut fields = content.split_whitespace();
    let mut next = |what: &str| {
        fields
            .next()
            .ok_or_else(|| PlatformError::Malformed {
                path: "/proc/sys/net/ipv4/tcp_mem".into(),
                detail: format!("missing {what}"),
            })?
            .parse::<u64>()
            .map_err(|_| PlatformError::Malformed {
                path: "/proc/sys/net/ipv4/tcp_mem".into(),
                detail: format!("non-numeric {what}"),
            })
    };
    let _low = next("low")?;
    let _pressure = next("pressure")?;
    next("high")
}

/// Parse `/proc/net/sockstat` for the `TCP` line's `mem` field (pages).
///
/// The `TCP:` line is a key/value list (`inuse 12 orphan 0 tw 0 alloc 21
/// mem 3`); this returns the `mem` value. A `TCP:` line without a `mem`
/// field, or a file without a `TCP:` line, is `Malformed`.
pub fn parse_sockstat_tcp_mem(content: &str) -> Result<u64, PlatformError> {
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("TCP:") else {
            continue;
        };
        let mut toks = rest.split_whitespace();
        while let Some(key) = toks.next() {
            if key == "mem" {
                let value = toks.next().ok_or_else(|| PlatformError::Malformed {
                    path: "/proc/net/sockstat".into(),
                    detail: "TCP mem key without a value".into(),
                })?;
                return value.parse::<u64>().map_err(|_| PlatformError::Malformed {
                    path: "/proc/net/sockstat".into(),
                    detail: format!("non-numeric TCP mem `{value}`"),
                });
            }
        }
        return Err(PlatformError::Malformed {
            path: "/proc/net/sockstat".into(),
            detail: "TCP line missing mem field".into(),
        });
    }
    Err(PlatformError::Malformed {
        path: "/proc/net/sockstat".into(),
        detail: "no TCP line in sockstat".into(),
    })
}

/// Size cap for `/proc/net/dev`: container hosts enumerate many interfaces
/// (veth pairs etc.), so the read cap is larger than the small-procfs default.
pub const NETDEV_FILE_CAP: usize = 1024 * 1024;

/// One network interface's cumulative RX/TX counters from `/proc/net/dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDevEntry {
    pub device: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub rx_fifo: u64,
    pub rx_frame: u64,
    pub rx_compressed: u64,
    pub rx_multicast: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_dropped: u64,
    pub tx_fifo: u64,
    pub tx_colls: u64,
    pub tx_carrier: u64,
    pub tx_compressed: u64,
}

/// Parse `/proc/net/dev` content.
///
/// Two header lines precede one line per interface:
/// `name: rx_bytes rx_packets rx_errs rx_drop rx_fifo rx_frame rx_compressed
/// rx_multicast tx_bytes tx_packets tx_errs tx_drop tx_fifo tx_colls
/// tx_carrier tx_compressed`. Header lines are recognized by a first token
/// without a trailing `:`.
pub fn parse_netdev(content: &str) -> Result<Vec<NetDevEntry>, PlatformError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else { continue };
        if !first.ends_with(':') {
            // Header line (or otherwise not an interface line).
            continue;
        }
        let device = first.trim_end_matches(':').to_string();
        let malformed = |detail: String| PlatformError::Malformed {
            path: "/proc/net/dev".into(),
            detail,
        };
        let mut next = |what: &str| -> Result<u64, PlatformError> {
            fields
                .next()
                .ok_or_else(|| malformed(format!("missing {what}")))?
                .parse::<u64>()
                .map_err(|_| malformed(format!("non-numeric {what}")))
        };
        entries.push(NetDevEntry {
            device,
            rx_bytes: next("rx bytes")?,
            rx_packets: next("rx packets")?,
            rx_errors: next("rx errors")?,
            rx_dropped: next("rx dropped")?,
            rx_fifo: next("rx fifo")?,
            rx_frame: next("rx frame")?,
            rx_compressed: next("rx compressed")?,
            rx_multicast: next("rx multicast")?,
            tx_bytes: next("tx bytes")?,
            tx_packets: next("tx packets")?,
            tx_errors: next("tx errors")?,
            tx_dropped: next("tx dropped")?,
            tx_fifo: next("tx fifo")?,
            tx_colls: next("tx collisions")?,
            tx_carrier: next("tx carrier")?,
            tx_compressed: next("tx compressed")?,
        });
    }
    Ok(entries)
}

/// `/proc/net/sockstat` reading (host socket usage, kernel-defined keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sockstat {
    /// `sockets: used N`, if present.
    pub used: Option<u64>,
    pub protocols: Vec<SockstatProtocol>,
}

/// One protocol section of `/proc/net/sockstat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockstatProtocol {
    pub protocol: String,
    /// Key/value pairs in file order (`inuse`, `orphan`, `tw`, `alloc`,
    /// `mem`, `memory`, ... — the keys are kernel-defined).
    pub fields: Vec<(String, u64)>,
}

/// Parse `/proc/net/sockstat` content.
///
/// `sockets: used N` yields `used`; every other `PROTO: key value ...` line
/// yields one protocol with its key/value pairs.
pub fn parse_sockstat(content: &str) -> Result<Sockstat, PlatformError> {
    let mut used = None;
    let mut protocols = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut toks = line.split_whitespace();
        let Some(header) = toks.next() else { continue };
        if header == "sockets:" {
            if toks.next() == Some("used")
                && let Some(value) = toks.next()
            {
                used = Some(value.parse::<u64>().map_err(|_| PlatformError::Malformed {
                    path: "/proc/net/sockstat".into(),
                    detail: format!("non-numeric sockets used `{value}`"),
                })?);
            }
            continue;
        }
        if !header.ends_with(':') {
            continue;
        }
        let protocol = header.trim_end_matches(':').to_string();
        let mut fields = Vec::new();
        while let Some(key) = toks.next() {
            let value = toks.next().ok_or_else(|| PlatformError::Malformed {
                path: "/proc/net/sockstat".into(),
                detail: format!("missing value for {key}"),
            })?;
            let value = value.parse::<u64>().map_err(|_| PlatformError::Malformed {
                path: "/proc/net/sockstat".into(),
                detail: format!("non-numeric {protocol} {key} `{value}`"),
            })?;
            fields.push((key.to_string(), value));
        }
        protocols.push(SockstatProtocol { protocol, fields });
    }
    Ok(Sockstat { used, protocols })
}

/// Size cap for `/proc/net/netstat` and `/proc/net/snmp`: the `TcpExt`
/// section alone carries over a hundred counters.
pub const NETSTAT_FILE_CAP: usize = 1024 * 1024;

/// Size cap for `/proc/net/arp`: busy hosts enumerate thousands of entries.
pub const ARP_FILE_CAP: usize = 1024 * 1024;

/// One `Tcp`/`TcpExt` section of `/proc/net/netstat` or `/proc/net/snmp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetstatSection {
    pub protocol: String,
    /// Name/value pairs in file order. Values may be negative (`Tcp.MaxConn`
    /// is `-1` on the baseline kernel).
    pub fields: Vec<(String, i64)>,
}

/// Parse one netstat-style file (paired `name`/`value` lines).
///
/// Only `Tcp` and `TcpExt` sections are kept (the baseline filters every
/// other protocol). A name/value count mismatch is `Malformed`.
pub fn parse_netstat_sectioned(
    path: &str,
    content: &str,
) -> Result<Vec<NetstatSection>, PlatformError> {
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if !lines.len().is_multiple_of(2) {
        return Err(PlatformError::Malformed {
            path: path.into(),
            detail: "odd number of lines (name/value must be paired)".into(),
        });
    }
    let mut sections = Vec::new();
    for pair in lines.chunks(2) {
        let mut names = pair[0].split_whitespace();
        let Some(protocol) = names.next() else {
            continue;
        };
        let protocol = protocol.trim_end_matches(':');
        if protocol != "Tcp" && protocol != "TcpExt" {
            continue;
        }
        let mut values = pair[1].split_whitespace();
        values.next(); // drop the leading protocol token
        let names: Vec<&str> = names.collect();
        let values: Vec<&str> = values.collect();
        if names.len() != values.len() {
            return Err(PlatformError::Malformed {
                path: path.into(),
                detail: format!("name/value count mismatch for {protocol}"),
            });
        }
        let mut fields = Vec::with_capacity(names.len());
        for (name, value) in names.into_iter().zip(values) {
            let value = value.parse::<i64>().map_err(|_| PlatformError::Malformed {
                path: path.into(),
                detail: format!("non-numeric {protocol} {name} `{value}`"),
            })?;
            fields.push((name.to_string(), value));
        }
        sections.push(NetstatSection {
            protocol: protocol.to_string(),
            fields,
        });
    }
    Ok(sections)
}

/// ARP table/cache statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpStats {
    /// Number of ARP entries in the host netns (table lines minus the header).
    pub entries: u64,
    /// `entries` counter from `/proc/net/stat/arp_cache` (host + container
    /// netns totals, hex-encoded).
    pub total: u64,
}

/// Parse the `entries` counter from `/proc/net/stat/arp_cache` (header line
/// followed by a hex-encoded value line).
pub fn parse_arp_cache_entries(content: &str) -> Result<u64, PlatformError> {
    let mut lines = content.lines();
    let header = lines.next().ok_or_else(|| PlatformError::Malformed {
        path: "/proc/net/stat/arp_cache".into(),
        detail: "missing header line".into(),
    })?;
    let values = lines.next().ok_or_else(|| PlatformError::Malformed {
        path: "/proc/net/stat/arp_cache".into(),
        detail: "missing value line".into(),
    })?;
    let headers: Vec<&str> = header.split_whitespace().collect();
    let values: Vec<&str> = values.split_whitespace().collect();
    let idx = headers
        .iter()
        .position(|h| *h == "entries")
        .ok_or_else(|| PlatformError::Malformed {
            path: "/proc/net/stat/arp_cache".into(),
            detail: "no entries field".into(),
        })?;
    let raw = values.get(idx).ok_or_else(|| PlatformError::Malformed {
        path: "/proc/net/stat/arp_cache".into(),
        detail: "no value for entries".into(),
    })?;
    u64::from_str_radix(raw, 16).map_err(|_| PlatformError::Malformed {
        path: "/proc/net/stat/arp_cache".into(),
        detail: format!("non-hex entries `{raw}`"),
    })
}

/// Number of ARP entries in `/proc/net/arp`: non-empty lines minus the header.
pub fn arp_entries_from_table(content: &str) -> u64 {
    content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count()
        .saturating_sub(1) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_mem_limit_from_high_watermark() {
        let content = "186048 248065 372096\n";
        assert_eq!(parse_tcp_mem_limit(content).expect("valid"), 372096);
    }

    #[test]
    fn rejects_malformed_tcp_mem_sysctl() {
        assert!(matches!(
            parse_tcp_mem_limit("186048 248065\n"),
            Err(PlatformError::Malformed { .. })
        ));
        assert!(matches!(
            parse_tcp_mem_limit("186048 248065 not-a-number\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn parses_sockstat_tcp_mem() {
        let content =
            "sockets: used 907\nTCP: inuse 12 orphan 0 tw 0 alloc 21 mem 3\nUDP: inuse 6 mem 2\n";
        assert_eq!(parse_sockstat_tcp_mem(content).expect("valid"), 3);
    }

    #[test]
    fn rejects_malformed_sockstat() {
        // TCP line present but no mem field.
        assert!(matches!(
            parse_sockstat_tcp_mem("TCP: inuse 12 orphan 0 tw 0 alloc 21\n"),
            Err(PlatformError::Malformed { .. })
        ));
        // No TCP line at all.
        assert!(matches!(
            parse_sockstat_tcp_mem("sockets: used 907\nUDP: inuse 6 mem 2\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn parses_netdev_interfaces_and_skips_headers() {
        let content = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  1000       10    0    0    0     0          0         0      1000       10    0    0    0     0       0          0
  eth0: 2000       20    1    2    3     4          5         6      3000       30    7    8    9    10      11         12
";
        let entries = parse_netdev(content).expect("valid netdev");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].device, "lo");
        assert_eq!(entries[0].rx_bytes, 1000);
        assert_eq!(entries[1].device, "eth0");
        assert_eq!(entries[1].rx_multicast, 6);
        assert_eq!(entries[1].tx_colls, 10);
        assert_eq!(entries[1].tx_compressed, 12);
    }

    #[test]
    fn rejects_malformed_netdev() {
        assert!(matches!(
            parse_netdev("eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 not-a-number\n"),
            Err(PlatformError::Malformed { .. })
        ));
        assert!(matches!(
            parse_netdev("eth0: 1 2 3\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn parses_sockstat_used_and_protocols() {
        let content =
            "sockets: used 907\nTCP: inuse 12 orphan 0 tw 0 alloc 21 mem 3\nUDP: inuse 6 mem 2\n";
        let stat = parse_sockstat(content).expect("valid sockstat");
        assert_eq!(stat.used, Some(907));
        assert_eq!(stat.protocols.len(), 2);

        assert_eq!(stat.protocols[0].protocol, "TCP");
        assert_eq!(
            stat.protocols[0].fields,
            vec![
                ("inuse".to_string(), 12),
                ("orphan".to_string(), 0),
                ("tw".to_string(), 0),
                ("alloc".to_string(), 21),
                ("mem".to_string(), 3),
            ]
        );
        assert_eq!(stat.protocols[1].protocol, "UDP");
        assert_eq!(
            stat.protocols[1].fields,
            vec![("inuse".to_string(), 6), ("mem".to_string(), 2)]
        );
    }

    #[test]
    fn parses_netstat_sections_keeps_tcp_only_and_negative() {
        let content =
            "TcpExt: SyncookiesSent SyncookiesRecv\nTcpExt: 1 2\nIpExt: InNoRoutes\nIpExt: 0\n";
        let sections = parse_netstat_sectioned("/proc/net/netstat", content).expect("valid");
        // IpExt is filtered out; only TcpExt remains.
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].protocol, "TcpExt");
        assert_eq!(
            sections[0].fields,
            vec![
                ("SyncookiesSent".to_string(), 1),
                ("SyncookiesRecv".to_string(), 2)
            ]
        );
    }

    #[test]
    fn parses_netstat_negative_values() {
        let content = "Tcp: RtoAlgorithm RtoMin MaxConn\nTcp: 1 200 -1\n";
        let sections = parse_netstat_sectioned("/proc/net/snmp", content).expect("valid");
        assert_eq!(sections[0].fields[2], ("MaxConn".to_string(), -1));
    }

    #[test]
    fn rejects_mismatched_netstat() {
        assert!(matches!(
            parse_netstat_sectioned("/proc/net/netstat", "Tcp: A B\nTcp: 1\n"),
            Err(PlatformError::Malformed { .. })
        ));
    }

    #[test]
    fn parses_arp_cache_entries_hex() {
        let content =
            "entries allocs destroys hash_grows lookups hits dests\n0a 0b 0c 0d 0e 0f 10\n";
        assert_eq!(parse_arp_cache_entries(content).expect("valid"), 10);
    }

    #[test]
    fn counts_arp_entries_minus_header() {
        let content = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n";
        assert_eq!(arp_entries_from_table(content), 1);
        assert_eq!(arp_entries_from_table("IP address HW type Flags\n"), 0);
    }
}
