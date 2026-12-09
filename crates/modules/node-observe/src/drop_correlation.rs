//! dropwatch <-> tcp_retransmit drop correlation.
//!
//! dropwatch records every dropped TCP packet under its connection key
//! (direction-normalised 4-tuple from the decoded layers); a retransmit
//! looks up its own connection within the 2 s window:
//! - same skb address -> `drop_direct` (the retransmitted skb itself was
//!   dropped on this host);
//! - same connection, other skb -> `drop_4tuple`;
//! - nothing live for the connection -> `no_drop`.
//!
//! Both drop causals render as `host_software`, `no_drop` as
//! `network_or_host_hardware`. Drops whose capture has no TCP layer are not
//! correlatable (no connection key).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// Direction-normalised TCP connection key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnKey((IpAddr, u16), (IpAddr, u16));

impl ConnKey {
    /// Key of a connection seen from either side.
    pub fn new(saddr: IpAddr, sport: u16, daddr: IpAddr, dport: u16) -> Self {
        let (a, b) = ((saddr, sport), (daddr, dport));
        if a <= b { Self(a, b) } else { Self(b, a) }
    }

    /// Key of a decoded dropwatch capture (`None` without IP + TCP).
    pub fn from_packet(packet: &crate::packet::Packet) -> Option<Self> {
        let tcp = packet.tcp.as_ref()?;
        let (saddr, daddr) = packet.l3_addrs()?;
        Some(Self::new(saddr, tcp.sport, daddr, tcp.dport))
    }
}

/// Correlation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropCausal {
    /// The retransmitted skb itself was dropped on this host.
    DropDirect,
    /// A packet of the same connection was dropped on this host.
    Drop4Tuple,
    /// No host drop for the connection: network or host hardware.
    NoDrop,
}

impl DropCausal {
    /// `drop_location` rendering.
    pub fn drop_location(self) -> &'static str {
        match self {
            DropCausal::DropDirect | DropCausal::Drop4Tuple => "host_software",
            DropCausal::NoDrop => "network_or_host_hardware",
        }
    }
}

/// One dropwatch report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropRecord {
    pub skb_addr: u64,
    /// Connection of the dropped packet; `None` is not correlatable.
    pub conn: Option<ConnKey>,
    pub observed_ms: u64,
}

#[derive(Debug, Default)]
struct CacheInner {
    /// connection -> live (skb address, expiry ms) drops.
    entries: HashMap<ConnKey, Vec<(u64, u64)>>,
    last_cleanup_ms: u64,
}

/// Shared cache (one instance wired into dropwatch and tcp_retransmit).
#[derive(Debug)]
pub struct DropCorrelationCache {
    inner: Mutex<CacheInner>,
    window_ms: u64,
}

impl DropCorrelationCache {
    /// Correlation window: 2 seconds.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CacheInner::default()),
            window_ms: 2_000,
        }
    }

    /// Record a dropwatch report.
    pub fn add(&self, record: DropRecord) {
        let Some(conn) = record.conn else {
            return;
        };
        let mut inner = self.inner.lock().unwrap();
        self.cleanup_locked(&mut inner, record.observed_ms);
        let expiry = record.observed_ms.saturating_add(self.window_ms);
        inner
            .entries
            .entry(conn)
            .or_default()
            .push((record.skb_addr, expiry));
    }

    /// Correlate a retransmit of `conn` (skb address 0: none known).
    pub fn correlate(&self, conn: ConnKey, skb_addr: u64, now_ms: u64) -> DropCausal {
        let mut inner = self.inner.lock().unwrap();
        self.cleanup_locked(&mut inner, now_ms);
        let Some(drops) = inner.entries.get_mut(&conn) else {
            return DropCausal::NoDrop;
        };
        drops.retain(|&(_, expiry)| now_ms <= expiry);
        if drops.is_empty() {
            return DropCausal::NoDrop;
        }
        if skb_addr != 0 && drops.iter().any(|&(addr, _)| addr == skb_addr) {
            DropCausal::DropDirect
        } else {
            DropCausal::Drop4Tuple
        }
    }

    /// Window-throttled expiry of every connection.
    fn cleanup_locked(&self, inner: &mut CacheInner, now_ms: u64) {
        if now_ms.saturating_sub(inner.last_cleanup_ms) < self.window_ms {
            return;
        }
        inner.entries.retain(|_, drops| {
            drops.retain(|&(_, expiry)| now_ms <= expiry);
            !drops.is_empty()
        });
        inner.last_cleanup_ms = now_ms;
    }
}

impl Default for DropCorrelationCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(sport: u16) -> ConnKey {
        ConnKey::new(
            "10.0.0.1".parse().unwrap(),
            sport,
            "10.0.0.2".parse().unwrap(),
            80,
        )
    }

    fn drop_at(skb_addr: u64, sport: u16, observed_ms: u64) -> DropRecord {
        DropRecord {
            skb_addr,
            conn: Some(conn(sport)),
            observed_ms,
        }
    }

    #[test]
    fn keys_are_direction_independent() {
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert_eq!(ConnKey::new(a, 1234, b, 80), ConnKey::new(b, 80, a, 1234));
        assert_ne!(ConnKey::new(a, 1234, b, 80), ConnKey::new(a, 1235, b, 80));
    }

    #[test]
    fn same_skb_is_direct_same_connection_is_4tuple() {
        let cache = DropCorrelationCache::new();
        cache.add(drop_at(0x2000, 1234, 1_000));
        assert_eq!(
            cache.correlate(conn(1234), 0x2000, 1_500),
            DropCausal::DropDirect
        );
        assert_eq!(
            cache.correlate(conn(1234), 0x9999, 1_500),
            DropCausal::Drop4Tuple
        );
        assert_eq!(
            cache.correlate(conn(1234), 0, 1_500),
            DropCausal::Drop4Tuple
        );
        assert_eq!(
            cache.correlate(conn(4321), 0x2000, 1_500),
            DropCausal::NoDrop
        );
        assert_eq!(DropCausal::Drop4Tuple.drop_location(), "host_software");
        assert_eq!(
            DropCausal::NoDrop.drop_location(),
            "network_or_host_hardware"
        );
    }

    #[test]
    fn entries_expire_after_the_window() {
        let cache = DropCorrelationCache::new();
        cache.add(drop_at(0x2000, 1234, 1_000));
        assert_eq!(
            cache.correlate(conn(1234), 0x2000, 3_001),
            DropCausal::NoDrop
        );
    }

    #[test]
    fn drops_without_a_tcp_connection_are_not_correlatable() {
        let cache = DropCorrelationCache::new();
        cache.add(DropRecord {
            skb_addr: 0x2000,
            conn: None,
            observed_ms: 1_000,
        });
        assert_eq!(
            cache.correlate(conn(1234), 0x2000, 1_100),
            DropCausal::NoDrop
        );
    }

    #[test]
    fn a_direct_match_wins_over_older_4tuple_drops() {
        let cache = DropCorrelationCache::new();
        cache.add(drop_at(0x1000, 1234, 1_000));
        cache.add(drop_at(0x2000, 1234, 1_200));
        assert_eq!(
            cache.correlate(conn(1234), 0x2000, 1_300),
            DropCausal::DropDirect
        );
    }
}
