//! Linux integration test for the qdisc rtnetlink dump.
//!
//! Runs against the real `NETLINK_ROUTE` socket. `RTM_GETQDISC` is a
//! read-only dump available without special privileges. Run with:
//!
//!   cargo test -p node-platform --test qdisc_linux -- --nocapture

#![cfg(target_os = "linux")]

use node_platform::qdisc::read_qdisc_stats;

#[test]
fn reads_qdisc_statistics() {
    let stats = read_qdisc_stats().expect("read qdisc stats");
    eprintln!("discovered {} qdisc(s)", stats.len());
    for stat in &stats {
        eprintln!(
            "  device={} kind={} root={} bytes={} packets={} drops={} qlen={} backlog={}",
            stat.device,
            stat.kind,
            stat.is_root,
            stat.bytes,
            stat.packets,
            stat.drops,
            stat.queue_length,
            stat.backlog
        );
    }
    // A running host always has at least a loopback qdisc.
    assert!(!stats.is_empty(), "expected at least one qdisc");
}
