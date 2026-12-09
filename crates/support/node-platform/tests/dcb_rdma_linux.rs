//! Linux integration tests for the DCB and RDMA netlink collectors.
//!
//! DCB and RDMA hardware is optional: a host without either must yield an
//! empty result or a graceful skip, never a panic. Run with:
//!
//!   cargo test -p node-platform --test dcb_rdma_linux -- --nocapture

#![cfg(target_os = "linux")]

use node_platform::dcb::read_dcb_stats;
use node_platform::rdma::read_rdma_stats;

#[test]
fn reads_dcb_stats_gracefully() {
    let stats = read_dcb_stats().expect("read dcb stats");
    eprintln!("discovered {} DCB device(s)", stats.len());
    for stat in &stats {
        eprintln!("  device={} requests={:?}", stat.device, stat.requests);
    }
}

#[test]
fn reads_rdma_stats_gracefully() {
    let stats = read_rdma_stats().expect("read rdma stats");
    eprintln!("discovered {} RDMA device(s)", stats.len());
    for stat in &stats {
        eprintln!(
            "  device={} guid={} index={} ports={}",
            stat.device,
            stat.node_guid,
            stat.index,
            stat.ports.len()
        );
    }
}
