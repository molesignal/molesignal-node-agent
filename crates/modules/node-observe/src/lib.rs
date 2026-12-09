//! node-observe: collector registry, scheduling, rules and task use cases.
//!
//! Uses platform (`node_platform::Platform`), BPF (`node_ebpf::BpfProbe`)
//! and exporter (`otlp_exporter::Exporter`) ports through traits only, never
//! concrete implementations. Collectors produce domain types only.

pub mod arp;
pub mod autotracing_run;
pub mod collector;
pub mod container_attribution;
pub mod control;
pub mod cpu_profile;
pub mod cpu_stat;
pub mod cpu_util;
pub mod device_filter;
pub mod diskio;
pub mod dload;
pub mod drop_correlation;
pub mod dropwatch;
pub mod event_gate;
pub mod hungtask_softlockup;
pub mod iolatency;
pub mod iotracing;
pub mod loadavg;
pub mod memburst;
pub mod memory_buddyinfo;
pub mod memory_events;
pub mod memory_free;
pub mod memory_reclaim;
pub mod memory_reclaim_events;
pub mod memory_vmstat;
pub mod mountpoint_perm;
pub mod net_rx_latency;
pub mod netdev;
pub mod netdev_bonding_lacp;
pub mod netdev_dcb;
pub mod netdev_events;
pub mod netdev_hw;
pub mod netdev_qdisc;
pub mod netdev_rdma_link;
pub mod netdev_txqueue_timeout;
mod netns_scope;
pub mod netstat;
pub mod oom;
pub mod packet;
pub mod pprof;
pub mod ras;
pub mod registry;
pub mod rules;
pub mod runqlat;
pub mod runtime_profile;
pub mod scheduler;
pub mod self_monitoring;
pub mod sockstat;
pub mod softirq;
pub mod softirq_tracing;
pub mod task;
pub mod tcp_memory;
pub mod tcp_retransmit;
pub mod tools;
pub mod value_filter;

#[cfg(test)]
pub mod test_platform;

pub use arp::ArpCollector;
pub use collector::{CollectedRecord, Collector, CollectorId, CollectorKind, NoopCollector};
pub use container_attribution::{
    AttributedContainer, CgroupCssSource, ContainerAttribution, CssSubsys, EventCgroupNetns,
};
pub use cpu_stat::CpuStatCollector;
pub use cpu_util::CpuUtilCollector;
pub use device_filter::DeviceFilter;
pub use diskio::DiskioCollector;
pub use dload::{DloadCollector, DloadConfig};
pub use dropwatch::{DropwatchCollector, DropwatchSource};
pub use event_gate::{EventGate, GateTickStats};
pub use hungtask_softlockup::{
    HungtaskCollector, HungtaskSource, SoftlockupCollector, SoftlockupSource, StackCapture,
};
pub use iolatency::{IolatencyCollector, IolatencySource};
pub use loadavg::LoadavgCollector;
pub use memburst::{MemburstCollector, MemburstConfig};
pub use memory_buddyinfo::MemoryBuddyinfoCollector;
pub use memory_events::MemoryEventsCollector;
pub use memory_free::{MemoryFreeCollector, MemoryFreeSource};
pub use memory_reclaim::MemoryReclaimCollector;
pub use memory_reclaim_events::MemoryReclaimEventsCollector;
pub use memory_vmstat::MemoryVmstatCollector;
pub use mountpoint_perm::MountpointPermCollector;
pub use net_rx_latency::{NetRxLatencyCollector, NetRxLatencySource};
pub use netdev::NetdevCollector;
pub use netdev_bonding_lacp::{LacpPlatform, LacpSource, NetdevBondingLacpCollector};
pub use netdev_dcb::NetdevDcbCollector;
pub use netdev_events::{NetdevEventSource, NetdevEventsCollector};
pub use netdev_hw::{NetdevHwCollector, NetdevHwSource};
pub use netdev_qdisc::NetdevQdiscCollector;
pub use netdev_rdma_link::NetdevRdmaLinkCollector;
pub use netdev_txqueue_timeout::{NetdevTxqueueTimeoutCollector, TxqueueTimeoutSource};
pub use netstat::NetstatCollector;
#[cfg(target_os = "linux")]
pub use oom::{OomCollector, OomEventSource};
pub use ras::{RasCollector, RasSource};
pub use registry::{CollectorRegistry, RegistryError};
pub use runqlat::{RunqlatCollector, RunqlatSource};
pub use scheduler::Scheduler;
pub use self_monitoring::SelfMonitoring;
pub use sockstat::SockstatCollector;
pub use softirq::{SoftirqCollector, SoftirqSource};
pub use softirq_tracing::{SoftirqTracingCollector, SoftirqTracingSource, StackSymbolizer};
pub use tcp_memory::TcpMemoryCollector;
pub use tcp_retransmit::{DropCorrelationCache, TcpRetransmitCollector, TcpRetransmitSource};
pub use value_filter::ValueFilter;

#[cfg(test)]
mod tests {
    use super::*;
    use node_ebpf::BpfProbe;
    use otlp_exporter::Exporter;

    /// Assembly-loop demonstration: collector output is drained through the
    /// port traits (all placeholder implementations, no real IO).
    #[test]
    fn assembly_loop_over_port_traits() {
        let mut registry = CollectorRegistry::new();
        registry
            .register(Box::new(collector::NoopCollector::new(
                "loadavg",
                CollectorKind::Metric,
            )))
            .expect("register");

        let mut exporter = otlp_exporter::NoopExporter::new();
        let mut probe = node_ebpf::NoopProbe::new("oom");
        let _platform = node_platform::NoopPlatform::default();

        // The placeholder probe explicitly reports unimplemented, and detach
        // is idempotent — the failure-isolation contract baseline.
        assert!(matches!(
            probe.attach(),
            Err(node_ebpf::BpfError::Unimplemented(_))
        ));
        probe.detach();

        // Collect once and export: the placeholder collector produces nothing,
        // but empty batches must still be accepted by the exporter.
        let collector = registry
            .get_mut(&CollectorId::new("loadavg"))
            .expect("registered");
        assert!(collector.tick().is_empty());

        exporter
            .export_events(Vec::new())
            .expect("empty event batch ok");
        exporter
            .export_metrics(Vec::new())
            .expect("empty metric batch ok");
        assert_eq!(exporter.export_count, 2);
    }
}
