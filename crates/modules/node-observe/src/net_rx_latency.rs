//! `net_rx_latency` event tracer: per-stage receive latency
//! (driver -> netif -> TCP -> userspace) for IPv4/TCP.
//!
//! Semantics:
//! - three stages with default thresholds of 5/10/115 ms and stage names
//!   `RX_STAGE_NETIF/TCPV4/USERCOPY`;
//! - host-netns exclusion by default: events from the host
//!   network namespace are dropped (the tracer targets container
//!   workloads); container resolution from netns is deferred with the
//!   css infrastructure, so without a container mapping the host-netns
//!   filter is the operative one;
//! - `lat_ms` converts the ns latency; `lat_thresholds` reports the stage
//!   threshold in ms;
//! - TCP state/address/port/seq fields render exactly like
//!   tcp_retransmit (BPF_TCP_* names, dotted quads, host-byte-order
//!   numbers).

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{NetRxLatencyEvent, NetRxLatencyProbeStats, RxLatStage};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{ContainerAttribution, EventCgroupNetns, attributed_resource};
use crate::tcp_retransmit::tcp_state_name;

/// Stage thresholds in ms (defaults 5/10/115).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxLatThresholdsMs {
    pub netif: u64,
    pub tcpv4: u64,
    pub usercopy: u64,
}

impl Default for RxLatThresholdsMs {
    fn default() -> Self {
        Self {
            netif: 5,
            tcpv4: 10,
            usercopy: 115,
        }
    }
}

impl RxLatThresholdsMs {
    fn for_stage(&self, stage: RxLatStage) -> u64 {
        match stage {
            RxLatStage::Netif => self.netif,
            RxLatStage::Tcpv4 => self.tcpv4,
            RxLatStage::Usercopy => self.usercopy,
        }
    }
}

/// Narrow BPF port consumed by the collector.
pub trait NetRxLatencySource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<NetRxLatencyEvent>;
    fn stats(&self) -> NetRxLatencyProbeStats;
}

#[cfg(target_os = "linux")]
impl NetRxLatencySource for node_ebpf::linux::NetRxLatencyProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<NetRxLatencyEvent> {
        node_ebpf::linux::NetRxLatencyProbe::take_events(self)
    }
    fn stats(&self) -> NetRxLatencyProbeStats {
        node_ebpf::linux::NetRxLatencyProbe::stats(self)
    }
}

/// Network-namespace filter port (host-netns exclusion; container
/// resolution is deferred with the css infrastructure).
pub trait NetnsFilter: Send + Sync {
    /// True when an event from this netns should be kept. `host_inum` is
    /// the host network namespace (read from pid 1).
    fn keep(&self, netns_inum: u32, netns_cookie: u64, host_inum: u32) -> bool;
}

/// Default filter: drop events from the host network namespace.
#[derive(Debug, Clone, Copy)]
pub struct ExcludeHostNetns;

impl NetnsFilter for ExcludeHostNetns {
    fn keep(&self, netns_inum: u32, _netns_cookie: u64, host_inum: u32) -> bool {
        netns_inum != host_inum
    }
}

/// Keep everything (ExcludedHostNetnamespace = false).
#[derive(Debug, Clone, Copy)]
pub struct KeepAllNetns;

impl NetnsFilter for KeepAllNetns {
    fn keep(&self, _netns_inum: u32, _netns_cookie: u64, _host_inum: u32) -> bool {
        true
    }
}

/// The host network-namespace inum (read from `/proc/1/ns/net`; 0 when
/// unreadable, which disables the exclusion rather than dropping
/// everything).
pub fn host_netns_inum() -> u32 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link("/proc/1/ns/net")
            .ok()
            .and_then(|link| {
                let s = link.to_string_lossy().to_string();
                // "net:[4026531840]"
                s.split(['[', ']'])
                    .nth(1)
                    .and_then(|n| n.parse::<u32>().ok())
            })
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

// The ABI decoder reads every field little-endian, so a network-order
// field's wire bytes are `value.to_le_bytes()`; the helpers below
// reinterpret those bytes, independent of the host byte order.

/// Network-order IPv4 field to dotted-quad.
fn ipv4_ntop(wire: u32) -> String {
    std::net::Ipv4Addr::from(wire.to_le_bytes()).to_string()
}

/// Network-order 16-bit field (port) to its numeric value.
fn ntohs(wire: u16) -> u16 {
    u16::from_be_bytes(wire.to_le_bytes())
}

/// Network-order 32-bit field (sequence number) to its numeric value.
fn ntohl(wire: u32) -> u32 {
    u32::from_be_bytes(wire.to_le_bytes())
}

/// RX latency tracer.
pub struct NetRxLatencyCollector {
    id: CollectorId,
    probe: Box<dyn NetRxLatencySource>,
    platform: Arc<dyn node_platform::Platform>,
    netns_filter: Box<dyn NetnsFilter>,
    host_netns: u32,
    thresholds: RxLatThresholdsMs,
    attribution: Option<Arc<ContainerAttribution>>,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for NetRxLatencyCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetRxLatencyCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl NetRxLatencyCollector {
    /// Attribute events to containers (css / netns identity).
    pub fn with_attribution(mut self, attribution: Arc<ContainerAttribution>) -> Self {
        self.attribution = Some(attribution);
        self
    }

    pub fn new(
        probe: Box<dyn NetRxLatencySource>,
        platform: Arc<dyn node_platform::Platform>,
    ) -> Self {
        Self::with_filter(
            probe,
            platform,
            Box::new(ExcludeHostNetns),
            RxLatThresholdsMs::default(),
        )
    }

    pub fn with_filter(
        probe: Box<dyn NetRxLatencySource>,
        platform: Arc<dyn node_platform::Platform>,
        netns_filter: Box<dyn NetnsFilter>,
        thresholds: RxLatThresholdsMs,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("net_rx_latency"),
            probe,
            platform,
            netns_filter,
            host_netns: host_netns_inum(),
            thresholds,
            attribution: None,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }
}

impl Collector for NetRxLatencyCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        // Events carry their kernel time (bpf_ktime_get_ns); one sampled
        // offset converts this drain's events to wall-clock time.
        let clock = node_platform::clock::MonotonicToWall::sample();
        let observed = clock.now_unix_ns();

        if self.probe.poll().is_err() {
            self.error_count += 1;
        }
        if let Some(attribution) = &self.attribution {
            attribution.sync();
        }

        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };

        let mut records: Vec<CollectedRecord> = Vec::new();
        for event in self.probe.take_events() {
            // Host-netns exclusion (the default filter).
            if !self
                .netns_filter
                .keep(event.netns_inum, event.netns_cookie, self.host_netns)
            {
                continue;
            }

            let Some(stage) = RxLatStage::from_tag(event.lat_stage) else {
                self.error_count += 1;
                continue;
            };

            records.push(CollectedRecord::Event(HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "net_rx_latency".to_string(),
                kind: EventKind::Anomaly,
                severity: Severity::Warn,
                time_unix_nano: clock.to_unix_ns(event.ktime_ns),
                observed_time_unix_nano: observed,
                body: serde_json::json!({
                    "comm": event.comm_str(),
                    "pid": event.tgid_pid >> 32,
                    "lat_stage": stage.as_str(),
                    "lat_ms": event.latency as f64 / 1_000_000.0,
                    "lat_thresholds": self.thresholds.for_stage(stage),
                    "netdev_name": event.netdev_str(),
                    "net_namespace_inum": event.netns_inum,
                    "net_namespace_cookie": event.netns_cookie,
                    "tcp_state": tcp_state_name(event.tcp_state as u32),
                    "tcp_saddr": ipv4_ntop(event.tcp_saddr),
                    "tcp_daddr": ipv4_ntop(event.tcp_daddr),
                    "tcp_sport": ntohs(event.tcp_sport),
                    "tcp_dport": ntohs(event.tcp_dport),
                    "tcp_seq": ntohl(event.tcp_seq),
                    "tcp_ack_seq": ntohl(event.tcp_ack_seq),
                    "pkt_len": event.pkt_len,
                }),
                collector_name: Some("net_rx_latency".to_string()),
                task_id: None,
                resource: attributed_resource(
                    self.attribution.as_deref(),
                    EventCgroupNetns {
                        memory_css: 0,
                        netns_cookie: event.netns_cookie,
                        netns_inum: event.netns_inum,
                        ktime_ns: event.ktime_ns,
                    },
                    &resource,
                ),
            }));
        }

        // Lost/malformed sample deltas -> health event.
        let stats = self.probe.stats();
        let lost = stats.lost_samples.saturating_sub(self.last_lost_samples);
        let malformed = stats
            .malformed_samples
            .saturating_sub(self.last_malformed_samples);
        if lost > 0 || malformed > 0 {
            self.last_lost_samples = stats.lost_samples;
            self.last_malformed_samples = stats.malformed_samples;
            let schema = host_observe::builtin_lost_samples_schema();
            records.push(CollectedRecord::Event(schema.health_event(
                serde_json::json!({
                    "collector": "net_rx_latency",
                    "lost_samples": lost,
                    "malformed_samples": malformed,
                }),
                observed,
                resource,
            )));
        }
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_ebpf::BpfError;

    struct FakeSource {
        events: Vec<NetRxLatencyEvent>,
        stats: Arc<std::sync::Mutex<NetRxLatencyProbeStats>>,
    }

    impl NetRxLatencySource for FakeSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<NetRxLatencyEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> NetRxLatencyProbeStats {
            let s = self.stats.lock().unwrap();
            NetRxLatencyProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    fn sample_event(stage: u8, netns_inum: u32) -> NetRxLatencyEvent {
        NetRxLatencyEvent {
            comm: *b"nginx\0\0\0\0\0\0\0\0\0\0\0",
            latency: 7_500_000, // 7.5 ms
            tgid_pid: (4242u64 << 32) | 99,
            pkt_len: 1400,
            // Fields as the ABI decoder produces them: wire (network
            // order) bytes read little-endian.
            tcp_sport: u16::from_le_bytes(80u16.to_be_bytes()),
            tcp_dport: u16::from_le_bytes(54321u16.to_be_bytes()),
            tcp_saddr: u32::from_le_bytes([10, 0, 0, 1]),
            tcp_daddr: u32::from_le_bytes([10, 0, 0, 2]),
            tcp_seq: u32::from_le_bytes(100u32.to_be_bytes()),
            tcp_ack_seq: u32::from_le_bytes(200u32.to_be_bytes()),
            tcp_state: 1, // ESTABLISHED
            lat_stage: stage,
            pad: [0; 2],
            netdev_name: *b"eth0\0\0\0\0\0\0\0\0\0\0\0\0",
            netns_inum,
            netns_cookie: 42,
            ktime_ns: 0,
        }
    }

    #[test]
    fn stage_names_are_stable() {
        assert_eq!(RxLatStage::from_tag(0).unwrap().as_str(), "RX_STAGE_NETIF");
        assert_eq!(RxLatStage::from_tag(1).unwrap().as_str(), "RX_STAGE_TCPV4");
        assert_eq!(
            RxLatStage::from_tag(2).unwrap().as_str(),
            "RX_STAGE_USERCOPY"
        );
        assert!(RxLatStage::from_tag(9).is_none());
    }

    #[test]
    fn host_netns_is_excluded_by_default() {
        let filter = ExcludeHostNetns;
        assert!(
            !filter.keep(4026531840, 0, 4026531840),
            "host netns dropped"
        );
        assert!(filter.keep(4026532000, 0, 4026531840), "other netns kept");
        let keep_all = KeepAllNetns;
        assert!(keep_all.keep(4026531840, 0, 4026531840));
    }

    #[test]
    fn event_body_uses_stable_json_tags() {
        let mut collector = NetRxLatencyCollector::with_filter(
            Box::new(FakeSource {
                events: vec![sample_event(1, 4026532000)],
                stats: Arc::new(std::sync::Mutex::new(NetRxLatencyProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(KeepAllNetns),
            RxLatThresholdsMs::default(),
        );
        collector.host_netns = 4026531840;
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert_eq!(event.name, "net_rx_latency");
        assert_eq!(event.severity, Severity::Warn);
        assert_eq!(event.body["comm"], "nginx");
        assert_eq!(event.body["pid"], 4242);
        assert_eq!(event.body["lat_stage"], "RX_STAGE_TCPV4");
        assert_eq!(event.body["lat_ms"], 7.5);
        assert_eq!(event.body["lat_thresholds"], 10);
        assert_eq!(event.body["netdev_name"], "eth0");
        assert_eq!(event.body["net_namespace_inum"].as_u64(), Some(4026532000));
        assert_eq!(event.body["net_namespace_cookie"], 42);
        assert_eq!(event.body["tcp_state"], "ESTABLISHED");
        assert_eq!(event.body["tcp_saddr"], "10.0.0.1");
        assert_eq!(event.body["tcp_daddr"], "10.0.0.2");
        assert_eq!(event.body["tcp_sport"], 80);
        assert_eq!(event.body["tcp_dport"], 54321);
        assert_eq!(event.body["tcp_seq"], 100);
        assert_eq!(event.body["tcp_ack_seq"], 200);
        assert_eq!(event.body["pkt_len"], 1400);

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
        event.validate().expect("valid event");
    }

    #[test]
    fn host_netns_events_are_dropped_by_default() {
        let mut collector = NetRxLatencyCollector::with_filter(
            Box::new(FakeSource {
                events: vec![
                    sample_event(0, 4026531840), // host netns: dropped
                    sample_event(2, 4026532000), // other netns: kept
                ],
                stats: Arc::new(std::sync::Mutex::new(NetRxLatencyProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(ExcludeHostNetns),
            RxLatThresholdsMs::default(),
        );
        collector.host_netns = 4026531840;
        let records = collector.tick();
        let events: Vec<_> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Event(e) => Some(e),
                _ => None,
            })
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].body["lat_stage"], "RX_STAGE_USERCOPY");
    }

    #[test]
    fn netns_cookie_attributes_the_event_to_its_container() {
        let mut platform = crate::test_platform::FakePlatform::new();
        *platform.containers.get_mut().unwrap() = vec![node_platform::Container {
            id: "0123456789ab".into(),
            runtime: node_platform::ContainerRuntime::Containerd,
            cgroup_path: "kubepods.slice/x".into(),
            version: node_platform::CgroupVersion::V2,
            pod_uid: Some("uid".into()),
            qos_class: None,
            name: Some("nginx".into()),
            pod_name: Some("web-0".into()),
            namespace: Some("prod".into()),
        }];
        // sample_event() carries netns cookie 42.
        platform.netns.insert(
            "0123456789ab".into(),
            node_platform::NetnsIdentity {
                inum: 4026532000,
                cookie: Some(42),
            },
        );
        let platform: Arc<dyn node_platform::Platform> = Arc::new(platform);
        let attribution = Arc::new(
            crate::ContainerAttribution::new(platform.clone(), None).with_host_netns(4026531840),
        );
        let mut collector = NetRxLatencyCollector::with_filter(
            Box::new(FakeSource {
                events: vec![sample_event(2, 4026532000)],
                stats: Arc::new(std::sync::Mutex::new(NetRxLatencyProbeStats::default())),
            }),
            platform,
            Box::new(KeepAllNetns),
            RxLatThresholdsMs::default(),
        )
        .with_attribution(attribution);
        let records = collector.tick();
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        let ctx = event
            .resource
            .container
            .as_ref()
            .expect("container context");
        assert_eq!(ctx.id.as_deref(), Some("0123456789ab"));
        assert_eq!(ctx.runtime.as_deref(), Some("containerd"));
        assert_eq!(
            event
                .resource
                .kubernetes
                .as_ref()
                .unwrap()
                .namespace_name
                .as_deref(),
            Some("prod")
        );
        event.validate().expect("valid event");
    }

    #[test]
    fn unknown_stage_counts_error() {
        let mut collector = NetRxLatencyCollector::with_filter(
            Box::new(FakeSource {
                events: vec![sample_event(9, 4026532000)],
                stats: Arc::new(std::sync::Mutex::new(NetRxLatencyProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(KeepAllNetns),
            RxLatThresholdsMs::default(),
        );
        assert!(collector.tick().is_empty());
        assert_eq!(collector.error_count, 1);
    }
}
