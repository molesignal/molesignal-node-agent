//! `dropwatch` event tracer: kernel packet drops with reason,
//! location, device state and a symbolized stack, processed in-process
//! (the on-demand tool in [`crate::tools`] shares the same event body).
//!
//! Semantics:
//! - software drops resolve the kernel `skb_drop_reason` enum value to its
//!   BTF name (numeric fallback / `NOT_SUPPORTED` on pre-5.17 kernels);
//!   hardware drops report the devlink trap name;
//! - `drop_location` / `packet_skb_addr` / `memory_cgroup_css_addr` carry
//!   kernaddr-formatted kernel pointers;
//! - `netdev_linkstatus` carries the link-status flag strings
//!   (`node_platform::linkstatus::flags_status_strings`);
//! - the event body keeps stable json field names so dashboards keep
//!   working (packet-layer decoding beyond eth proto is
//!   summarized; full `layers` parsing returns with the filter compiler
//!   task that owns packet parsing);
//! - the 100 events/s rate limit is enforced by the
//!   userspace event gate (schema registry policy), not re-implemented
//!   here;
//! - container attribution from css/netns is deferred with the shared
//!   css→container infrastructure.

use std::collections::BTreeMap;
use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{DropwatchDropSource, DropwatchPacketEvent, DropwatchProbeStats};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{ContainerAttribution, EventCgroupNetns, attributed_resource};

/// The out-of-band drop reason for kernels without the field
/// (`SKB_DROP_REASON_NOT_SUPPORTED` in the BPF program).
const DROP_REASON_NOT_SUPPORTED: u32 = u32::MAX;

/// Kernel skb drop-reason names, loaded from vmlinux BTF. Falls back to
/// numeric strings when BTF is unavailable.
#[derive(Debug, Clone, Default)]
pub struct DropReasonNames {
    names: BTreeMap<u32, String>,
}

impl DropReasonNames {
    /// Load from the running kernel's BTF; `None` when BTF or the enum is
    /// unavailable (the numeric fallback applies).
    pub fn load() -> Option<Self> {
        Some(Self {
            names: node_ebpf::load_skb_drop_reason_names()?,
        })
    }

    /// Resolve a reason value to its kernel name (numeric fallback).
    pub fn resolve(&self, value: u32) -> String {
        if value == DROP_REASON_NOT_SUPPORTED {
            return "NOT_SUPPORTED".to_string();
        }
        self.names
            .get(&value)
            .cloned()
            .unwrap_or_else(|| value.to_string())
    }
}

/// kernaddr format (`0x%016x`, zero -> empty) shared by the pointer
/// fields.
fn kernaddr(addr: u64) -> String {
    if addr == 0 {
        String::new()
    } else {
        format!("{addr:#018x}")
    }
}

/// Fixed-width NUL-terminated field to a string.
fn field_str(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

/// The `dropwatch` event body (stable json field names), shared
/// by the collector and the on-demand tool (`crate::tools`) so both emit
/// the same schema; `source` is `events` (collector) or `tools` (on-demand
/// tool).
pub fn event_body(
    event: &DropwatchPacketEvent,
    reason_names: &DropReasonNames,
    symbolizer: &dyn StackSymbolizer,
    packet: Option<&crate::packet::Packet>,
    source: &str,
) -> serde_json::Value {
    let drop_source = DropwatchDropSource::from_tag(event.meta.drop_source);
    let drop_reason = match drop_source {
        DropwatchDropSource::Hardware => field_str(&event.meta.trap_name),
        _ => reason_names.resolve(event.meta.drop_reason),
    };
    let frames = symbolizer.resolve(
        event.stack_frames(),
        node_platform::ksym::KSYM_STACK_MAX_DEPTH,
    );
    let mut body = serde_json::json!({
        "drop_source": drop_source.as_str(),
        "drop_reason": drop_reason,
        "drop_reason_group": field_str(&event.meta.trap_group_name),
        "drop_location": kernaddr(event.meta.drop_location),
        "comm": field_str(&event.meta.comm),
        "pid": event.meta.tgid_pid >> 32,
        "memory_cgroup_css_addr": kernaddr(event.meta.memcg_css_addr),
        "net_namespace_cookie": event.meta.netns_cookie,
        "net_namespace_inum": event.meta.netns_inum,
        "netdev_name": field_str(&event.meta.dev_name),
        "netdev_ifindex": event.meta.ifindex,
        "netdev_queue_mapping": event.meta.queue_mapping,
        "netdev_linkstatus": node_platform::linkstatus::flags_status_strings(event.meta.dev_flags),
        "packet_skb_addr": kernaddr(event.meta.skb_addr),
        "packet_eth_proto": format!("0x{:x}", event.pkt_hdr.eth_proto),
        "packet_len": event.pkt_hdr.pkt_len,
        "stack": frames.join("\n"),
        "source": source,
    });
    if let Some(packet) = packet {
        body["layers"] = packet.to_json();
    }
    body
}

/// Fixed-width device name of a drop (empty without a net_device).
pub fn event_device(event: &DropwatchPacketEvent) -> String {
    field_str(&event.meta.dev_name)
}

/// Narrow BPF port consumed by the collector.
pub trait DropwatchSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<DropwatchPacketEvent>;
    fn stats(&self) -> DropwatchProbeStats;
}

#[cfg(target_os = "linux")]
impl DropwatchSource for node_ebpf::linux::DropwatchProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<DropwatchPacketEvent> {
        node_ebpf::linux::DropwatchProbe::take_events(self)
    }
    fn stats(&self) -> DropwatchProbeStats {
        node_ebpf::linux::DropwatchProbe::stats(self)
    }
}

/// Kernel-stack symbolizer port (shared with softirq_tracing).
pub use crate::softirq_tracing::StackSymbolizer;

/// Packet-drop tracer. `correlation` (when wired by the run loop) feeds
/// every drop's skb address into the shared cache tcp_retransmit
/// correlates against.
pub struct DropwatchCollector {
    id: CollectorId,
    probe: Box<dyn DropwatchSource>,
    platform: Arc<dyn node_platform::Platform>,
    symbolizer: Box<dyn StackSymbolizer>,
    reason_names: DropReasonNames,
    correlation: Option<Arc<crate::tcp_retransmit::DropCorrelationCache>>,
    attribution: Option<Arc<ContainerAttribution>>,
    /// Packet filter (tcpdump subset); `None` passes all.
    filter: Option<crate::packet::filter::PacketFilter>,
    /// Drops rejected by the filter (self-monitoring).
    filtered: u64,
    /// Last cumulative BPF-side rate-limit count (reported as deltas).
    last_bpf_rate_limited: u64,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for DropwatchCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropwatchCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .field("btf_reasons", &self.reason_names.names.len())
            .finish()
    }
}

impl DropwatchCollector {
    /// Attribute events to containers (css / netns identity).
    pub fn with_attribution(mut self, attribution: Arc<ContainerAttribution>) -> Self {
        self.attribution = Some(attribution);
        self
    }

    pub fn new(
        probe: Box<dyn DropwatchSource>,
        platform: Arc<dyn node_platform::Platform>,
    ) -> Self {
        Self::with_parts(
            probe,
            platform,
            Box::new(crate::softirq_tracing::KsymSymbolizer),
            DropReasonNames::load().unwrap_or_default(),
        )
    }

    /// Wire the shared drop-correlation cache (the run loop shares one
    /// instance with tcp_retransmit).
    pub fn with_correlation(
        probe: Box<dyn DropwatchSource>,
        platform: Arc<dyn node_platform::Platform>,
        correlation: Arc<crate::tcp_retransmit::DropCorrelationCache>,
    ) -> Self {
        let mut collector = Self::new(probe, platform);
        collector.correlation = Some(correlation);
        collector
    }

    /// Only report drops whose packet passes `filter` (`MS_DROPWATCH_FILTER`,
    /// default `tcp` in the agent config).
    pub fn with_filter(mut self, filter: crate::packet::filter::PacketFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Drops rejected by the packet filter so far.
    pub fn filtered(&self) -> u64 {
        self.filtered
    }

    pub fn with_parts(
        probe: Box<dyn DropwatchSource>,
        platform: Arc<dyn node_platform::Platform>,
        symbolizer: Box<dyn StackSymbolizer>,
        reason_names: DropReasonNames,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("dropwatch"),
            probe,
            platform,
            symbolizer,
            reason_names,
            correlation: None,
            attribution: None,
            filter: None,
            filtered: 0,
            last_bpf_rate_limited: stats.bpf_rate_limited,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }
}

impl Collector for DropwatchCollector {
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

        let now_ms = u64::try_from(observed / 1_000_000).unwrap_or(0);
        let mut records: Vec<CollectedRecord> = Vec::new();
        for event in self.probe.take_events() {
            // Decode the captured headers and apply the packet filter
            // before anything else sees the drop.
            let packet = crate::packet::parse(&event.pkt_hdr);
            if let Some(filter) = &self.filter
                && !filter.matches(packet.as_ref())
            {
                self.filtered += 1;
                continue;
            }

            // Feed the shared correlation cache (tcp_retransmit matches
            // retransmits of the same connection against these reports).
            if let Some(cache) = &self.correlation {
                cache.add(crate::tcp_retransmit::DropRecord {
                    skb_addr: event.meta.skb_addr,
                    conn: packet
                        .as_ref()
                        .and_then(crate::drop_correlation::ConnKey::from_packet),
                    observed_ms: now_ms,
                });
            }

            let body = event_body(
                &event,
                &self.reason_names,
                self.symbolizer.as_ref(),
                packet.as_ref(),
                crate::tools::SOURCE_EVENTS,
            );
            records.push(CollectedRecord::Event(HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "dropwatch".to_string(),
                kind: EventKind::Anomaly,
                severity: Severity::Warn,
                time_unix_nano: clock.to_unix_ns(event.meta.ktime_ns),
                observed_time_unix_nano: observed,
                body,
                collector_name: Some("dropwatch".to_string()),
                task_id: None,
                resource: attributed_resource(
                    self.attribution.as_deref(),
                    EventCgroupNetns {
                        memory_css: event.meta.memcg_css_addr,
                        netns_cookie: event.meta.netns_cookie,
                        netns_inum: event.meta.netns_inum,
                        ktime_ns: event.meta.ktime_ns,
                    },
                    &resource,
                ),
            }));
        }

        // BPF-side rate limiting is reported, never silent: one
        // `agent.event_throttled` per tick with the suppressed count.
        let rate_limited = self
            .probe
            .stats()
            .bpf_rate_limited
            .saturating_sub(self.last_bpf_rate_limited);
        if rate_limited > 0 {
            self.last_bpf_rate_limited += rate_limited;
            let schema = host_observe::builtin_event_throttled_schema();
            records.push(CollectedRecord::Event(schema.health_event(
                serde_json::json!({
                    "throttled": { "dropwatch": rate_limited },
                    "stage": "bpf",
                }),
                observed,
                resource.clone(),
            )));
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
                    "collector": "dropwatch",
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
        events: Vec<DropwatchPacketEvent>,
        stats: Arc<std::sync::Mutex<DropwatchProbeStats>>,
    }

    impl DropwatchSource for FakeSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<DropwatchPacketEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> DropwatchProbeStats {
            let s = self.stats.lock().unwrap();
            DropwatchProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
                bpf_rate_limited: s.bpf_rate_limited,
            }
        }
    }

    struct FakeSymbolizer;

    impl StackSymbolizer for FakeSymbolizer {
        fn resolve(&self, stack: &[u64], max_depth: usize) -> Vec<String> {
            stack[..stack.len().min(max_depth)]
                .iter()
                .map(|&a| format!("sym_{a:#x}"))
                .collect()
        }
    }

    fn sample_event(source: u32, reason: u32) -> DropwatchPacketEvent {
        let mut event = DropwatchPacketEvent {
            meta: node_ebpf::abi::DropwatchPacketMeta {
                ktime_ns: 1,
                tgid_pid: (4242u64 << 32) | 99,
                netns_cookie: 7,
                skb_addr: 0xffff_8880_0000_1000,
                drop_location: 0xffff_ffff_b130_0000,
                memcg_css_addr: 0xffff_8e8a_5103_d000,
                ifindex: 2,
                dev_flags: 0x10003, // IFF_UP | IFF_LOWER_UP
                queue_mapping: 1,
                drop_reason: reason,
                netns_inum: 4026531840,
                drop_source: source,
                dev_name: *b"eth0\0\0\0\0\0\0\0\0\0\0\0\0",
                comm: *b"nginx\0\0\0\0\0\0\0\0\0\0\0",
                trap_name: [0u8; 64],
                trap_group_name: [0u8; 64],
            },
            pkt_hdr: node_ebpf::abi::DropwatchPacketRaw {
                eth_proto: 0x0800,
                raw_len: 120,
                has_eth_hdr: 1,
                pad: 0,
                pkt_len: 512,
                sk_state: 1,
                raw: [0u8; 120],
            },
            stack_size: 8,
            stack: [0u64; 127],
        };
        event.stack[0] = 0xffff_ffff_b130_0000;
        event
    }

    fn collector_with(source: u32, reason: u32) -> DropwatchCollector {
        DropwatchCollector::with_parts(
            Box::new(FakeSource {
                events: vec![sample_event(source, reason)],
                stats: Arc::new(std::sync::Mutex::new(DropwatchProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeSymbolizer),
            DropReasonNames::default(),
        )
    }

    #[test]
    fn software_drop_event_body_json_tags() {
        let mut collector = collector_with(1, 5);
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert_eq!(event.name, "dropwatch");
        assert_eq!(event.severity, Severity::Warn);
        assert_eq!(event.body["drop_source"], "software");
        // Numeric fallback when BTF names are unavailable.
        assert_eq!(event.body["drop_reason"], "5");
        assert_eq!(event.body["drop_location"], "0xffffffffb1300000");
        assert_eq!(event.body["comm"], "nginx");
        assert_eq!(event.body["pid"], 4242);
        assert_eq!(event.body["memory_cgroup_css_addr"], "0xffff8e8a5103d000");
        assert_eq!(event.body["netdev_name"], "eth0");
        assert_eq!(event.body["netdev_ifindex"], 2);
        assert_eq!(event.body["packet_skb_addr"], "0xffff888000001000");
        assert_eq!(event.body["packet_eth_proto"], "0x800");
        assert_eq!(event.body["packet_len"], 512);
        assert_eq!(event.body["stack"], "sym_0xffffffffb1300000");
        assert!(event.body["netdev_linkstatus"].is_array());

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
        event.validate().expect("valid event");
    }

    /// Ethernet + IPv4 + TCP SYN 10.0.0.1:43210 -> 10.0.0.2:80.
    fn tcp_capture() -> [u8; 120] {
        let mut raw = [0u8; 120];
        let frame: Vec<u8> = [
            &[
                0x52, 0x54, 0, 0x11, 0x22, 0x33, 0x52, 0x54, 0, 0xaa, 0xbb, 0xcc, 0x08, 0x00,
            ][..],
            &[
                0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ],
            &[
                0xa8, 0xca, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
            ],
        ]
        .concat();
        raw[..frame.len()].copy_from_slice(&frame);
        raw
    }

    fn tcp_collector() -> DropwatchCollector {
        let mut event = sample_event(1, 5);
        event.pkt_hdr.raw = tcp_capture();
        DropwatchCollector::with_parts(
            Box::new(FakeSource {
                events: vec![event],
                stats: Arc::new(std::sync::Mutex::new(DropwatchProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeSymbolizer),
            DropReasonNames::default(),
        )
    }

    #[test]
    fn decoded_layers_ride_in_the_body() {
        let records = tcp_collector().tick();
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        let layers = &event.body["layers"];
        assert_eq!(layers["label"], "IPv4/TCP");
        assert_eq!(layers["ipv4"]["saddr"], "10.0.0.1");
        assert_eq!(layers["tcp"]["dport"], 80);
        assert_eq!(layers["tcp"]["flags"], "SYN");
        assert_eq!(layers["tcp"]["sk_state"], "ESTABLISHED");
        // A zeroed capture decodes to nothing: `layers` is omitted.
        let records = collector_with(1, 5).tick();
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert!(event.body.get("layers").is_none());
    }

    #[test]
    fn packet_filter_rejects_before_correlation() {
        use crate::packet::filter::PacketFilter;
        let cache = Arc::new(crate::tcp_retransmit::DropCorrelationCache::new());
        let mut udp_only = tcp_collector().with_filter(PacketFilter::compile("udp").unwrap());
        udp_only.correlation = Some(cache.clone());
        assert!(udp_only.tick().is_empty());
        assert_eq!(udp_only.filtered(), 1);

        let conn = crate::drop_correlation::ConnKey::new(
            "10.0.0.2".parse().unwrap(),
            80,
            "10.0.0.1".parse().unwrap(),
            43210,
        );
        let now_ms = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        };
        assert_eq!(
            cache.correlate(conn, 0xffff_8880_0000_1000, now_ms()),
            crate::drop_correlation::DropCausal::NoDrop,
            "a filtered drop never reaches the cache"
        );

        let mut tcp_dst_80 =
            tcp_collector().with_filter(PacketFilter::compile("tcp and dst port 80").unwrap());
        tcp_dst_80.correlation = Some(cache.clone());
        assert_eq!(tcp_dst_80.tick().len(), 1);
        assert_eq!(
            cache.correlate(conn, 0xffff_8880_0000_1000, now_ms()),
            crate::drop_correlation::DropCausal::DropDirect
        );
        assert_eq!(
            cache.correlate(conn, 0x1, now_ms()),
            crate::drop_correlation::DropCausal::Drop4Tuple
        );
    }

    #[test]
    fn bpf_rate_limiting_is_reported_as_throttling() {
        let stats = Arc::new(std::sync::Mutex::new(DropwatchProbeStats::default()));
        let mut collector = DropwatchCollector::with_parts(
            Box::new(FakeSource {
                events: vec![],
                stats: stats.clone(),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeSymbolizer),
            DropReasonNames::default(),
        );
        assert!(collector.tick().is_empty());
        stats.lock().unwrap().bpf_rate_limited = 250;
        let records = collector.tick();
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("health event");
        };
        assert_eq!(event.name, "agent.event_throttled");
        assert_eq!(event.body["throttled"]["dropwatch"], 250);
        assert_eq!(event.body["stage"], "bpf");
        // Only the delta is reported.
        assert!(collector.tick().is_empty());
    }

    #[test]
    fn not_supported_reason_resolves_sentinel() {
        let names = DropReasonNames::default();
        assert_eq!(names.resolve(DROP_REASON_NOT_SUPPORTED), "NOT_SUPPORTED");
    }

    #[test]
    fn reason_names_map_values() {
        let mut names = DropReasonNames::default();
        names.names.insert(3, "TCP_INVALID_SEQUENCE".to_string());
        assert_eq!(names.resolve(3), "TCP_INVALID_SEQUENCE");
        assert_eq!(names.resolve(77), "77", "numeric fallback");
    }

    #[test]
    fn hardware_drop_reports_trap_name() {
        let mut event = sample_event(2, 0);
        event.meta.trap_name[..9].copy_from_slice(b"trap_name");
        event.meta.trap_group_name[..8].copy_from_slice(b"l2_drops");
        let mut collector = DropwatchCollector::with_parts(
            Box::new(FakeSource {
                events: vec![event],
                stats: Arc::new(std::sync::Mutex::new(DropwatchProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Box::new(FakeSymbolizer),
            DropReasonNames::default(),
        );
        let records = collector.tick();
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert_eq!(event.body["drop_source"], "hardware");
        assert_eq!(event.body["drop_reason"], "trap_name");
        assert_eq!(event.body["drop_reason_group"], "l2_drops");
    }
}
