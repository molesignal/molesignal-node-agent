//! `tcp_retransmit` event tracer: TCP retransmissions with reason
//! classification and drop correlation, computed in-process.
//!
//! Semantics:
//! - three event types (`tcp_retransmit_skb`, `tcp_retransmit_synack`,
//!   `tcp_send_loss_probe`) with the per-type classification table;
//! - phase (connect/data/close) from the TCP state or flags fallback;
//!   reason from the congestion-control state (RTO on Loss, fast vs
//!   reorder-prone-fast on Recovery by reord_seen/dsack_dups);
//! - `tcp_state` renders through the BPF_TCP_* name table and
//!   `tcp_flags` through the flag-set string table;
//! - drop correlation: a dropwatch skb address matching the retransmitted
//!   skb within the 2 s cache window marks the retransmit
//!   `drop_location = "host_software"`; 4-tuple correlation needs packet
//!   parsing in dropwatch events (deferred with the filter compiler).
//!
//! Deferred with the shared infrastructure: container attribution
//! (css/netns), the `--filter` pcap expression, and BPF-side rate
//! limiting (the event gate enforces the 100/s limit).

use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{TcpRetransmitEvent, TcpRetransmitEventType, TcpRetransmitProbeStats};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};
use crate::container_attribution::{ContainerAttribution, EventCgroupNetns, attributed_resource};

/// BPF_TCP_* state names (indexed by state value).
const TCP_STATE_NAMES: [&str; 13] = [
    "unknown",
    "ESTABLISHED",
    "SYN_SENT",
    "SYN_RECV",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "TIME_WAIT",
    "CLOSE",
    "CLOSE_WAIT",
    "LAST_ACK",
    "LISTEN",
    "CLOSING",
    "NEW_SYN_RECV",
];

/// Render a TCP state value.
pub fn tcp_state_name(state: u32) -> String {
    match TCP_STATE_NAMES.get(state as usize) {
        Some(name) => (*name).to_string(),
        None => format!("UNKNOWN({state})"),
    }
}

// BPF_TCP_* state values (uapi linux/bpf.h).
const BPF_TCP_ESTABLISHED: u32 = 1;
const BPF_TCP_SYN_SENT: u32 = 2;
const BPF_TCP_SYN_RECV: u32 = 3;
const BPF_TCP_FIN_WAIT1: u32 = 4;
const BPF_TCP_FIN_WAIT2: u32 = 5;
const BPF_TCP_TIME_WAIT: u32 = 6;
const BPF_TCP_CLOSE_WAIT: u32 = 8;
const BPF_TCP_LAST_ACK: u32 = 9;
const BPF_TCP_CLOSING: u32 = 11;
const BPF_TCP_NEW_SYN_RECV: u32 = 12;

// TCP flag bits (uapi linux/tcp.h).
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
#[cfg(test)]
const TCP_FLAG_PSH: u8 = 0x08;
#[cfg(test)]
const TCP_FLAG_ACK: u8 = 0x10;
#[cfg(test)]
const TCP_FLAG_ECE: u8 = 0x40;

/// Render the TCP flag set (`SYN|ACK|FIN|RST|PSH|URG|ECE|CWR` order,
/// e.g. "ACK|PSH"; zero renders empty). Shared with packet parsing
/// so the two renderings cannot drift.
pub fn tcp_flags_string(flags: u8) -> String {
    crate::packet::tcp_flags(flags)
}

/// Retransmit phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpRetransmitPhase {
    Connect,
    Data,
    Close,
}

impl TcpRetransmitPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            TcpRetransmitPhase::Connect => "connect",
            TcpRetransmitPhase::Data => "data",
            TcpRetransmitPhase::Close => "close",
        }
    }
}

/// Retransmit reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpRetransmitReason {
    Rto,
    FastRetransmit,
    ReorderProneFast,
    Tlp,
    Unknown,
}

impl TcpRetransmitReason {
    pub fn as_str(self) -> &'static str {
        match self {
            TcpRetransmitReason::Rto => "RTO",
            TcpRetransmitReason::FastRetransmit => "fast_retransmit",
            TcpRetransmitReason::ReorderProneFast => "reorder_prone_fast",
            TcpRetransmitReason::Tlp => "TLP",
            TcpRetransmitReason::Unknown => "unknown",
        }
    }
}

/// Ca-state values (`enum tcp_retransmit_ca_state`).
const CA_RECOVERY: u8 = 3;
const CA_LOSS: u8 = 4;

/// Classify one event.
pub fn classify_retransmit(ev: &TcpRetransmitEvent) -> (TcpRetransmitPhase, TcpRetransmitReason) {
    // Per-type table: synack -> connect/RTO, TLP -> data/TLP.
    match TcpRetransmitEventType::from_tag(ev.event_type) {
        Some(TcpRetransmitEventType::Synack) => {
            return (TcpRetransmitPhase::Connect, TcpRetransmitReason::Rto);
        }
        Some(TcpRetransmitEventType::Tlp) => {
            return (TcpRetransmitPhase::Data, TcpRetransmitReason::Tlp);
        }
        _ => {}
    }

    // SKB events classify from state and congestion control.
    let phase = classify_skb_phase(ev.state, ev.tcp_flags);
    let reason = classify_skb_reason(ev, phase);
    (phase, reason)
}

fn classify_skb_phase(state: u32, tcp_flags: u8) -> TcpRetransmitPhase {
    match state {
        BPF_TCP_SYN_SENT | BPF_TCP_SYN_RECV | BPF_TCP_NEW_SYN_RECV => TcpRetransmitPhase::Connect,
        BPF_TCP_ESTABLISHED => TcpRetransmitPhase::Data,
        BPF_TCP_FIN_WAIT1 | BPF_TCP_CLOSE_WAIT | BPF_TCP_LAST_ACK | BPF_TCP_CLOSING
        | BPF_TCP_FIN_WAIT2 | BPF_TCP_TIME_WAIT => TcpRetransmitPhase::Close,
        // CLOSE (7) and unknown states fall back to the flags.
        _ => phase_from_flags(tcp_flags),
    }
}

fn classify_skb_reason(ev: &TcpRetransmitEvent, phase: TcpRetransmitPhase) -> TcpRetransmitReason {
    match ev.ca_state {
        CA_LOSS => TcpRetransmitReason::Rto,
        CA_RECOVERY => {
            if ev.reord_seen != 0 || ev.dsack_dups != 0 {
                TcpRetransmitReason::ReorderProneFast
            } else {
                TcpRetransmitReason::FastRetransmit
            }
        }
        _ => {
            if phase == TcpRetransmitPhase::Connect || phase == TcpRetransmitPhase::Close {
                TcpRetransmitReason::Rto
            } else {
                TcpRetransmitReason::Unknown
            }
        }
    }
}

fn phase_from_flags(flags: u8) -> TcpRetransmitPhase {
    if flags & TCP_FLAG_SYN != 0 {
        return TcpRetransmitPhase::Connect;
    }
    if flags & TCP_FLAG_FIN != 0 {
        return TcpRetransmitPhase::Close;
    }
    TcpRetransmitPhase::Data
}

pub use crate::drop_correlation::{ConnKey, DropCausal, DropCorrelationCache, DropRecord};

/// Source / destination address of a retransmit (IPv4 or IPv6).
pub fn event_addrs(event: &TcpRetransmitEvent) -> Option<(std::net::IpAddr, std::net::IpAddr)> {
    let src = event
        .saddr_v4()
        .map(std::net::IpAddr::V4)
        .or_else(|| event.saddr_v6().map(std::net::IpAddr::V6))?;
    let dst = event
        .daddr_v4()
        .map(std::net::IpAddr::V4)
        .or_else(|| event.daddr_v6().map(std::net::IpAddr::V6))?;
    Some((src, dst))
}

/// The `tcp_retransmit` event body (stable json tags), shared by the collector and the `tcpshark` tool
/// (`crate::tools`) so both emit the same schema. `drop_location` is the
/// drop-correlation verdict (empty when uncorrelated); `source` is `events`
/// or `tools`.
pub fn event_body(
    event: &TcpRetransmitEvent,
    drop_location: &str,
    source: &str,
) -> serde_json::Value {
    let event_type = TcpRetransmitEventType::from_tag(event.event_type);
    // A SYN-ACK retransmit always reports SYN|ACK.
    let tcp_flags = if event_type == Some(TcpRetransmitEventType::Synack) {
        TCP_FLAGS_SYN_ACK
    } else {
        event.tcp_flags
    };
    let (phase, reason) = classify_retransmit(event);
    let (saddr, daddr) = event_addrs(event)
        .map(|(s, d)| (s.to_string(), d.to_string()))
        .unwrap_or_default();
    serde_json::json!({
        "tcp_reason": reason.as_str(),
        "comm": event.comm_str(),
        "pid": event.tgid_pid >> 32,
        "memory_cgroup_css_addr": kernaddr(event.memcg_css_addr),
        "net_namespace_cookie": event.netns_cookie,
        "net_namespace_inum": event.netns_inum,
        "tcp_state": tcp_state_name(event.state),
        "tcp_saddr": saddr,
        "tcp_daddr": daddr,
        "tcp_sport": event.sport,
        "tcp_dport": event.dport,
        "tcp_seq": event.tcp_seq,
        "tcp_ack_seq": event.tcp_ack,
        "tcp_end_seq": event.tcp_end_seq,
        "tcp_flags": tcp_flags_string(tcp_flags),
        "phase": phase.as_str(),
        "event_type": event_type.map(|t| t.as_str()).unwrap_or("unknown"),
        "ca_state": event.ca_state,
        "icsk_retransmits": event.icsk_retransmits,
        "icsk_pending": event.icsk_pending,
        "reord_seen": event.reord_seen,
        "dsack_dups": event.dsack_dups,
        "skb_addr": kernaddr(event.skb_addr),
        "drop_location": drop_location,
        "source": source,
    })
}

/// `SYN|ACK`.
const TCP_FLAGS_SYN_ACK: u8 = 0x12;

/// Narrow BPF port consumed by the collector.
pub trait TcpRetransmitSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<TcpRetransmitEvent>;
    fn stats(&self) -> TcpRetransmitProbeStats;
}

#[cfg(target_os = "linux")]
impl TcpRetransmitSource for node_ebpf::linux::TcpRetransmitProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<TcpRetransmitEvent> {
        node_ebpf::linux::TcpRetransmitProbe::take_events(self)
    }
    fn stats(&self) -> TcpRetransmitProbeStats {
        node_ebpf::linux::TcpRetransmitProbe::stats(self)
    }
}

/// kernaddr format shared with dropwatch.
fn kernaddr(addr: u64) -> String {
    if addr == 0 {
        String::new()
    } else {
        format!("{addr:#018x}")
    }
}

/// TCP retransmission tracer. `correlation` is shared with the dropwatch
/// collector (both live in the same agent; the run loop wires the same
/// cache into both).
pub struct TcpRetransmitCollector {
    id: CollectorId,
    probe: Box<dyn TcpRetransmitSource>,
    platform: Arc<dyn node_platform::Platform>,
    correlation: Arc<DropCorrelationCache>,
    attribution: Option<Arc<ContainerAttribution>>,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for TcpRetransmitCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpRetransmitCollector")
            .field("id", &self.id)
            .field("error_count", &self.error_count)
            .finish()
    }
}

impl TcpRetransmitCollector {
    /// Attribute events to containers (css / netns identity).
    pub fn with_attribution(mut self, attribution: Arc<ContainerAttribution>) -> Self {
        self.attribution = Some(attribution);
        self
    }

    pub fn new(
        probe: Box<dyn TcpRetransmitSource>,
        platform: Arc<dyn node_platform::Platform>,
        correlation: Arc<DropCorrelationCache>,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("tcp_retransmit"),
            probe,
            platform,
            correlation,
            attribution: None,
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }
}

impl Collector for TcpRetransmitCollector {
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
        let now_ms = u64::try_from(observed / 1_000_000).unwrap_or(0);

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
            let event_type = TcpRetransmitEventType::from_tag(event.event_type);

            // Drop correlation by connection applies to every retransmit
            // type; only skb retransmits carry a comparable skb address.
            let skb_addr = if event_type == Some(TcpRetransmitEventType::Skb) {
                event.skb_addr
            } else {
                0
            };
            let causal = match event_addrs(&event) {
                Some((s, d)) => self.correlation.correlate(
                    ConnKey::new(s, event.sport, d, event.dport),
                    skb_addr,
                    now_ms,
                ),
                None => DropCausal::NoDrop,
            };

            records.push(CollectedRecord::Event(HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "tcp_retransmit".to_string(),
                kind: EventKind::Anomaly,
                severity: Severity::Warn,
                time_unix_nano: clock.to_unix_ns(event.ktime_ns),
                observed_time_unix_nano: observed,
                body: event_body(&event, causal.drop_location(), crate::tools::SOURCE_EVENTS),
                collector_name: Some("tcp_retransmit".to_string()),
                task_id: None,
                resource: attributed_resource(
                    self.attribution.as_deref(),
                    EventCgroupNetns {
                        memory_css: event.memcg_css_addr,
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
                    "collector": "tcp_retransmit",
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
        events: Vec<TcpRetransmitEvent>,
        stats: Arc<std::sync::Mutex<TcpRetransmitProbeStats>>,
    }

    impl TcpRetransmitSource for FakeSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<TcpRetransmitEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> TcpRetransmitProbeStats {
            let s = self.stats.lock().unwrap();
            TcpRetransmitProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    fn sample_event(event_type: u8, state: u32, ca_state: u8) -> TcpRetransmitEvent {
        let mut event = TcpRetransmitEvent {
            ktime_ns: 1,
            tgid_pid: (4242u64 << 32) | 99,
            memcg_css_addr: 0,
            skb_addr: 0xffff_8880_0000_2000,
            netns_cookie: 0,
            netns_inum: 0,
            state,
            reord_seen: 0,
            dsack_dups: 0,
            tcp_seq: 100,
            tcp_ack: 200,
            tcp_end_seq: 300,
            sport: 12345,
            dport: 80,
            family: 2, // AF_INET
            ca_state,
            icsk_retransmits: 2,
            event_type,
            icsk_pending: 0,
            tcp_flags: TCP_FLAG_ACK | TCP_FLAG_PSH,
            saddr: [0u8; 16],
            daddr: [0u8; 16],
            comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
            _pad: 0,
        };
        event.saddr[..4].copy_from_slice(&[10, 0, 0, 1]);
        event.daddr[..4].copy_from_slice(&[10, 0, 0, 2]);
        event
    }

    fn collector_with(events: Vec<TcpRetransmitEvent>) -> TcpRetransmitCollector {
        TcpRetransmitCollector::new(
            Box::new(FakeSource {
                events,
                stats: Arc::new(std::sync::Mutex::new(TcpRetransmitProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            Arc::new(DropCorrelationCache::new()),
        )
    }

    #[test]
    fn state_names_follow_the_bpf_tcp_table() {
        assert_eq!(tcp_state_name(1), "ESTABLISHED");
        assert_eq!(tcp_state_name(2), "SYN_SENT");
        assert_eq!(tcp_state_name(12), "NEW_SYN_RECV");
        assert_eq!(tcp_state_name(0), "unknown");
        assert_eq!(tcp_state_name(99), "UNKNOWN(99)");
    }

    #[test]
    fn flags_render_as_a_pipe_joined_set() {
        assert_eq!(tcp_flags_string(TCP_FLAG_ACK | TCP_FLAG_PSH), "ACK|PSH");
        assert_eq!(tcp_flags_string(TCP_FLAG_SYN), "SYN");
        assert_eq!(tcp_flags_string(0), "");
        assert_eq!(
            tcp_flags_string(TCP_FLAG_FIN | TCP_FLAG_ACK | TCP_FLAG_ECE),
            "ACK|FIN|ECE"
        );
    }

    #[test]
    fn classifies_skb_established_fast_retransmit() {
        let ev = sample_event(1, BPF_TCP_ESTABLISHED, CA_RECOVERY);
        let (phase, reason) = classify_retransmit(&ev);
        assert_eq!(phase, TcpRetransmitPhase::Data);
        assert_eq!(reason, TcpRetransmitReason::FastRetransmit);

        // Reorder metrics flip the reason.
        let mut ev = ev;
        ev.reord_seen = 3;
        let (_, reason) = classify_retransmit(&ev);
        assert_eq!(reason, TcpRetransmitReason::ReorderProneFast);
    }

    #[test]
    fn classifies_ca_loss_as_rto_and_connect_from_state() {
        let ev = sample_event(1, BPF_TCP_ESTABLISHED, CA_LOSS);
        let (_, reason) = classify_retransmit(&ev);
        assert_eq!(reason, TcpRetransmitReason::Rto);

        let ev = sample_event(1, BPF_TCP_SYN_SENT, 0);
        let (phase, reason) = classify_retransmit(&ev);
        assert_eq!(phase, TcpRetransmitPhase::Connect);
        assert_eq!(reason, TcpRetransmitReason::Rto);
    }

    #[test]
    fn classifies_synack_and_tlp_from_the_type_table() {
        let ev = sample_event(2, 0, 0);
        let (phase, reason) = classify_retransmit(&ev);
        assert_eq!(phase, TcpRetransmitPhase::Connect);
        assert_eq!(reason, TcpRetransmitReason::Rto);

        let ev = sample_event(3, BPF_TCP_ESTABLISHED, 0);
        let (phase, reason) = classify_retransmit(&ev);
        assert_eq!(phase, TcpRetransmitPhase::Data);
        assert_eq!(reason, TcpRetransmitReason::Tlp);
    }

    #[test]
    fn phase_falls_back_to_flags_on_unknown_state() {
        let ev = sample_event(1, 99, 0);
        // Flags are ACK|PSH: data phase.
        let (phase, _) = classify_retransmit(&ev);
        assert_eq!(phase, TcpRetransmitPhase::Data);

        let mut ev = ev;
        ev.tcp_flags = TCP_FLAG_SYN;
        let (phase, _) = classify_retransmit(&ev);
        assert_eq!(phase, TcpRetransmitPhase::Connect);
    }

    #[test]
    fn event_body_uses_stable_json_tags() {
        let mut collector = collector_with(vec![sample_event(1, BPF_TCP_ESTABLISHED, CA_RECOVERY)]);
        let records = collector.tick();
        assert_eq!(records.len(), 1);
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert_eq!(event.name, "tcp_retransmit");
        assert_eq!(event.severity, Severity::Warn);
        assert_eq!(event.body["tcp_reason"], "fast_retransmit");
        assert_eq!(event.body["comm"], "curl");
        assert_eq!(event.body["pid"], 4242);
        assert_eq!(event.body["tcp_state"], "ESTABLISHED");
        assert_eq!(event.body["tcp_saddr"], "10.0.0.1");
        assert_eq!(event.body["tcp_daddr"], "10.0.0.2");
        assert_eq!(event.body["tcp_sport"], 12345);
        assert_eq!(event.body["tcp_dport"], 80);
        assert_eq!(event.body["tcp_seq"], 100);
        assert_eq!(event.body["tcp_ack_seq"], 200);
        assert_eq!(event.body["tcp_end_seq"], 300);
        assert_eq!(event.body["tcp_flags"], "ACK|PSH");
        assert_eq!(event.body["phase"], "data");
        assert_eq!(event.body["event_type"], "tcp_retransmit_skb");
        assert_eq!(event.body["ca_state"], CA_RECOVERY);
        assert_eq!(event.body["icsk_retransmits"], 2);
        assert_eq!(event.body["skb_addr"], "0xffff888000002000");
        assert_eq!(event.body["drop_location"], "network_or_host_hardware");

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        registry.validate_event(event).expect("schema-valid");
        event.validate().expect("valid event");
    }

    #[test]
    fn correlated_drop_marks_host_software() {
        let cache = Arc::new(DropCorrelationCache::new());
        // The collector correlates with the real wall clock; seed the
        // drop at "now" so the 2 s window covers the tick.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        // sample_event(): 10.0.0.1:12345 -> 10.0.0.2:80; the drop was seen
        // in the reverse direction (key is direction independent).
        cache.add(DropRecord {
            skb_addr: 0xffff_8880_0000_2000,
            conn: Some(ConnKey::new(
                "10.0.0.2".parse().unwrap(),
                80,
                "10.0.0.1".parse().unwrap(),
                12345,
            )),
            observed_ms: now_ms,
        });
        let mut collector = TcpRetransmitCollector::new(
            Box::new(FakeSource {
                events: vec![sample_event(1, BPF_TCP_ESTABLISHED, CA_LOSS)],
                stats: Arc::new(std::sync::Mutex::new(TcpRetransmitProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            cache,
        );
        let records = collector.tick();
        let CollectedRecord::Event(event) = &records[0] else {
            panic!("event");
        };
        assert_eq!(event.body["drop_location"], "host_software");
    }
}
