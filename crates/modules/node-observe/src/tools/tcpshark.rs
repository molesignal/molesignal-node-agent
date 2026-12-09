//! `tcpshark` tool engine (retransmit mode): the tcp_retransmit probe, TLP
//! selection and filter, emitting the shared `tcp_retransmit` event body.
//!
//! The filter runs against the connection the retransmit belongs to (a
//! synthesized IP + TCP header from the event's 4-tuple, sequence numbers
//! and flags), in userspace rather than against the skb in BPF.

use std::net::IpAddr;

use node_ebpf::abi::{TcpRetransmitEvent, TcpRetransmitEventType};

use super::{EngineCounters, SOURCE_TOOLS, ToolEngine, ToolName, ToolRecord};
use crate::container_attribution::EventCgroupNetns;
use crate::packet::filter::PacketFilter;
use crate::packet::{Ipv4, Ipv6, Packet, Tcp};
use crate::tcp_retransmit::{TcpRetransmitSource, event_addrs, event_body};

const IPPROTO_TCP: u8 = 6;

pub struct TcpsharkTool {
    source: Box<dyn TcpRetransmitSource>,
    filter: PacketFilter,
    enable_tlp: bool,
    filtered: u64,
}

/// The connection a retransmit belongs to, as a decoded packet.
pub fn connection_packet(event: &TcpRetransmitEvent) -> Option<Packet> {
    let (src, dst) = event_addrs(event)?;
    let mut packet = Packet {
        tcp: Some(Tcp {
            sport: event.sport,
            dport: event.dport,
            seq: event.tcp_seq,
            ack_seq: event.tcp_ack,
            data_offset: 0,
            flags: event.tcp_flags,
            window: 0,
            checksum: 0,
            urgent: 0,
            sk_state: String::new(),
        }),
        ..Packet::default()
    };
    match (src, dst) {
        (IpAddr::V4(saddr), IpAddr::V4(daddr)) => {
            packet.ipv4 = Some(Ipv4 {
                ihl: 5,
                tos: 0,
                length: 0,
                id: 0,
                flags: 0,
                frag_offset: 0,
                ttl: 0,
                protocol: IPPROTO_TCP,
                checksum: 0,
                saddr,
                daddr,
            });
        }
        (IpAddr::V6(saddr), IpAddr::V6(daddr)) => {
            packet.ipv6 = Some(Ipv6 {
                traffic_class: 0,
                flow_label: 0,
                length: 0,
                next_header: IPPROTO_TCP,
                hop_limit: 0,
                saddr,
                daddr,
            });
        }
        _ => return None,
    }
    Some(packet)
}

impl TcpsharkTool {
    pub fn new(
        source: Box<dyn TcpRetransmitSource>,
        filter: PacketFilter,
        enable_tlp: bool,
    ) -> Self {
        Self {
            source,
            filter,
            enable_tlp,
            filtered: 0,
        }
    }

    fn record(&mut self, event: &TcpRetransmitEvent, observed: i64) -> Option<ToolRecord> {
        let tlp =
            TcpRetransmitEventType::from_tag(event.event_type) == Some(TcpRetransmitEventType::Tlp);
        if (tlp && !self.enable_tlp) || !self.filter.matches(connection_packet(event).as_ref()) {
            self.filtered += 1;
            return None;
        }
        Some(ToolRecord {
            event_name: ToolName::Tcpshark.event_name(),
            domain: host_observe::event::EventDomain::HostKernel,
            kind: host_observe::event::EventKind::Anomaly,
            severity: host_observe::event::Severity::Warn,
            observed_unix_nano: observed,
            body: event_body(event, "", SOURCE_TOOLS),
            ids: EventCgroupNetns {
                memory_css: event.memcg_css_addr,
                netns_cookie: event.netns_cookie,
                netns_inum: event.netns_inum,
                ktime_ns: event.ktime_ns,
            },
            profile: None,
        })
    }
}

impl ToolEngine for TcpsharkTool {
    fn tool(&self) -> ToolName {
        ToolName::Tcpshark
    }

    fn poll(&mut self, observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        self.source.poll().map_err(|e| e.to_string())?;
        let events = self.source.take_events();
        Ok(events
            .iter()
            .filter_map(|e| self.record(e, observed_unix_nano))
            .collect())
    }

    fn counters(&self) -> EngineCounters {
        let stats = self.source.stats();
        EngineCounters {
            filtered: self.filtered,
            lost_samples: stats.lost_samples,
            bpf_rate_limited: 0,
        }
    }
}
