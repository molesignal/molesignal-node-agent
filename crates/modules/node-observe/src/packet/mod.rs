//! Packet-header parsing for dropwatch: the captured header bytes become a
//! layered [`Packet`] rendered as the `layers` JSON, evaluated by the
//! dropwatch [`filter`] and keyed into the tcp_retransmit drop-correlation
//! cache.
//!
//! Decoding follows a gopacket-style `DecodingLayerParser` chain
//! (Ethernet -> IPv4/IPv6/ARP -> TCP/UDP/ICMPv4/ICMPv6): unsupported
//! next layers (VLAN tags, IPv6 extension headers, IPv4 fragments) stop
//! decoding, and a frame with no protocol layer has no `layers`.

pub mod filter;
mod names;
mod parse;

use std::net::IpAddr;

use serde_json::{Map, Value, json};

pub use parse::parse;

/// `ether` layer (only when the capture includes the MAC header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ether {
    pub saddr: [u8; 6],
    pub daddr: [u8; 6],
    pub ether_type: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4 {
    pub ihl: u8,
    pub tos: u8,
    pub length: u16,
    pub id: u16,
    pub flags: u8,
    pub frag_offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub saddr: std::net::Ipv4Addr,
    pub daddr: std::net::Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6 {
    pub traffic_class: u8,
    pub flow_label: u32,
    pub length: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub saddr: std::net::Ipv6Addr,
    pub daddr: std::net::Ipv6Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tcp {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack_seq: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent: u16,
    /// Socket state name from the capture (`sk_state`), empty when absent.
    pub sk_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Udp {
    pub sport: u16,
    pub dport: u16,
    pub length: u16,
    pub checksum: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmp {
    pub v6: bool,
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    /// Echo id/seq (ICMPv4 only).
    pub id: u16,
    pub seq: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arp {
    pub addr_type: u16,
    pub protocol: u16,
    pub hw_address_size: u8,
    pub prot_address_size: u8,
    pub operation: u16,
    pub sender_mac: Vec<u8>,
    pub sender_ip: Vec<u8>,
    pub target_mac: Vec<u8>,
    pub target_ip: Vec<u8>,
}

/// A decoded packet: the set of present layers is what was parsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Packet {
    pub ether: Option<Ether>,
    pub ipv4: Option<Ipv4>,
    pub ipv6: Option<Ipv6>,
    pub tcp: Option<Tcp>,
    pub udp: Option<Udp>,
    pub icmp: Option<Icmp>,
    pub arp: Option<Arp>,
}

/// Lowercase colon-separated MAC: `aa:bb:cc:dd:ee:ff`.
pub(crate) fn mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Text form of raw ARP protocol addresses (dotted quad for IPv4).
fn ip_bytes(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
        16 => {
            let octets: [u8; 16] = bytes.try_into().unwrap();
            std::net::Ipv6Addr::from(octets).to_string()
        }
        0 => "<nil>".into(),
        _ => format!("?{}", mac(bytes).replace(':', "")),
    }
}

/// TCP flag names, `|`-joined in `SYN|ACK|FIN|RST|PSH|URG|ECE|CWR` order.
pub fn tcp_flags(flags: u8) -> String {
    const NAMES: [(u8, &str); 8] = [
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x20, "URG"),
        (0x40, "ECE"),
        (0x80, "CWR"),
    ];
    NAMES
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join("|")
}

impl Packet {
    /// Layer label: `IPv4/TCP`, `IPv6/ICMPv6`, `ARP`, `IPv4`, ...
    pub fn label(&self) -> String {
        if self.arp.is_some() {
            return "ARP".into();
        }
        let l3 = if self.ipv4.is_some() {
            "IPv4"
        } else if self.ipv6.is_some() {
            "IPv6"
        } else {
            ""
        };
        let l4 = if self.tcp.is_some() {
            "TCP"
        } else if self.udp.is_some() {
            "UDP"
        } else if self.icmp.is_some() {
            if self.ipv6.is_some() {
                "ICMPv6"
            } else {
                "ICMP"
            }
        } else {
            ""
        };
        match (l3.is_empty(), l4.is_empty()) {
            (false, false) => format!("{l3}/{l4}"),
            (false, true) => l3.into(),
            (true, false) => l4.into(),
            (true, true) => "unknown".into(),
        }
    }

    /// Source/destination IP of the L3 layer.
    pub fn l3_addrs(&self) -> Option<(IpAddr, IpAddr)> {
        if let Some(ip) = &self.ipv4 {
            return Some((IpAddr::V4(ip.saddr), IpAddr::V4(ip.daddr)));
        }
        self.ipv6
            .as_ref()
            .map(|ip| (IpAddr::V6(ip.saddr), IpAddr::V6(ip.daddr)))
    }

    /// The `layers` JSON (stable field names; absent layers and zero or
    /// empty fields are omitted).
    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("label".into(), json!(self.label()));
        if let Some(e) = &self.ether {
            out.insert(
                "ether".into(),
                json!({
                    "saddr": mac(&e.saddr),
                    "daddr": mac(&e.daddr),
                    "type": names::ethernet_type(e.ether_type),
                }),
            );
        }
        if let Some(ip) = &self.ipv4 {
            let mut v = json!({
                "version": 4,
                "ihl": ip.ihl,
                "tos": ip.tos,
                "len": ip.length,
                "id": ip.id,
                "ttl": ip.ttl,
                "protocol": names::ip_protocol(ip.protocol),
                "checksum": ip.checksum,
                "saddr": ip.saddr.to_string(),
                "daddr": ip.daddr.to_string(),
            });
            let flags = names::ipv4_flags(ip.flags);
            if !flags.is_empty() {
                v["flags"] = json!(flags);
            }
            if ip.frag_offset != 0 {
                v["frag_offset"] = json!(ip.frag_offset);
            }
            out.insert("ipv4".into(), v);
        }
        if let Some(ip) = &self.ipv6 {
            out.insert(
                "ipv6".into(),
                json!({
                    "version": 6,
                    "traffic_class": ip.traffic_class,
                    "flow_label": ip.flow_label,
                    "len": ip.length,
                    "next_header": names::ip_protocol(ip.next_header),
                    "hop_limit": ip.hop_limit,
                    "saddr": ip.saddr.to_string(),
                    "daddr": ip.daddr.to_string(),
                }),
            );
        }
        if let Some(t) = &self.tcp {
            let mut v = json!({
                "sport": t.sport,
                "dport": t.dport,
                "seq": t.seq,
                "ack_seq": t.ack_seq,
                "data_offset": t.data_offset,
                "flags": tcp_flags(t.flags),
                "window": t.window,
                "checksum": t.checksum,
            });
            if t.urgent != 0 {
                v["urgent"] = json!(t.urgent);
            }
            if !t.sk_state.is_empty() {
                v["sk_state"] = json!(t.sk_state);
            }
            out.insert("tcp".into(), v);
        }
        if let Some(u) = &self.udp {
            out.insert(
                "udp".into(),
                json!({
                    "sport": u.sport,
                    "dport": u.dport,
                    "len": u.length,
                    "checksum": u.checksum,
                }),
            );
        }
        if let Some(i) = &self.icmp {
            let type_str = if i.v6 {
                names::icmpv6_type_code(i.icmp_type, i.code)
            } else {
                names::icmpv4_type_code(i.icmp_type, i.code)
            };
            let mut v = json!({
                "type": type_str,
                "code": i.code,
                "checksum": i.checksum,
            });
            if i.id != 0 {
                v["id"] = json!(i.id);
            }
            if i.seq != 0 {
                v["seq"] = json!(i.seq);
            }
            out.insert("icmp".into(), v);
        }
        if let Some(a) = &self.arp {
            out.insert(
                "arp".into(),
                json!({
                    "addr_type": names::link_type(a.addr_type),
                    "protocol": names::ethernet_type(a.protocol),
                    "hw_address_size": a.hw_address_size,
                    "prot_address_size": a.prot_address_size,
                    "operation": match a.operation {
                        1 => "request".to_string(),
                        2 => "reply".to_string(),
                        op => format!("UNKNOWN({op})"),
                    },
                    "sender_mac": mac(&a.sender_mac),
                    "sender_ip": ip_bytes(&a.sender_ip),
                    "target_mac": mac(&a.target_mac),
                    "target_ip": ip_bytes(&a.target_ip),
                }),
            );
        }
        Value::Object(out)
    }
}
