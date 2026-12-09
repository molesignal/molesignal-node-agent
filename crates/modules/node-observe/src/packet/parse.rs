//! Header decoder over the dropwatch capture (a gopacket-style
//! `DecodingLayerParser` chain).

use std::net::{Ipv4Addr, Ipv6Addr};

use node_ebpf::abi::DropwatchPacketRaw;

use super::{Arp, Ether, Icmp, Ipv4, Ipv6, Packet, Tcp, Udp};

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IPV6: u16 = 0x86dd;

/// TCP state names (index = kernel TCP state).
fn tcp_state_name(state: u32) -> String {
    const NAMES: [&str; 13] = [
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
    NAMES
        .get(state as usize)
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("UNKNOWN({state})"))
}

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Decode a dropwatch capture. `None` when no protocol layer decodes
/// (empty capture, unsupported EtherType, malformed L3).
pub fn parse(raw: &DropwatchPacketRaw) -> Option<Packet> {
    let len = usize::from(raw.raw_len).min(raw.raw.len());
    let bytes = &raw.raw[..len];
    let mut packet = Packet::default();

    // L2: real Ethernet header, or the protocol from skb->protocol.
    let (ether_type, l3) = if raw.has_eth_hdr == 1 {
        if bytes.len() < ETH_HDR_LEN {
            return None;
        }
        let ether = Ether {
            daddr: bytes[0..6].try_into().unwrap(),
            saddr: bytes[6..12].try_into().unwrap(),
            ether_type: be16(bytes, 12),
        };
        let ether_type = ether.ether_type;
        packet.ether = Some(ether);
        (ether_type, &bytes[ETH_HDR_LEN..])
    } else {
        (raw.eth_proto, bytes)
    };

    match ether_type {
        ETH_P_IP => decode_ipv4(l3, raw.sk_state, &mut packet),
        ETH_P_IPV6 => decode_ipv6(l3, raw.sk_state, &mut packet),
        ETH_P_ARP => packet.arp = decode_arp(l3),
        _ => {}
    }

    let has_protocol = packet.ipv4.is_some()
        || packet.ipv6.is_some()
        || packet.tcp.is_some()
        || packet.udp.is_some()
        || packet.icmp.is_some()
        || packet.arp.is_some();
    has_protocol.then_some(packet)
}

fn decode_ipv4(data: &[u8], sk_state: u32, packet: &mut Packet) {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return;
    }
    let ihl = data[0] & 0x0f;
    let length = be16(data, 2);
    let header_len = usize::from(ihl) * 4;
    // gopacket: total length below the minimum, short IHL, IHL beyond the
    // total length or beyond the captured bytes are decode errors.
    if length < 20 || ihl < 5 || header_len > usize::from(length) || header_len > data.len() {
        return;
    }
    let frag = be16(data, 6);
    let ip = Ipv4 {
        ihl,
        tos: data[1],
        length,
        id: be16(data, 4),
        flags: (frag >> 13) as u8,
        frag_offset: frag & 0x1fff,
        ttl: data[8],
        protocol: data[9],
        checksum: be16(data, 10),
        saddr: Ipv4Addr::new(data[12], data[13], data[14], data[15]),
        daddr: Ipv4Addr::new(data[16], data[17], data[18], data[19]),
    };
    let end = data.len().min(usize::from(length));
    let payload = &data[header_len..end.max(header_len)];
    let fragmented = ip.flags & 0x1 != 0 || ip.frag_offset != 0;
    let protocol = ip.protocol;
    packet.ipv4 = Some(ip);
    if !fragmented {
        decode_l4(protocol, payload, sk_state, false, packet);
    }
}

fn decode_ipv6(data: &[u8], sk_state: u32, packet: &mut Packet) {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return;
    }
    let length = be16(data, 4);
    let ip = Ipv6 {
        traffic_class: (data[0] << 4) | (data[1] >> 4),
        flow_label: be32(data, 0) & 0x000f_ffff,
        length,
        next_header: data[6],
        hop_limit: data[7],
        saddr: Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).unwrap()),
        daddr: Ipv6Addr::from(<[u8; 16]>::try_from(&data[24..40]).unwrap()),
    };
    let end = data.len().min(40 + usize::from(length));
    let next = ip.next_header;
    packet.ipv6 = Some(ip);
    decode_l4(next, &data[40..end], sk_state, true, packet);
}

fn decode_l4(protocol: u8, data: &[u8], sk_state: u32, v6: bool, packet: &mut Packet) {
    match (protocol, v6) {
        (6, _) => packet.tcp = decode_tcp(data, sk_state),
        (17, _) if data.len() >= 8 => {
            packet.udp = Some(Udp {
                sport: be16(data, 0),
                dport: be16(data, 2),
                length: be16(data, 4),
                checksum: be16(data, 6),
            });
        }
        (1, false) if data.len() >= 8 => {
            packet.icmp = Some(Icmp {
                v6: false,
                icmp_type: data[0],
                code: data[1],
                checksum: be16(data, 2),
                id: be16(data, 4),
                seq: be16(data, 6),
            });
        }
        (58, true) if data.len() >= 4 => {
            packet.icmp = Some(Icmp {
                v6: true,
                icmp_type: data[0],
                code: data[1],
                checksum: be16(data, 2),
                id: 0,
                seq: 0,
            });
        }
        // Truncated L4, extension headers, GRE, ...: stop.
        _ => {}
    }
}

fn decode_tcp(data: &[u8], sk_state: u32) -> Option<Tcp> {
    if data.len() < 20 {
        return None;
    }
    let data_offset = data[12] >> 4;
    // gopacket: offset below 5 words or beyond the bytes is an error.
    if data_offset < 5 || usize::from(data_offset) * 4 > data.len() {
        return None;
    }
    Some(Tcp {
        sport: be16(data, 0),
        dport: be16(data, 2),
        seq: be32(data, 4),
        ack_seq: be32(data, 8),
        data_offset,
        flags: data[13],
        window: be16(data, 14),
        checksum: be16(data, 16),
        urgent: be16(data, 18),
        sk_state: tcp_state_name(sk_state),
    })
}

fn decode_arp(data: &[u8]) -> Option<Arp> {
    if data.len() < 8 {
        return None;
    }
    let hw = usize::from(data[4]);
    let prot = usize::from(data[5]);
    if data.len() < 8 + 2 * hw + 2 * prot {
        return None;
    }
    let mut off = 8;
    let mut take = |n: usize| {
        let field = data[off..off + n].to_vec();
        off += n;
        field
    };
    let sender_mac = take(hw);
    let sender_ip = take(prot);
    let target_mac = take(hw);
    let target_ip = take(prot);
    Some(Arp {
        addr_type: be16(data, 0),
        protocol: be16(data, 2),
        hw_address_size: data[4],
        prot_address_size: data[5],
        operation: be16(data, 6),
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

#[cfg(test)]
#[path = "parse_tests.rs"]
mod tests;
