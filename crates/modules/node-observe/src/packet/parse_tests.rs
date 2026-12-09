use super::*;

const SMAC: [u8; 6] = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
const DMAC: [u8; 6] = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];

fn capture(bytes: &[u8], has_eth_hdr: bool, eth_proto: u16, sk_state: u32) -> DropwatchPacketRaw {
    let mut raw = [0u8; 120];
    let n = bytes.len().min(120);
    raw[..n].copy_from_slice(&bytes[..n]);
    DropwatchPacketRaw {
        eth_proto,
        raw_len: 120,
        has_eth_hdr: u16::from(has_eth_hdr),
        pad: 0,
        pkt_len: bytes.len() as u32,
        sk_state,
        raw,
    }
}

fn ether(ether_type: u16) -> Vec<u8> {
    let mut v = DMAC.to_vec();
    v.extend_from_slice(&SMAC);
    v.extend_from_slice(&ether_type.to_be_bytes());
    v
}

fn ipv4(protocol: u8, payload_len: u16, frag: u16) -> Vec<u8> {
    let total = 20 + payload_len;
    let mut v = vec![0x45, 0x00];
    v.extend_from_slice(&total.to_be_bytes());
    v.extend_from_slice(&0x1234u16.to_be_bytes());
    v.extend_from_slice(&frag.to_be_bytes());
    v.extend_from_slice(&[64, protocol, 0xab, 0xcd]);
    v.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    v
}

fn tcp(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&1000u32.to_be_bytes());
    v.extend_from_slice(&2000u32.to_be_bytes());
    v.extend_from_slice(&[0x50, flags]);
    v.extend_from_slice(&65535u16.to_be_bytes());
    v.extend_from_slice(&[0x12, 0x34, 0, 0]);
    v
}

#[test]
fn ethernet_ipv4_tcp_renders_the_expected_layers() {
    let mut frame = ether(0x0800);
    frame.extend(ipv4(6, 20, 0x4000)); // DF
    frame.extend(tcp(43210, 80, 0x12)); // SYN|ACK
    let p = parse(&capture(&frame, true, 0x0800, 1)).expect("layers");
    assert_eq!(p.label(), "IPv4/TCP");
    let json = p.to_json();
    assert_eq!(json["ether"]["saddr"], "52:54:00:aa:bb:cc");
    assert_eq!(json["ether"]["daddr"], "52:54:00:11:22:33");
    assert_eq!(json["ether"]["type"], "IPv4");
    assert!(json["ether"].get("len").is_none(), "Ethernet II: omitempty");
    assert_eq!(json["ipv4"]["saddr"], "10.0.0.1");
    assert_eq!(json["ipv4"]["daddr"], "10.0.0.2");
    assert_eq!(json["ipv4"]["protocol"], "TCP");
    assert_eq!(json["ipv4"]["flags"], "DF");
    assert_eq!(json["ipv4"]["len"], 40);
    assert!(json["ipv4"].get("frag_offset").is_none());
    assert_eq!(json["tcp"]["sport"], 43210);
    assert_eq!(json["tcp"]["dport"], 80);
    assert_eq!(json["tcp"]["seq"], 1000);
    assert_eq!(json["tcp"]["ack_seq"], 2000);
    assert_eq!(json["tcp"]["flags"], "SYN|ACK");
    assert_eq!(json["tcp"]["window"], 65535);
    assert_eq!(json["tcp"]["sk_state"], "ESTABLISHED");
    assert!(json["tcp"].get("urgent").is_none());
}

#[test]
fn l3_capture_uses_skb_protocol_and_has_no_ether_layer() {
    let mut frame = ipv4(17, 8, 0);
    frame.extend_from_slice(&[0x00, 0x35, 0x30, 0x39, 0x00, 0x08, 0xbe, 0xef]);
    let p = parse(&capture(&frame, false, 0x0800, 0)).expect("layers");
    assert_eq!(p.label(), "IPv4/UDP");
    let json = p.to_json();
    assert!(json.get("ether").is_none());
    assert_eq!(json["udp"]["sport"], 53);
    assert_eq!(json["udp"]["dport"], 12345);
    assert_eq!(json["udp"]["checksum"], 0xbeef);
}

#[test]
fn icmp_echo_renders_type_and_ids() {
    let mut frame = ipv4(1, 8, 0);
    frame.extend_from_slice(&[8, 0, 0xf7, 0xff, 0x00, 0x2a, 0x00, 0x01]);
    let p = parse(&capture(&frame, false, 0x0800, 0)).unwrap();
    assert_eq!(p.label(), "IPv4/ICMP");
    let json = p.to_json();
    assert_eq!(json["icmp"]["type"], "EchoRequest");
    assert_eq!(json["icmp"]["id"], 42);
    assert_eq!(json["icmp"]["seq"], 1);
}

#[test]
fn ipv6_tcp_and_icmpv6() {
    let mut v6 = vec![0x60, 0x00, 0x00, 0x00, 0x00, 20, 6, 64];
    v6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
    v6.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
    let mut frame = v6.clone();
    frame.extend(tcp(1, 2, 0x10));
    let p = parse(&capture(&frame, false, 0x86dd, 0)).unwrap();
    assert_eq!(p.label(), "IPv6/TCP");
    assert_eq!(p.to_json()["ipv6"]["saddr"], "2001:db8::1");
    assert_eq!(p.to_json()["ipv6"]["next_header"], "TCP");
    assert_eq!(
        p.to_json()["tcp"]["sk_state"],
        "unknown",
        "state 0 is unknown"
    );

    v6[6] = 58;
    let mut frame = v6;
    frame.extend_from_slice(&[128, 0, 0x12, 0x34]);
    let p = parse(&capture(&frame, false, 0x86dd, 0)).unwrap();
    assert_eq!(p.label(), "IPv6/ICMPv6");
    assert_eq!(p.to_json()["icmp"]["type"], "EchoRequest");
    assert!(p.to_json()["icmp"].get("id").is_none());
}

#[test]
fn arp_request() {
    let mut frame = ether(0x0806);
    frame.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 1]);
    frame.extend_from_slice(&SMAC);
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame.extend_from_slice(&[0; 6]);
    frame.extend_from_slice(&[10, 0, 0, 2]);
    let p = parse(&capture(&frame, true, 0x0806, 0)).unwrap();
    assert_eq!(p.label(), "ARP");
    let arp = &p.to_json()["arp"];
    assert_eq!(arp["addr_type"], "Ethernet");
    assert_eq!(arp["protocol"], "IPv4");
    assert_eq!(arp["operation"], "request");
    assert_eq!(arp["sender_ip"], "10.0.0.1");
    assert_eq!(arp["target_mac"], "00:00:00:00:00:00");
}

#[test]
fn fragments_stop_before_l4() {
    let mut frame = ipv4(6, 20, 0x2000); // MF
    frame.extend(tcp(1, 2, 0x02));
    let p = parse(&capture(&frame, false, 0x0800, 0)).unwrap();
    assert_eq!(p.label(), "IPv4");
    assert_eq!(p.to_json()["ipv4"]["flags"], "MF");
    assert!(p.tcp.is_none());
}

#[test]
fn bad_tcp_offset_keeps_the_ip_layer_only() {
    let mut frame = ipv4(6, 20, 0);
    let mut t = tcp(1, 2, 0x02);
    t[12] = 0x40; // data offset 4 words: invalid
    frame.extend(t);
    let p = parse(&capture(&frame, false, 0x0800, 0)).unwrap();
    assert_eq!(p.label(), "IPv4");
}

#[test]
fn unsupported_or_empty_captures_have_no_layers() {
    // VLAN-tagged frame: Dot1Q is not decoded.
    let frame = ether(0x8100);
    assert!(parse(&capture(&frame, true, 0x8100, 0)).is_none());
    // Nothing captured (BPF skipped a non-IP/ARP protocol).
    let mut empty = capture(&[], false, 0, 0);
    empty.raw_len = 0;
    assert!(parse(&empty).is_none());
    // Garbage L3.
    assert!(parse(&capture(&[0xff; 40], false, 0x0800, 0)).is_none());
}
