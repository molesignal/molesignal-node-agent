use std::net::{Ipv4Addr, Ipv6Addr};

use super::super::{Arp, Ether, Icmp, Ipv4, Ipv6, Packet, Tcp, Udp};
use super::*;

fn ipv4(src: [u8; 4], dst: [u8; 4], protocol: u8) -> Ipv4 {
    Ipv4 {
        ihl: 5,
        tos: 0,
        length: 40,
        id: 1,
        flags: 2,
        frag_offset: 0,
        ttl: 64,
        protocol,
        checksum: 0,
        saddr: Ipv4Addr::from(src),
        daddr: Ipv4Addr::from(dst),
    }
}

fn tcp_packet(sport: u16, dport: u16) -> Packet {
    Packet {
        ether: Some(Ether {
            saddr: [0x52, 0x54, 0, 0xaa, 0xbb, 0xcc],
            daddr: [0x52, 0x54, 0, 0x11, 0x22, 0x33],
            ether_type: 0x0800,
        }),
        ipv4: Some(ipv4([10, 0, 0, 1], [192, 168, 1, 7], 6)),
        tcp: Some(Tcp {
            sport,
            dport,
            seq: 1,
            ack_seq: 0,
            data_offset: 5,
            flags: 0x02,
            window: 0,
            checksum: 0,
            urgent: 0,
            sk_state: "unknown".into(),
        }),
        ..Default::default()
    }
}

fn udp6_packet() -> Packet {
    Packet {
        ipv6: Some(Ipv6 {
            traffic_class: 0,
            flow_label: 0,
            length: 8,
            next_header: 17,
            hop_limit: 64,
            saddr: "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
            daddr: "2001:db8:ff::2".parse::<Ipv6Addr>().unwrap(),
        }),
        udp: Some(Udp {
            sport: 53,
            dport: 40000,
            length: 8,
            checksum: 0,
        }),
        ..Default::default()
    }
}

fn icmp_packet() -> Packet {
    Packet {
        ipv4: Some(ipv4([10, 0, 0, 1], [10, 0, 0, 9], 1)),
        icmp: Some(Icmp {
            v6: false,
            icmp_type: 8,
            code: 0,
            checksum: 0,
            id: 1,
            seq: 1,
        }),
        ..Default::default()
    }
}

fn arp_packet() -> Packet {
    Packet {
        arp: Some(Arp {
            addr_type: 1,
            protocol: 0x0800,
            hw_address_size: 6,
            prot_address_size: 4,
            operation: 1,
            sender_mac: vec![1, 2, 3, 4, 5, 6],
            sender_ip: vec![10, 0, 0, 1],
            target_mac: vec![0; 6],
            target_ip: vec![10, 0, 0, 2],
        }),
        ..Default::default()
    }
}

fn m(expr: &str, p: &Packet) -> bool {
    PacketFilter::compile(expr)
        .unwrap_or_else(|e| panic!("{expr}: {e}"))
        .matches(Some(p))
}

#[test]
fn protocol_primitives() {
    let (t, u, i, a) = (
        tcp_packet(1, 80),
        udp6_packet(),
        icmp_packet(),
        arp_packet(),
    );
    assert!(m("tcp", &t) && !m("tcp", &u) && !m("tcp", &a));
    assert!(m("udp", &u) && !m("udp", &t));
    assert!(m("icmp", &i) && !m("icmp6", &i));
    assert!(m("arp", &a) && !m("arp", &t));
    assert!(m("ip", &t) && !m("ip", &u));
    assert!(m("ip6", &u) && !m("ip6", &t));
}

#[test]
fn host_and_net_with_directions() {
    let t = tcp_packet(1, 80);
    assert!(m("host 10.0.0.1", &t));
    assert!(m("host 192.168.1.7", &t));
    assert!(m("src host 10.0.0.1", &t) && !m("dst host 10.0.0.1", &t));
    assert!(m("dst net 192.168.0.0/16", &t) && !m("src net 192.168.0.0/16", &t));
    assert!(m("ip src 10.0.0.1", &t), "host implied after a qualifier");
    assert!(m("src 10.0.0.0/8", &t), "net implied after a direction");
    assert!(!m("ip6 host 10.0.0.1", &t));
    let u = udp6_packet();
    assert!(m("net 2001:db8:ff::/48", &u) && !m("src net 2001:db8:ff::/48", &u));
    // `host` also matches ARP sender/target addresses (tcpdump).
    let a = arp_packet();
    assert!(m("host 10.0.0.2", &a) && m("arp dst host 10.0.0.2", &a));
    assert!(!m("src host 10.0.0.2", &a));
}

#[test]
fn ports_and_ranges() {
    let t = tcp_packet(43210, 80);
    assert!(m("port 80", &t) && m("tcp port 80", &t) && !m("udp port 80", &t));
    assert!(m("dst port 80", &t) && !m("src port 80", &t));
    assert!(m("portrange 40000-50000", &t) && m("src portrange 40000-50000", &t));
    assert!(m("udp src port 53", &udp6_packet()));
    assert!(!m("port 80", &icmp_packet()));
}

#[test]
fn ether_and_ip_proto() {
    let t = tcp_packet(1, 2);
    assert!(m("ether host 52:54:00:aa:bb:cc", &t));
    assert!(m("ether src 52:54:00:aa:bb:cc", &t) && !m("ether dst 52:54:00:aa:bb:cc", &t));
    assert!(
        !m("ether host 52:54:00:aa:bb:cc", &icmp_packet()),
        "no MAC header"
    );
    assert!(m("ip proto tcp", &t) && m("ip proto 6", &t) && !m("ip6 proto tcp", &t));
    assert!(m("ip6 proto udp", &udp6_packet()));
}

#[test]
fn boolean_composition_and_precedence() {
    let t = tcp_packet(43210, 80);
    assert!(m("tcp and port 80", &t));
    assert!(m("tcp && (port 22 || port 80)", &t));
    assert!(!m("tcp and not port 80", &t));
    assert!(m("!udp", &t));
    // and binds tighter than or.
    assert!(m("udp and port 1 or tcp", &t));
    assert!(!m("udp and (port 1 or tcp)", &t));
}

#[test]
fn empty_filter_matches_everything_and_no_layers_matches_nothing() {
    let all = PacketFilter::compile("  ").unwrap();
    assert!(all.matches(None));
    let tcp = PacketFilter::compile("tcp").unwrap();
    assert!(
        !tcp.matches(None),
        "the default `tcp` drops undecodable captures"
    );
    assert!(PacketFilter::compile("not tcp").unwrap().matches(None));
    assert_eq!(tcp.source(), "tcp");
}

#[test]
fn rejects_unsupported_expressions() {
    for bad in [
        "tcp[13] & 2 != 0",
        "port",
        "host 300.1.1.1",
        "net 10.0.0.0/33",
        "tcp host 10.0.0.1",
        "icmp port 80",
        "(tcp",
        "tcp )",
        "frobnicate",
        "ether host zz:00:00:00:00:00",
        "portrange 10",
    ] {
        assert!(
            PacketFilter::compile(bad).is_err(),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn required_protocol_is_a_necessary_condition() {
    let req = |e: &str| PacketFilter::compile(e).unwrap().required_ip_protocol();
    assert_eq!(req("tcp"), Some(6));
    assert_eq!(req("tcp and dst port 80"), Some(6));
    assert_eq!(req("host 10.0.0.1 and udp port 53"), Some(17));
    assert_eq!(req("ip proto 47"), Some(47));
    assert_eq!(req("icmp or icmp"), Some(1));
    assert_eq!(req("tcp or udp"), None, "two protocols: no pushdown");
    assert_eq!(req("port 80"), None, "tcp or udp");
    assert_eq!(req("not tcp"), None);
    assert_eq!(req("host 10.0.0.1"), None);
    assert_eq!(req(""), None);
}
