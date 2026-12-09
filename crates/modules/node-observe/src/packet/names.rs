//! gopacket-style string renderings for the `packet` JSON
//! (`EthernetType.String()`, `IPProtocol.String()`, `IPv4Flag.String()`,
//! `ICMPv4TypeCode.String()` / `ICMPv6TypeCode.String()`,
//! `LinkType.String()`).

/// `layers.EthernetType.String()`.
pub fn ethernet_type(t: u16) -> &'static str {
    match t {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x86dd => "IPv6",
        0x8100 => "Dot1Q",
        0x88a8 => "QinQ",
        0x8863 => "PPPoEDiscovery",
        0x8864 => "PPPoESession",
        0x88cc => "LinkLayerDiscovery",
        0x8847 => "MPLSUnicast",
        0x8848 => "MPLSMulticast",
        0x888e => "EAPOL",
        _ => "UnknownEthernetType",
    }
}

/// `layers.IPProtocol.String()`.
pub fn ip_protocol(p: u8) -> &'static str {
    match p {
        0 => "IPv6HopByHop",
        1 => "ICMPv4",
        2 => "IGMP",
        4 => "IPv4",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        43 => "IPv6Routing",
        44 => "IPv6Fragment",
        47 => "GRE",
        50 => "IPSecESP",
        51 => "IPSecAH",
        58 => "ICMPv6",
        59 => "NoNextHeader",
        60 => "IPv6Destination",
        89 => "OSPF",
        94 => "IPIP",
        97 => "EtherIP",
        112 => "VRRP",
        132 => "SCTP",
        136 => "UDPLite",
        137 => "MPLSInIP",
        _ => "UnknownIPProtocol",
    }
}

/// `layers.IPv4Flag.String()`: `Evil|DF|MF` subset joined by `|`.
pub fn ipv4_flags(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & 0x4 != 0 {
        parts.push("Evil");
    }
    if flags & 0x2 != 0 {
        parts.push("DF");
    }
    if flags & 0x1 != 0 {
        parts.push("MF");
    }
    parts.join("|")
}

/// `layers.LinkType.String()` for ARP hardware types.
pub fn link_type(t: u16) -> String {
    match t {
        0 => "Null".into(),
        1 => "Ethernet".into(),
        6 => "TokenRing".into(),
        24 => "FDDI".into(),
        _ => format!("UnknownLinkType({t})"),
    }
}

/// `(type name, code names)` of one ICMP type.
type IcmpType = (&'static str, &'static [(u8, &'static str)]);

fn icmpv4_type(t: u8) -> Option<IcmpType> {
    const UNREACH: &[(u8, &str)] = &[
        (0, "Net"),
        (1, "Host"),
        (2, "Protocol"),
        (3, "Port"),
        (4, "FragmentationNeeded"),
        (5, "SourceRoutingFailed"),
        (6, "NetUnknown"),
        (7, "HostUnknown"),
        (8, "SourceIsolated"),
        (9, "NetAdminProhibited"),
        (10, "HostAdminProhibited"),
        (11, "NetTOS"),
        (12, "HostTOS"),
        (13, "CommAdminProhibited"),
        (14, "HostPrecedence"),
        (15, "PrecedenceCutoff"),
    ];
    const REDIRECT: &[(u8, &str)] = &[(0, "Net"), (1, "Host"), (2, "TOS+Net"), (3, "TOS+Host")];
    const TIME: &[(u8, &str)] = &[(0, "TTLExceeded"), (1, "FragmentReassemblyTimeExceeded")];
    const PARAM: &[(u8, &str)] = &[
        (0, "PointerIndicatesError"),
        (1, "MissingOption"),
        (2, "BadLength"),
    ];
    Some(match t {
        0 => ("EchoReply", &[]),
        3 => ("DestinationUnreachable", UNREACH),
        4 => ("SourceQuench", &[]),
        5 => ("Redirect", REDIRECT),
        8 => ("EchoRequest", &[]),
        9 => ("RouterAdvertisement", &[]),
        10 => ("RouterSolicitation", &[]),
        11 => ("TimeExceeded", TIME),
        12 => ("ParameterProblem", PARAM),
        13 => ("Timestamp", &[]),
        14 => ("TimestampReply", &[]),
        15 => ("InfoRequest", &[]),
        16 => ("InfoReply", &[]),
        17 => ("AddressMaskRequest", &[]),
        18 => ("AddressMaskReply", &[]),
        _ => return None,
    })
}

fn icmpv6_type(t: u8) -> Option<IcmpType> {
    const UNREACH: &[(u8, &str)] = &[
        (0, "NoRouteToDst"),
        (1, "AdminProhibited"),
        (2, "BeyondScopeOfSrc"),
        (3, "AddressUnreachable"),
        (4, "PortUnreachable"),
        (5, "SrcAddressFailedPolicy"),
        (6, "RejectRouteToDst"),
    ];
    const TIME: &[(u8, &str)] = &[
        (0, "HopLimitExceeded"),
        (1, "FragmentReassemblyTimeExceeded"),
    ];
    const PARAM: &[(u8, &str)] = &[
        (0, "ErroneousHeaderField"),
        (1, "UnrecognizedNextHeader"),
        (2, "UnrecognizedIPv6Option"),
    ];
    Some(match t {
        1 => ("DestinationUnreachable", UNREACH),
        2 => ("PacketTooBig", &[]),
        3 => ("TimeExceeded", TIME),
        4 => ("ParameterProblem", PARAM),
        128 => ("EchoRequest", &[]),
        129 => ("EchoReply", &[]),
        133 => ("RouterSolicitation", &[]),
        134 => ("RouterAdvertisement", &[]),
        135 => ("NeighborSolicitation", &[]),
        136 => ("NeighborAdvertisement", &[]),
        137 => ("Redirect", &[]),
        _ => return None,
    })
}

/// gopacket `ICMPv{4,6}TypeCode.String()`: `Type`, `Type(Code)`,
/// `Type(Code: n)` for an unnamed code, `t(c)` for an unknown type.
fn icmp_type_code(info: Option<IcmpType>, t: u8, c: u8) -> String {
    let Some((type_str, codes)) = info else {
        return format!("{t}({c})");
    };
    if codes.is_empty() {
        return if c == 0 {
            type_str.to_string()
        } else {
            format!("{type_str}(Code: {c})")
        };
    }
    match codes.iter().find(|(code, _)| *code == c) {
        Some((_, name)) => format!("{type_str}({name})"),
        None => format!("{type_str}(Code: {c})"),
    }
}

pub fn icmpv4_type_code(t: u8, c: u8) -> String {
    icmp_type_code(icmpv4_type(t), t, c)
}

pub fn icmpv6_type_code(t: u8, c: u8) -> String {
    icmp_type_code(icmpv6_type(t), t, c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_like_gopacket() {
        assert_eq!(ethernet_type(0x0800), "IPv4");
        assert_eq!(ethernet_type(0x1234), "UnknownEthernetType");
        assert_eq!(ip_protocol(6), "TCP");
        assert_eq!(ip_protocol(1), "ICMPv4");
        assert_eq!(ip_protocol(250), "UnknownIPProtocol");
        assert_eq!(ipv4_flags(0x2), "DF");
        assert_eq!(ipv4_flags(0x3), "DF|MF");
        assert_eq!(ipv4_flags(0), "");
        assert_eq!(icmpv4_type_code(8, 0), "EchoRequest");
        assert_eq!(icmpv4_type_code(3, 3), "DestinationUnreachable(Port)");
        assert_eq!(icmpv4_type_code(3, 99), "DestinationUnreachable(Code: 99)");
        assert_eq!(icmpv4_type_code(8, 1), "EchoRequest(Code: 1)");
        assert_eq!(icmpv4_type_code(200, 1), "200(1)");
        assert_eq!(icmpv6_type_code(128, 0), "EchoRequest");
        assert_eq!(
            icmpv6_type_code(1, 4),
            "DestinationUnreachable(PortUnreachable)"
        );
        assert_eq!(link_type(1), "Ethernet");
    }
}
