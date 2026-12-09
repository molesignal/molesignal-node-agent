//! dropwatch packet filter: a tcpdump-expression subset, evaluated against
//! the decoded [`Packet`] instead of spliced into the BPF program.
//!
//! Supported: protocols `ip ip6 arp tcp udp icmp
//! icmp6`; `[proto] [src|dst] host ADDR`, `net CIDR`, `port N`,
//! `portrange A-B`; `ether [src|dst] host MAC` / `ether src|dst MAC`;
//! `ip|ip6 proto NAME|NUM`; `[proto] [src|dst] ADDR` (host implied);
//! `and`/`&&`, `or`/`||`, `not`/`!`, parentheses. Byte-offset expressions
//! (`tcp[13]`) are rejected. A capture without layers
//! matches no primitive.

use std::net::IpAddr;

use super::Packet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dir {
    Any,
    Src,
    Dst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Ip,
    Ip6,
    Arp,
    Tcp,
    Udp,
    Icmp,
    Icmp6,
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Proto(Proto),
    /// Address (or CIDR when `prefix < full length`) on the L3/ARP layer.
    Net {
        proto: Option<Proto>,
        dir: Dir,
        addr: IpAddr,
        prefix: u8,
    },
    Port {
        proto: Option<Proto>,
        dir: Dir,
        lo: u16,
        hi: u16,
    },
    Ether {
        dir: Dir,
        mac: [u8; 6],
    },
    IpProto {
        v6: Option<bool>,
        number: u8,
    },
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

/// A compiled filter.
#[derive(Debug, Clone, PartialEq)]
pub struct PacketFilter {
    expr: Option<Expr>,
    source: String,
}

impl PacketFilter {
    /// Compile an expression; an empty expression matches everything.
    pub fn compile(source: &str) -> Result<Self, String> {
        let tokens = tokenize(source)?;
        let expr = if tokens.is_empty() {
            None
        } else {
            let mut parser = Parser { tokens, pos: 0 };
            let expr = parser.or()?;
            if let Some(t) = parser.peek() {
                return Err(format!("unexpected token {t:?}"));
            }
            Some(expr)
        };
        Ok(Self {
            expr,
            source: source.trim().to_string(),
        })
    }

    /// The expression as configured.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// IP protocol every matching packet must carry, when the expression
    /// implies a single one (`tcp`, `tcp and port 80`, `ip proto 17`, ...).
    /// A necessary condition only: the BPF side may pre-drop packets of any
    /// other protocol, the full expression still decides in userspace.
    pub fn required_ip_protocol(&self) -> Option<u8> {
        self.expr.as_ref().and_then(required_protocol)
    }

    /// Whether a capture passes (`None`: no decodable layers).
    pub fn matches(&self, packet: Option<&Packet>) -> bool {
        self.expr.as_ref().is_none_or(|e| eval(e, packet))
    }
}

fn required_protocol(expr: &Expr) -> Option<u8> {
    match *expr {
        Expr::Proto(Proto::Tcp)
        | Expr::Port {
            proto: Some(Proto::Tcp),
            ..
        } => Some(6),
        Expr::Proto(Proto::Udp)
        | Expr::Port {
            proto: Some(Proto::Udp),
            ..
        } => Some(17),
        Expr::Proto(Proto::Icmp) => Some(1),
        Expr::Proto(Proto::Icmp6) => Some(58),
        Expr::IpProto { number, .. } => Some(number),
        Expr::And(ref a, ref b) => required_protocol(a).or_else(|| required_protocol(b)),
        Expr::Or(ref a, ref b) => match (required_protocol(a), required_protocol(b)) {
            (Some(x), Some(y)) if x == y => Some(x),
            _ => None,
        },
        _ => None,
    }
}

fn tokenize(s: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, tokens: &mut Vec<String>| {
        if !cur.is_empty() {
            tokens.push(std::mem::take(cur));
        }
    };
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            c if c.is_whitespace() => flush(&mut cur, &mut tokens),
            '(' | ')' => {
                flush(&mut cur, &mut tokens);
                tokens.push(c.to_string());
            }
            '[' | ']' => return Err("byte-offset expressions are not supported".into()),
            '!' => {
                flush(&mut cur, &mut tokens);
                tokens.push("not".into());
            }
            '&' | '|' if chars.get(i + 1) == Some(&c) => {
                flush(&mut cur, &mut tokens);
                tokens.push(if c == '&' { "and" } else { "or" }.into());
                i += 1;
            }
            _ => cur.push(c),
        }
        i += 1;
    }
    flush(&mut cur, &mut tokens);
    Ok(tokens)
}

struct Parser {
    tokens: Vec<String>,
    pos: usize,
}

fn proto_of(word: &str) -> Option<Proto> {
    Some(match word {
        "ip" => Proto::Ip,
        "ip6" => Proto::Ip6,
        "arp" => Proto::Arp,
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "icmp" => Proto::Icmp,
        "icmp6" => Proto::Icmp6,
        _ => return None,
    })
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

fn parse_net(s: &str) -> Result<(IpAddr, u8), String> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let addr: IpAddr = addr.parse().map_err(|_| format!("invalid address {s:?}"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= max)
            .ok_or_else(|| format!("invalid prefix in {s:?}"))?,
        None => max,
    };
    Ok((addr, prefix))
}

impl Parser {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn next(&mut self) -> Option<String> {
        let t = self.tokens.get(self.pos).cloned();
        self.pos += usize::from(t.is_some());
        t
    }

    fn expect_value(&mut self, what: &str) -> Result<String, String> {
        self.next().ok_or_else(|| format!("missing {what}"))
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while self.peek() == Some("or") {
            self.pos += 1;
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.unary()?;
        while self.peek() == Some("and") {
            self.pos += 1;
            left = Expr::And(Box::new(left), Box::new(self.unary()?));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Some("not") => {
                self.pos += 1;
                Ok(Expr::Not(Box::new(self.unary()?)))
            }
            Some("(") => {
                self.pos += 1;
                let inner = self.or()?;
                match self.next().as_deref() {
                    Some(")") => Ok(inner),
                    _ => Err("missing ')'".into()),
                }
            }
            Some(_) => self.primitive(),
            None => Err("unexpected end of expression".into()),
        }
    }

    fn primitive(&mut self) -> Result<Expr, String> {
        if self.peek() == Some("ether") {
            self.pos += 1;
            let dir = self.dir();
            if self.peek() == Some("host") {
                self.pos += 1;
            }
            let value = self.expect_value("MAC address")?;
            let mac = parse_mac(&value).ok_or_else(|| format!("invalid MAC {value:?}"))?;
            return Ok(Expr::Ether { dir, mac });
        }
        let proto = self.peek().and_then(proto_of);
        if proto.is_some() {
            self.pos += 1;
        }
        // `ip proto tcp` / `ip6 proto 17`.
        if self.peek() == Some("proto") {
            let v6 = match proto {
                Some(Proto::Ip) => Some(false),
                Some(Proto::Ip6) => Some(true),
                None => None,
                Some(_) => return Err("`proto` qualifies only ip/ip6".into()),
            };
            self.pos += 1;
            let value = self.expect_value("protocol")?;
            let number = match value.as_str() {
                "tcp" => 6,
                "udp" => 17,
                "icmp" => 1,
                "icmp6" => 58,
                n => n.parse().map_err(|_| format!("invalid protocol {n:?}"))?,
            };
            return Ok(Expr::IpProto { v6, number });
        }
        let dir = self.dir();
        match self.peek() {
            Some("host") | Some("net") => {
                self.pos += 1;
                let value = self.expect_value("address")?;
                self.net(proto, dir, &value)
            }
            Some("port") | Some("portrange") => {
                let range = self.next().as_deref() == Some("portrange");
                if matches!(proto, Some(p) if p != Proto::Tcp && p != Proto::Udp) {
                    return Err("ports qualify only tcp/udp".into());
                }
                let value = self.expect_value("port")?;
                let (lo, hi) = if range {
                    let (a, b) = value
                        .split_once('-')
                        .ok_or_else(|| format!("invalid port range {value:?}"))?;
                    (port(a)?, port(b)?)
                } else {
                    let p = port(&value)?;
                    (p, p)
                };
                Ok(Expr::Port { proto, dir, lo, hi })
            }
            // `src 10.0.0.1`, `ip dst 10.0.0.0/8`: host/net implied.
            Some(v) if dir != Dir::Any || (proto.is_some() && v.parse::<IpAddr>().is_ok()) => {
                let value = self.expect_value("address")?;
                self.net(proto, dir, &value)
            }
            _ => match proto {
                Some(p) if dir == Dir::Any => Ok(Expr::Proto(p)),
                _ => Err(match self.peek() {
                    Some(t) => format!("unsupported primitive {t:?}"),
                    None => "unexpected end of expression".into(),
                }),
            },
        }
    }

    fn dir(&mut self) -> Dir {
        let dir = match self.peek() {
            Some("src") => Dir::Src,
            Some("dst") => Dir::Dst,
            _ => return Dir::Any,
        };
        self.pos += 1;
        dir
    }

    fn net(&self, proto: Option<Proto>, dir: Dir, value: &str) -> Result<Expr, String> {
        if matches!(proto, Some(p) if !matches!(p, Proto::Ip | Proto::Ip6 | Proto::Arp)) {
            return Err("addresses qualify only ip/ip6/arp".into());
        }
        let (addr, prefix) = parse_net(value)?;
        Ok(Expr::Net {
            proto,
            dir,
            addr,
            prefix,
        })
    }
}

fn port(s: &str) -> Result<u16, String> {
    s.parse().map_err(|_| format!("invalid port {s:?}"))
}

fn in_net(candidate: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (candidate, net) {
        (IpAddr::V4(c), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(c) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(c), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(c) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

fn dir_match<T: Copy>(dir: Dir, src: T, dst: T, pred: impl Fn(T) -> bool) -> bool {
    match dir {
        Dir::Any => pred(src) || pred(dst),
        Dir::Src => pred(src),
        Dir::Dst => pred(dst),
    }
}

fn eval(expr: &Expr, packet: Option<&Packet>) -> bool {
    match expr {
        Expr::Not(e) => !eval(e, packet),
        Expr::And(a, b) => eval(a, packet) && eval(b, packet),
        Expr::Or(a, b) => eval(a, packet) || eval(b, packet),
        _ => packet.is_some_and(|p| eval_primitive(expr, p)),
    }
}

fn eval_primitive(expr: &Expr, p: &Packet) -> bool {
    match *expr {
        Expr::Proto(proto) => match proto {
            Proto::Ip => p.ipv4.is_some(),
            Proto::Ip6 => p.ipv6.is_some(),
            Proto::Arp => p.arp.is_some(),
            Proto::Tcp => p.tcp.is_some(),
            Proto::Udp => p.udp.is_some(),
            Proto::Icmp => p.icmp.as_ref().is_some_and(|i| !i.v6),
            Proto::Icmp6 => p.icmp.as_ref().is_some_and(|i| i.v6),
        },
        Expr::Net {
            proto,
            dir,
            addr,
            prefix,
        } => {
            let ip_ok = match proto {
                None => true,
                Some(Proto::Ip) => p.ipv4.is_some(),
                Some(Proto::Ip6) => p.ipv6.is_some(),
                Some(_) => false,
            };
            let l3 = ip_ok
                && p.l3_addrs()
                    .is_some_and(|(s, d)| dir_match(dir, s, d, |a| in_net(a, addr, prefix)));
            let arp = matches!(proto, None | Some(Proto::Arp))
                && p.arp.as_ref().is_some_and(|a| {
                    let ip = |b: &[u8]| -> Option<IpAddr> {
                        <[u8; 4]>::try_from(b).ok().map(IpAddr::from)
                    };
                    dir_match(dir, ip(&a.sender_ip), ip(&a.target_ip), |a| {
                        a.is_some_and(|a| in_net(a, addr, prefix))
                    })
                });
            l3 || arp
        }
        Expr::Port { proto, dir, lo, hi } => {
            let in_range = |port: u16| (lo..=hi).contains(&port);
            let tcp = matches!(proto, None | Some(Proto::Tcp))
                && p.tcp
                    .as_ref()
                    .is_some_and(|t| dir_match(dir, t.sport, t.dport, in_range));
            let udp = matches!(proto, None | Some(Proto::Udp))
                && p.udp
                    .as_ref()
                    .is_some_and(|u| dir_match(dir, u.sport, u.dport, in_range));
            tcp || udp
        }
        Expr::Ether { dir, mac } => p
            .ether
            .as_ref()
            .is_some_and(|e| dir_match(dir, e.saddr, e.daddr, |m| m == mac)),
        Expr::IpProto { v6, number } => {
            let v4 = p.ipv4.as_ref().is_some_and(|ip| ip.protocol == number);
            let v6_hit = p.ipv6.as_ref().is_some_and(|ip| ip.next_header == number);
            match v6 {
                Some(false) => v4,
                Some(true) => v6_hit,
                None => v4 || v6_hit,
            }
        }
        Expr::Not(_) | Expr::And(..) | Expr::Or(..) => unreachable!("handled by eval"),
    }
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;
