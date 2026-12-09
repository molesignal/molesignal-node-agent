//! Linux queuing discipline (qdisc) statistics via rtnetlink.
//!
//! Reads `RTM_GETQDISC` from a `NETLINK_ROUTE` socket and decodes the nested
//! `TCA_STATS2` counters (bytes/packets/drops/requeues/overlimits plus queue
//! length and backlog) into one `QdiscStats` per qdisc. The parser is a pure
//! function over the message bytes so it is unit-testable without a socket.
//!
//! Linux-only: `AF_NETLINK` does not exist elsewhere.

// The socket path is Linux-only and the pure parser is exercised by tests, so
// on a non-Linux non-test build the whole decoding layer is unreferenced.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use crate::PlatformError;
use crate::sysfs::list_net_interfaces;

const NL_MSG_HDR_LEN: usize = 16;
const TC_MSG_LEN: usize = 20;
const NL_ATTR_HDR_LEN: usize = 4;
const NL_ATTR_TYPE_MASK: u16 = 0x3fff;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300;
const RTM_GETQDISC: u16 = 38;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;

// Top-level qdisc attributes (linux/pkt_sched.h).
const TCA_KIND: u16 = 1;
const TCA_STATS: u16 = 3;
const TCA_STATS2: u16 = 7;
// Nested TCA_STATS2 values (linux/gen_stats.h).
const TCA_STATS_BASIC: u16 = 1;
const TCA_STATS_QUEUE: u16 = 3;
const TCA_STATS_PACKET64: u16 = 8;

/// Parent handle of a root qdisc (`TC_H_ROOT`).
const ROOT_PARENT_HANDLE: u32 = u32::MAX;

/// Measurements for one queuing discipline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QdiscStats {
    pub device: String,
    pub kind: String,
    pub bytes: u64,
    pub packets: u64,
    pub drops: u32,
    pub requeues: u32,
    pub overlimits: u32,
    pub queue_length: u32,
    pub backlog: u32,
    /// Whether this is a root qdisc (parent == `TC_H_ROOT`).
    pub is_root: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct Counters {
    bytes: u64,
    packets: u64,
    drops: u32,
    requeues: u32,
    overlimits: u32,
    queue_length: u32,
    backlog: u32,
}

/// Read all qdisc statistics for the current network namespace.
#[cfg(target_os = "linux")]
pub fn read_qdisc_stats() -> Result<Vec<QdiscStats>, PlatformError> {
    let fd = netlink_socket()?;
    let result = dump_qdisc(fd);
    // Best-effort close; the read already happened.
    unsafe { libc::close(fd) };
    result
}

/// Open and bind a `NETLINK_ROUTE` socket.
#[cfg(target_os = "linux")]
fn netlink_socket() -> Result<libc::c_int, PlatformError> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io_err("socket NETLINK_ROUTE"));
    }
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let bound = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        let err = io_err("bind netlink socket");
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

/// Dump qdisc statistics from a bound socket.
#[cfg(target_os = "linux")]
fn dump_qdisc(fd: libc::c_int) -> Result<Vec<QdiscStats>, PlatformError> {
    // Request: nlmsghdr + a zeroed tcmsg.
    let mut request = [0u8; NL_MSG_HDR_LEN + TC_MSG_LEN];
    put_u32(&mut request, 0, (NL_MSG_HDR_LEN + TC_MSG_LEN) as u32);
    put_u16(&mut request, 4, RTM_GETQDISC);
    put_u16(&mut request, 6, NLM_F_REQUEST | NLM_F_DUMP);

    let sent = unsafe {
        libc::send(
            fd,
            request.as_ptr() as *const libc::c_void,
            request.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(io_err("send netlink qdisc request"));
    }

    let mut buf = vec![0u8; 32 * 1024];
    let mut received = Vec::new();
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(PlatformError::Read {
                path: netlink_path(),
                source: err,
            });
        }
        if n == 0 {
            break;
        }
        received.extend_from_slice(&buf[..n as usize]);
        if contains_done(&received) {
            break;
        }
    }

    let names = interface_names(Path::new("/"))?;
    parse_messages(&received, &names)
}

/// Resolve ifindex -> interface name from `/sys/class/net`.
#[cfg(target_os = "linux")]
fn interface_names(root: &Path) -> Result<HashMap<u32, String>, PlatformError> {
    Ok(list_net_interfaces(root)?
        .into_iter()
        .map(|iface| (iface.ifindex, iface.name))
        .collect())
}

/// Scan a buffer for a trailing `NLMSG_DONE` message.
#[cfg(target_os = "linux")]
fn contains_done(buf: &[u8]) -> bool {
    let mut off = 0;
    while off + NL_MSG_HDR_LEN <= buf.len() {
        let len = u32_ne(buf, off) as usize;
        if len < NL_MSG_HDR_LEN || off + len > buf.len() {
            return false;
        }
        if u16_ne(buf, off + 4) == NLMSG_DONE {
            return true;
        }
        off += len;
    }
    false
}

/// Parse a sequence of nlmsghdr messages into qdisc stats.
fn parse_messages(
    buf: &[u8],
    names: &HashMap<u32, String>,
) -> Result<Vec<QdiscStats>, PlatformError> {
    let mut stats = Vec::new();
    let mut off = 0;
    while off + NL_MSG_HDR_LEN <= buf.len() {
        let len = u32_ne(buf, off) as usize;
        if len < NL_MSG_HDR_LEN || off + len > buf.len() {
            return Err(malformed(format!(
                "nlmsghdr length {len} exceeds {} remaining bytes",
                buf.len() - off
            )));
        }
        let msg_type = u16_ne(buf, off + 4);
        match msg_type {
            NLMSG_DONE => break,
            NLMSG_ERROR => {
                // nlmsgerr: 4-byte error code follows the header.
                let code = i32::from_ne_bytes([
                    buf[off + NL_MSG_HDR_LEN],
                    buf[off + NL_MSG_HDR_LEN + 1],
                    buf[off + NL_MSG_HDR_LEN + 2],
                    buf[off + NL_MSG_HDR_LEN + 3],
                ]);
                if code != 0 {
                    return Err(malformed(format!("netlink error code {code}")));
                }
            }
            _ => {
                let data = &buf[off + NL_MSG_HDR_LEN..off + len];
                stats.push(decode_message(data, names)?);
            }
        }
        off += len;
    }
    Ok(stats)
}

/// Decode one qdisc message (tcmsg + attributes) into stats.
fn decode_message(data: &[u8], names: &HashMap<u32, String>) -> Result<QdiscStats, PlatformError> {
    if data.len() < TC_MSG_LEN {
        return Err(malformed(format!(
            "qdisc message length {} is less than {TC_MSG_LEN}",
            data.len()
        )));
    }
    let ifindex = u32_ne(data, 4);
    let parent = u32_ne(data, 12);
    let device = names
        .get(&ifindex)
        .cloned()
        .unwrap_or_else(|| ifindex.to_string());

    let mut kind = String::new();
    let mut counters = Counters::default();
    let mut has_stats2 = false;
    let mut attributes = &data[TC_MSG_LEN..];
    while !attributes.is_empty() {
        let (attr_type, payload, remaining) = next_attribute(attributes)?;
        attributes = remaining;
        match attr_type {
            TCA_KIND => kind = null_terminated_string(payload).to_string(),
            TCA_STATS => {
                let legacy = decode_legacy_stats(payload)?;
                if !has_stats2 {
                    counters = legacy;
                }
            }
            TCA_STATS2 => {
                counters = decode_stats2(payload)?;
                has_stats2 = true;
            }
            _ => {}
        }
    }

    Ok(QdiscStats {
        device,
        kind,
        bytes: counters.bytes,
        packets: counters.packets,
        drops: counters.drops,
        requeues: counters.requeues,
        overlimits: counters.overlimits,
        queue_length: counters.queue_length,
        backlog: counters.backlog,
        is_root: parent == ROOT_PARENT_HANDLE,
    })
}

/// Decode the nested attributes of `TCA_STATS2`.
fn decode_stats2(attributes: &[u8]) -> Result<Counters, PlatformError> {
    let mut decoded = Counters::default();
    let mut basic_packets: u32 = 0;
    let mut packets64: Option<u64> = None;
    let mut previous_type = 0u16;
    let mut remaining = attributes;
    while !remaining.is_empty() {
        let (attr_type, payload, rest) = next_attribute(remaining)?;
        remaining = rest;
        match attr_type {
            TCA_STATS_BASIC => {
                if payload.len() < 12 {
                    return Err(malformed(format!(
                        "qdisc basic stats length {} is less than 12",
                        payload.len()
                    )));
                }
                decoded.bytes = u64_ne(payload, 0);
                basic_packets = u32_ne(payload, 8);
            }
            TCA_STATS_QUEUE => {
                if payload.len() < 20 {
                    return Err(malformed(format!(
                        "qdisc queue stats length {} is less than 20",
                        payload.len()
                    )));
                }
                decoded.queue_length = u32_ne(payload, 0);
                decoded.backlog = u32_ne(payload, 4);
                decoded.drops = u32_ne(payload, 8);
                decoded.requeues = u32_ne(payload, 12);
                decoded.overlimits = u32_ne(payload, 16);
            }
            TCA_STATS_PACKET64 if payload.len() >= 8 && previous_type == TCA_STATS_BASIC => {
                packets64 = Some(u64_ne(payload, 0));
            }
            _ => {}
        }
        previous_type = attr_type;
    }
    decoded.packets = packets64.unwrap_or_else(|| u64::from(basic_packets));
    Ok(decoded)
}

/// Decode a legacy `TCA_STATS` (36-byte `tc_stats` struct).
fn decode_legacy_stats(data: &[u8]) -> Result<Counters, PlatformError> {
    if data.len() < 36 {
        return Err(malformed(format!(
            "legacy qdisc stats length {} is less than 36",
            data.len()
        )));
    }
    Ok(Counters {
        bytes: u64_ne(data, 0),
        packets: u64::from(u32_ne(data, 8)),
        drops: u32_ne(data, 12),
        overlimits: u32_ne(data, 16),
        queue_length: u32_ne(data, 28),
        backlog: u32_ne(data, 32),
        ..Counters::default()
    })
}

/// Split one netlink attribute into `(type, payload, remaining)`.
fn next_attribute(data: &[u8]) -> Result<(u16, &[u8], &[u8]), PlatformError> {
    if data.len() < NL_ATTR_HDR_LEN {
        return Err(malformed(format!(
            "netlink attribute has {} bytes, want at least {NL_ATTR_HDR_LEN}",
            data.len()
        )));
    }
    let attr_len = u16_ne(data, 0) as usize;
    if attr_len < NL_ATTR_HDR_LEN {
        return Err(malformed(format!(
            "netlink attribute length {attr_len} is less than {NL_ATTR_HDR_LEN}"
        )));
    }
    if attr_len > data.len() {
        return Err(malformed(format!(
            "netlink attribute length {attr_len} exceeds {} remaining bytes",
            data.len()
        )));
    }
    let next_offset = (attr_len + 3) & !3;
    let next_offset = next_offset.min(data.len());
    let attr_type = u16_ne(data, 2) & NL_ATTR_TYPE_MASK;
    Ok((
        attr_type,
        &data[NL_ATTR_HDR_LEN..attr_len],
        &data[next_offset..],
    ))
}

fn null_terminated_string(data: &[u8]) -> &str {
    let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    std::str::from_utf8(&data[..end]).unwrap_or("")
}

fn u16_ne(data: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([data[off], data[off + 1]])
}

fn u32_ne(data: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn u64_ne(data: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_ne_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_ne_bytes());
}

fn netlink_path() -> PathBuf {
    PathBuf::from("netlink(NETLINK_ROUTE)")
}

#[cfg(target_os = "linux")]
fn io_err(op: &str) -> PlatformError {
    PlatformError::Read {
        path: netlink_path(),
        source: io::Error::other(format!("{op}: {}", io::Error::last_os_error())),
    }
}

fn malformed(detail: String) -> PlatformError {
    PlatformError::Malformed {
        path: netlink_path(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> HashMap<u32, String> {
        HashMap::from([(2, "eth0".to_string()), (3, "wlan0".to_string())])
    }

    /// Build a tcmsg + attributes buffer for one qdisc.
    fn build_message(parent: u32, kind: &str, counters: Counters) -> Vec<u8> {
        let mut data = vec![0u8; TC_MSG_LEN];
        put_u32(&mut data, 4, 2); // ifindex = eth0
        put_u32(&mut data, 12, parent);

        // TCA_KIND attribute.
        let mut kind_bytes = kind.as_bytes().to_vec();
        kind_bytes.push(0); // null terminator
        push_attr(&mut data, TCA_KIND, &kind_bytes);

        // TCA_STATS2 with nested BASIC + QUEUE + PACKET64.
        let mut basic = vec![0u8; 12];
        put_u64(&mut basic, 0, counters.bytes);
        put_u32(&mut basic, 8, counters.packets as u32);
        let mut queue = vec![0u8; 20];
        put_u32(&mut queue, 0, counters.queue_length);
        put_u32(&mut queue, 4, counters.backlog);
        put_u32(&mut queue, 8, counters.drops);
        put_u32(&mut queue, 12, counters.requeues);
        put_u32(&mut queue, 16, counters.overlimits);
        let mut stats2 = Vec::new();
        push_attr(&mut stats2, TCA_STATS_BASIC, &basic);
        push_attr(&mut stats2, TCA_STATS_QUEUE, &queue);
        push_attr(&mut data, TCA_STATS2, &stats2);

        data
    }

    fn push_attr(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
        let len = NL_ATTR_HDR_LEN + payload.len();
        let padded = (len + 3) & !3;
        let start = buf.len();
        buf.resize(start + padded, 0);
        put_u16(buf, start, len as u16);
        put_u16(buf, start + 2, attr_type);
        buf[start + NL_ATTR_HDR_LEN..start + len].copy_from_slice(payload);
    }

    fn put_u64(buf: &mut [u8], off: usize, value: u64) {
        buf[off..off + 8].copy_from_slice(&value.to_ne_bytes());
    }

    #[test]
    fn decodes_root_qdisc_with_stats2() {
        let counters = Counters {
            bytes: 1000,
            packets: 20,
            drops: 1,
            requeues: 2,
            overlimits: 3,
            queue_length: 5,
            backlog: 256,
        };
        let data = build_message(ROOT_PARENT_HANDLE, "fq_codel", counters);
        let stat = decode_message(&data, &names()).expect("decode");

        assert_eq!(stat.device, "eth0");
        assert_eq!(stat.kind, "fq_codel");
        assert!(stat.is_root);
        assert_eq!(stat.bytes, 1000);
        assert_eq!(stat.packets, 20);
        assert_eq!(stat.drops, 1);
        assert_eq!(stat.requeues, 2);
        assert_eq!(stat.overlimits, 3);
        assert_eq!(stat.queue_length, 5);
        assert_eq!(stat.backlog, 256);
    }

    #[test]
    fn non_root_qdisc_has_is_root_false() {
        let counters = Counters::default();
        let data = build_message(0x0001_0000, "ingress", counters);
        let stat = decode_message(&data, &names()).expect("decode");
        assert_eq!(stat.kind, "ingress");
        assert!(!stat.is_root);
    }

    #[test]
    fn rejects_short_message() {
        assert!(matches!(
            decode_message(&[0u8; 10], &names()),
            Err(PlatformError::Malformed { .. })
        ));
    }
}
