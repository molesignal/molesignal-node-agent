//! Linux RDMA device port statistics via the RDMA netlink family.
//!
//! Lists RDMA devices (`RDMA_NLDEV_CMD_GET`) and then, per port, reads the
//! hardware counter table (`RDMA_NLDEV_CMD_STAT_GET`), whose counter names are
//! kernel-defined. No RDMA hardware means an empty result, never an error.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::collections::BTreeMap;

use crate::PlatformError;
use crate::netlink::{
    NL_MSG_HDR_LEN, NLMSG_DONE, NLMSG_ERROR, next_attribute, put_u16, u16_ne, u32_ne, u64_ne,
};

const RDMA_NL_NLDEV: u16 = 5;
const RDMA_NLDEV_CMD_GET: u16 = 1;
const RDMA_NLDEV_CMD_STAT_GET: u16 = 17;

const RDMA_NLDEV_ATTR_DEV_INDEX: u16 = 1;
const RDMA_NLDEV_ATTR_DEV_NAME: u16 = 2;
const RDMA_NLDEV_ATTR_PORT_INDEX: u16 = 3;
const RDMA_NLDEV_ATTR_NODE_GUID: u16 = 6;
const RDMA_NLDEV_ATTR_STAT_HWCOUNTERS: u16 = 80;
const RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY: u16 = 81;
const RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_NAME: u16 = 82;
const RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_VALUE: u16 = 83;

fn proto(op: u16) -> u16 {
    (RDMA_NL_NLDEV << 10) | op
}

/// One port's kernel-defined statistic counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdmaPortStat {
    pub port_index: u32,
    pub counters: BTreeMap<String, u64>,
}

/// One RDMA device with its per-port statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdmaStats {
    pub device: String,
    pub node_guid: String,
    pub index: u32,
    pub num_ports: u32,
    pub ports: Vec<RdmaPortStat>,
}

/// Read RDMA device port statistics.
#[cfg(target_os = "linux")]
pub fn read_rdma_stats() -> Result<Vec<RdmaStats>, PlatformError> {
    let fd = crate::netlink::open_socket(libc::NETLINK_RDMA)?;
    let result = list_devices(fd);
    unsafe { libc::close(fd) };
    result
}

#[cfg(target_os = "linux")]
fn list_devices(fd: libc::c_int) -> Result<Vec<RdmaStats>, PlatformError> {
    crate::netlink::send_request(
        fd,
        proto(RDMA_NLDEV_CMD_GET),
        crate::netlink::NLM_F_DUMP,
        &[],
    )?;
    let buf = crate::netlink::recv_until_done(fd)?;

    let mut devices = Vec::new();
    let mut off = 0;
    while off + NL_MSG_HDR_LEN <= buf.len() {
        let len = u32_ne(&buf, off) as usize;
        if len < NL_MSG_HDR_LEN || off + len > buf.len() {
            break;
        }
        let msg_type = u16_ne(&buf, off + 4);
        match msg_type {
            NLMSG_DONE => break,
            NLMSG_ERROR => break,
            _ => {
                let data = &buf[off + NL_MSG_HDR_LEN..off + len];
                if let Some((index, name, node_guid, num_ports)) = parse_rdma_link(data) {
                    let mut ports = Vec::new();
                    for port in 1..=num_ports {
                        if let Some(port_stat) = get_port_stats(fd, index, port) {
                            ports.push(port_stat);
                        }
                    }
                    devices.push(RdmaStats {
                        device: name,
                        node_guid,
                        index,
                        num_ports,
                        ports,
                    });
                }
            }
        }
        off += len;
    }
    Ok(devices)
}

#[cfg(target_os = "linux")]
fn get_port_stats(fd: libc::c_int, dev_index: u32, port: u32) -> Option<RdmaPortStat> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&u32_attr(RDMA_NLDEV_ATTR_DEV_INDEX, dev_index));
    payload.extend_from_slice(&u32_attr(RDMA_NLDEV_ATTR_PORT_INDEX, port));
    crate::netlink::send_request(fd, proto(RDMA_NLDEV_CMD_STAT_GET), 0, &payload).ok()?;
    let buf = crate::netlink::recv_once(fd).ok()?;
    if buf.len() < NL_MSG_HDR_LEN {
        return None;
    }
    if u16_ne(&buf, 4) == NLMSG_ERROR {
        return None;
    }
    let len = u32_ne(&buf, 0) as usize;
    let data = &buf[NL_MSG_HDR_LEN..len.min(buf.len())];
    parse_rdma_port_stats(data)
}

/// Build a u32 netlink attribute (8 bytes total).
fn u32_attr(attr_type: u16, value: u32) -> Vec<u8> {
    let mut attr = vec![0u8; 8];
    put_u16(&mut attr, 0, 8);
    put_u16(&mut attr, 2, attr_type);
    attr[4..8].copy_from_slice(&value.to_ne_bytes());
    attr
}

/// Parse a device-list message into `(index, name, node_guid, num_ports)`.
fn parse_rdma_link(data: &[u8]) -> Option<(u32, String, String, u32)> {
    let mut index = 0;
    let mut name = String::new();
    let mut node_guid = String::new();
    let mut num_ports = 0;
    let mut remaining = data;
    while !remaining.is_empty() {
        let (attr_type, payload, rest) = next_attribute(remaining).ok()?;
        remaining = rest;
        match attr_type {
            RDMA_NLDEV_ATTR_DEV_INDEX => index = u32_ne(payload, 0),
            RDMA_NLDEV_ATTR_DEV_NAME => name = null_string(payload).to_string(),
            RDMA_NLDEV_ATTR_NODE_GUID => node_guid = guid_string(u64_ne(payload, 0)),
            RDMA_NLDEV_ATTR_PORT_INDEX => num_ports = u32_ne(payload, 0),
            _ => {}
        }
    }
    Some((index, name, node_guid, num_ports))
}

/// Parse a port-statistics message into `(port_index, counters)`.
fn parse_rdma_port_stats(data: &[u8]) -> Option<RdmaPortStat> {
    let mut port_index = 0;
    let mut counters = BTreeMap::new();
    let mut remaining = data;
    while !remaining.is_empty() {
        let (attr_type, payload, rest) = next_attribute(remaining).ok()?;
        remaining = rest;
        match attr_type {
            RDMA_NLDEV_ATTR_PORT_INDEX => port_index = u32_ne(payload, 0),
            RDMA_NLDEV_ATTR_STAT_HWCOUNTERS => {
                let mut nested = payload;
                while !nested.is_empty() {
                    let (nested_type, nested_payload, nested_rest) = next_attribute(nested).ok()?;
                    nested = nested_rest;
                    if nested_type == RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY
                        && let Some((name, value)) = parse_hwcounter_entry(nested_payload)
                    {
                        counters.insert(name, value);
                    }
                }
            }
            _ => {}
        }
    }
    Some(RdmaPortStat {
        port_index,
        counters,
    })
}

/// Parse one `STAT_HWCOUNTER_ENTRY` into `(name, value)`.
fn parse_hwcounter_entry(data: &[u8]) -> Option<(String, u64)> {
    let mut name = String::new();
    let mut value: Option<u64> = None;
    let mut remaining = data;
    while !remaining.is_empty() {
        let (attr_type, payload, rest) = next_attribute(remaining).ok()?;
        remaining = rest;
        match attr_type {
            RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_NAME => name = null_string(payload).to_string(),
            RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_VALUE => value = Some(u64_ne(payload, 0)),
            _ => {}
        }
    }
    value.map(|v| (name, v))
}

/// Format a little-endian u64 GUID as colon-separated lowercase hex (MAC
/// address style).
fn guid_string(guid: u64) -> String {
    guid.to_le_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn null_string(data: &[u8]) -> &str {
    let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    std::str::from_utf8(&data[..end]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_device_list_attributes() {
        let mut data = Vec::new();
        push_u32_attr(&mut data, RDMA_NLDEV_ATTR_DEV_INDEX, 0);
        push_string_attr(&mut data, RDMA_NLDEV_ATTR_DEV_NAME, "mlx5_0");
        push_u64_attr(&mut data, RDMA_NLDEV_ATTR_NODE_GUID, 0x0123456789abcdef);
        push_u32_attr(&mut data, RDMA_NLDEV_ATTR_PORT_INDEX, 1);

        let (index, name, guid, num_ports) = parse_rdma_link(&data).expect("parse");
        assert_eq!(index, 0);
        assert_eq!(name, "mlx5_0");
        assert_eq!(guid, "ef:cd:ab:89:67:45:23:01");
        assert_eq!(num_ports, 1);
    }

    #[test]
    fn parses_port_statistics() {
        // STAT_HWCOUNTERS -> STAT_HWCOUNTER_ENTRY -> NAME + VALUE
        let mut entry = Vec::new();
        push_string_attr(
            &mut entry,
            RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_NAME,
            "rx_bytes",
        );
        push_u64_attr(
            &mut entry,
            RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY_VALUE,
            12345,
        );

        let mut hwcounters = Vec::new();
        push_nested_attr(
            &mut hwcounters,
            RDMA_NLDEV_ATTR_STAT_HWCOUNTER_ENTRY,
            &entry,
        );

        let mut data = Vec::new();
        push_u32_attr(&mut data, RDMA_NLDEV_ATTR_PORT_INDEX, 1);
        push_nested_attr(&mut data, RDMA_NLDEV_ATTR_STAT_HWCOUNTERS, &hwcounters);

        let stat = parse_rdma_port_stats(&data).expect("parse");
        assert_eq!(stat.port_index, 1);
        assert_eq!(stat.counters.get("rx_bytes"), Some(&12345));
    }

    fn push_u32_attr(buf: &mut Vec<u8>, attr_type: u16, value: u32) {
        buf.extend_from_slice(&u32_attr(attr_type, value));
    }

    fn push_u64_attr(buf: &mut Vec<u8>, attr_type: u16, value: u64) {
        let mut attr = vec![0u8; 12];
        put_u16(&mut attr, 0, 12);
        put_u16(&mut attr, 2, attr_type);
        attr[4..12].copy_from_slice(&value.to_ne_bytes());
        buf.extend_from_slice(&attr);
    }

    fn push_string_attr(buf: &mut Vec<u8>, attr_type: u16, value: &str) {
        let bytes = value.as_bytes();
        let len = 4 + bytes.len() + 1;
        let padded = (len + 3) & !3;
        let mut attr = vec![0u8; padded];
        put_u16(&mut attr, 0, len as u16);
        put_u16(&mut attr, 2, attr_type);
        attr[4..4 + bytes.len()].copy_from_slice(bytes);
        buf.extend_from_slice(&attr);
    }

    fn push_nested_attr(buf: &mut Vec<u8>, attr_type: u16, nested: &[u8]) {
        let len = 4 + nested.len();
        let padded = (len + 3) & !3;
        let mut attr = vec![0u8; padded];
        put_u16(&mut attr, 0, len as u16);
        put_u16(&mut attr, 2, attr_type);
        attr[4..4 + nested.len()].copy_from_slice(nested);
        buf.extend_from_slice(&attr);
    }
}
