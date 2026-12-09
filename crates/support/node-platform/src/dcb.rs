//! Linux Data Center Bridging (DCB) PFC counters via rtnetlink.
//!
//! Sends `RTM_GETDCB`/`DCB_CMD_IEEE_GET` per interface and decodes the nested
//! `DCB_ATTR_IEEE_PFC` `ieee_pfc` struct (8 per-priority sent/received frame
//! counters). Devices without DCB support answer `ENOTSUP`/`ENODEV` and are
//! skipped. The parser is a pure function over the message bytes.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::path::Path;

use crate::PlatformError;
use crate::netlink::{next_attribute, put_u16, u16_ne, u32_ne, u64_ne};
use crate::sysfs::list_net_interfaces;

const RTM_GETDCB: u16 = 78;
const DCB_CMD_IEEE_GET: u8 = 21;
const DCB_ATTR_IFNAME: u16 = 1;
const DCB_ATTR_IEEE: u16 = 13;
const DCB_ATTR_IEEE_PFC: u16 = 2;
const IEEE_MAX_TCS: usize = 8;

/// Per-device IEEE 802.1Qaz PFC counters (8 priorities).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DcbPfc {
    pub device: String,
    /// Count of sent PFC frames per priority.
    pub requests: [u64; IEEE_MAX_TCS],
    /// Count of received PFC frames per priority.
    pub indications: [u64; IEEE_MAX_TCS],
}

/// Read DCB PFC counters for every interface that supports DCB.
#[cfg(target_os = "linux")]
pub fn read_dcb_stats() -> Result<Vec<DcbPfc>, PlatformError> {
    let interfaces = list_net_interfaces(Path::new("/"))?;
    let fd = crate::netlink::open_socket(libc::NETLINK_ROUTE)?;
    let result = interfaces
        .into_iter()
        .filter_map(|iface| {
            let request = dcb_request(&iface.name);
            if crate::netlink::send_request(fd, RTM_GETDCB, 0, &request).is_err() {
                return None;
            }
            match crate::netlink::recv_once(fd) {
                Ok(buf) => match parse_dcb_datagram(&buf, &iface.name) {
                    Ok(Some(pfc)) => Some(pfc),
                    Ok(None) => None,
                    Err(_) => None,
                },
                Err(_) => None,
            }
        })
        .collect();
    unsafe { libc::close(fd) };
    Ok(result)
}

/// Build the RTM_GETDCB request payload: dcbmsg + DCB_ATTR_IFNAME.
fn dcb_request(ifname: &str) -> Vec<u8> {
    let mut payload = vec![0u8; 4]; // dcbmsg: family + cmd + pad
    payload[1] = DCB_CMD_IEEE_GET;

    let name = ifname.as_bytes();
    let attr_len = 4 + name.len() + 1; // header + name + null
    let padded = (attr_len + 3) & !3;
    let mut attr = vec![0u8; padded];
    put_u16(&mut attr, 0, attr_len as u16);
    put_u16(&mut attr, 2, DCB_ATTR_IFNAME);
    attr[4..4 + name.len()].copy_from_slice(name);
    payload.extend_from_slice(&attr);
    payload
}

/// Parse one DCB response datagram into per-priority PFC counters, or `None`
/// when the device does not support DCB.
fn parse_dcb_datagram(buf: &[u8], ifname: &str) -> Result<Option<DcbPfc>, PlatformError> {
    if buf.len() < crate::netlink::NL_MSG_HDR_LEN {
        return Ok(None);
    }
    let msg_type = u16_ne(buf, 4);
    let msg_len = u32_ne(buf, 0) as usize;
    if msg_type == crate::netlink::NLMSG_ERROR {
        if buf.len() < 20 {
            return Ok(None);
        }
        let code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if code == 0 {
            return Ok(None);
        }
        let errno = -code;
        if errno == libc::ENOTSUP || errno == libc::ENODEV {
            return Ok(None);
        }
        return Err(crate::netlink::malformed(format!(
            "dcb netlink error {errno}"
        )));
    }
    let data = &buf[crate::netlink::NL_MSG_HDR_LEN..msg_len.min(buf.len())];
    Ok(parse_dcb_message(data).map(|mut pfc| {
        pfc.device = ifname.to_string();
        pfc
    }))
}

/// Decode the dcbmsg + attributes of a DCB response.
fn parse_dcb_message(data: &[u8]) -> Option<DcbPfc> {
    if data.len() < 4 {
        return None;
    }
    let mut remaining = &data[4..];
    while !remaining.is_empty() {
        let (attr_type, payload, rest) = next_attribute(remaining).ok()?;
        remaining = rest;
        if attr_type == DCB_ATTR_IEEE {
            let mut nested = payload;
            while !nested.is_empty() {
                let (nested_type, nested_payload, nested_rest) = next_attribute(nested).ok()?;
                nested = nested_rest;
                if nested_type == DCB_ATTR_IEEE_PFC {
                    return parse_ieee_pfc(nested_payload);
                }
            }
        }
    }
    None
}

/// Decode an `ieee_pfc` struct (136 bytes) into per-priority counters.
fn parse_ieee_pfc(data: &[u8]) -> Option<DcbPfc> {
    const SIZE: usize = 8 + IEEE_MAX_TCS * 8 * 2; // cap + requests + indications
    if data.len() < SIZE {
        return None;
    }
    let mut requests = [0u64; IEEE_MAX_TCS];
    let mut indications = [0u64; IEEE_MAX_TCS];
    for i in 0..IEEE_MAX_TCS {
        requests[i] = u64_ne(data, 8 + i * 8);
        indications[i] = u64_ne(data, 8 + IEEE_MAX_TCS * 8 + i * 8);
    }
    Some(DcbPfc {
        device: String::new(),
        requests,
        indications,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_pfc(requests: [u64; 8], indications: [u64; 8]) -> Vec<u8> {
        let mut data = vec![0u8; 8 + 64 + 64];
        for i in 0..8 {
            data[8 + i * 8..8 + i * 8 + 8].copy_from_slice(&requests[i].to_ne_bytes());
            data[8 + 64 + i * 8..8 + 64 + i * 8 + 8].copy_from_slice(&indications[i].to_ne_bytes());
        }
        data
    }

    #[test]
    fn parses_ieee_pfc_priorities() {
        let mut requests = [0u64; 8];
        let mut indications = [0u64; 8];
        requests[0] = 11;
        requests[7] = 99;
        indications[3] = 42;

        let pfc = parse_ieee_pfc(&build_pfc(requests, indications)).expect("parse");
        assert_eq!(pfc.requests[0], 11);
        assert_eq!(pfc.requests[7], 99);
        assert_eq!(pfc.indications[3], 42);
        assert_eq!(pfc.requests[1], 0);
    }

    #[test]
    fn rejects_short_ieee_pfc() {
        assert!(parse_ieee_pfc(&[0u8; 100]).is_none());
    }
}
