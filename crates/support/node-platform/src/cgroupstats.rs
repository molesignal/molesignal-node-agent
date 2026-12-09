//! Linux cgroup v1 container runnable/uninterruptible task counts via the
//! TASKSTATS generic-netlink family (`CGROUPSTATS_CMD_GET`).
//!
//! This is the legacy cgroup v1 accounting interface (deprecated upstream);
//! cgroup v2 has no equivalent, so callers must skip v2 containers. The
//! decoder is a pure function over the message bytes and is unit-testable.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

use crate::PlatformError;
use crate::netlink::{next_attribute, put_u16, put_u32, u16_ne, u32_ne, u64_ne};

const NETLINK_GENERIC: libc::c_int = 16;
const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_NAME: u16 = 1;
const CTRL_ATTR_FAMILY_ID: u16 = 2;
const CGROUPSTATS_CMD_GET: u8 = 1;
const CGROUPSTATS_CMD_ATTR_FD: u16 = 1;
const CGROUPSTATS_TYPE_CGROUP_STATS: u16 = 1;
const TASKSTATS_FAMILY: &str = "TASKSTATS";

const NL_MSG_HDR_LEN: usize = 16;
const GENL_HDR_LEN: usize = 4;

/// Container runnable / uninterruptible task counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupLoad {
    pub nr_running: u64,
    pub nr_uninterruptible: u64,
}

/// Read the cgroup v1 load counters for one CPU cgroup directory.
#[cfg(target_os = "linux")]
pub fn read_cgroup_load(cgroup_path: &str) -> Result<CgroupLoad, PlatformError> {
    let fd = open_generic_socket()?;
    let family = resolve_family(fd)?;
    let result = get_cgroup_load(fd, family, cgroup_path);
    unsafe { libc::close(fd) };
    result
}

#[cfg(target_os = "linux")]
fn open_generic_socket() -> Result<libc::c_int, PlatformError> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_GENERIC,
        )
    };
    if fd < 0 {
        return Err(io_err("socket NETLINK_GENERIC"));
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
        let err = io_err("bind generic netlink socket");
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

/// Resolve the TASKSTATS generic-netlink family id.
#[cfg(target_os = "linux")]
fn resolve_family(fd: libc::c_int) -> Result<u16, PlatformError> {
    let mut payload = Vec::new();
    // CTRL_ATTR_FAMILY_NAME = "TASKSTATS\0".
    let name = TASKSTATS_FAMILY.as_bytes();
    let attr_len = 4 + name.len() + 1;
    let padded = (attr_len + 3) & !3;
    let mut attr = vec![0u8; padded];
    put_u16(&mut attr, 0, attr_len as u16);
    put_u16(&mut attr, 2, CTRL_ATTR_FAMILY_NAME);
    attr[4..4 + name.len()].copy_from_slice(name);
    payload.extend_from_slice(&attr);

    send_genl(fd, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, &payload)?;
    let buf = recv_once(fd)?;
    parse_family_id(&buf)
}

/// Query the cgroupstats for one cgroup directory.
#[cfg(target_os = "linux")]
fn get_cgroup_load(
    fd: libc::c_int,
    family: u16,
    cgroup_path: &str,
) -> Result<CgroupLoad, PlatformError> {
    let dir = std::fs::File::open(cgroup_path).map_err(|source| PlatformError::Read {
        path: PathBuf::from(cgroup_path),
        source,
    })?;
    let raw_fd = dir.as_raw_fd();

    let mut payload = Vec::new();
    let mut attr = [0u8; 8];
    put_u16(&mut attr, 0, 8);
    put_u16(&mut attr, 2, CGROUPSTATS_CMD_ATTR_FD);
    attr[4..8].copy_from_slice(&(raw_fd as u32).to_ne_bytes());
    payload.extend_from_slice(&attr);

    send_genl(fd, family, CGROUPSTATS_CMD_GET, &payload)?;
    let buf = recv_once(fd)?;
    parse_cgroup_load(&buf)
}

/// Send a generic-netlink request (nlmsghdr + genl header + payload).
#[cfg(target_os = "linux")]
fn send_genl(fd: libc::c_int, msg_type: u16, cmd: u8, payload: &[u8]) -> Result<(), PlatformError> {
    let mut request = vec![0u8; NL_MSG_HDR_LEN + GENL_HDR_LEN + payload.len()];
    put_u32(
        &mut request,
        0,
        (NL_MSG_HDR_LEN + GENL_HDR_LEN + payload.len()) as u32,
    );
    put_u16(&mut request, 4, msg_type);
    put_u16(&mut request, 6, 0x01); // NLM_F_REQUEST
    request[NL_MSG_HDR_LEN] = cmd; // genl cmd
    request[NL_MSG_HDR_LEN + 1] = 0x01; // genl version
    request[NL_MSG_HDR_LEN + GENL_HDR_LEN..].copy_from_slice(payload);
    let sent = unsafe {
        libc::send(
            fd,
            request.as_ptr() as *const libc::c_void,
            request.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(io_err("send generic netlink request"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn recv_once(fd: libc::c_int) -> Result<Vec<u8>, PlatformError> {
    let mut buf = vec![0u8; 8192];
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
        return Ok(buf[..n as usize].to_vec());
    }
}

/// Parse the CTRL_ATTR_FAMILY_ID from a CTRL_CMD_GETFAMILY response.
fn parse_family_id(buf: &[u8]) -> Result<u16, PlatformError> {
    let data = msg_payload(buf)?;
    let mut remaining = data;
    while !remaining.is_empty() {
        let (attr_type, payload, rest) = next_attribute(remaining)?;
        remaining = rest;
        if attr_type == CTRL_ATTR_FAMILY_ID && payload.len() >= 2 {
            return Ok(u16_ne(payload, 0));
        }
    }
    Err(malformed("family id not found".into()))
}

/// Parse the cgroupstats struct from a CGROUPSTATS_CMD_GET response.
fn parse_cgroup_load(buf: &[u8]) -> Result<CgroupLoad, PlatformError> {
    let data = msg_payload(buf)?;
    let mut remaining = data;
    while !remaining.is_empty() {
        let (attr_type, payload, rest) = next_attribute(remaining)?;
        remaining = rest;
        if attr_type == CGROUPSTATS_TYPE_CGROUP_STATS {
            // struct cgroupstats: nr_sleeping, nr_running, nr_stopped,
            // nr_uninterruptible, nr_io_wait (5 x u64).
            if payload.len() < 40 {
                return Err(malformed(format!(
                    "cgroupstats length {} is less than 40",
                    payload.len()
                )));
            }
            return Ok(CgroupLoad {
                nr_running: u64_ne(payload, 8),
                nr_uninterruptible: u64_ne(payload, 24),
            });
        }
    }
    Err(malformed("cgroup stats not found".into()))
}

/// Skip the nlmsghdr and genl header, returning the attribute bytes.
fn msg_payload(buf: &[u8]) -> Result<&[u8], PlatformError> {
    if buf.len() < NL_MSG_HDR_LEN + GENL_HDR_LEN {
        return Err(malformed(format!(
            "generic netlink message length {} is too short",
            buf.len()
        )));
    }
    let msg_type = u16_ne(buf, 4);
    if msg_type == 2 {
        // NLMSG_ERROR: 4-byte errno follows the header.
        let code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if code != 0 {
            return Err(malformed(format!("generic netlink error {}", -code)));
        }
        return Err(malformed("unexpected ack".into()));
    }
    let msg_len = u32_ne(buf, 0) as usize;
    Ok(&buf[NL_MSG_HDR_LEN + GENL_HDR_LEN..msg_len.min(buf.len())])
}

fn netlink_path() -> PathBuf {
    PathBuf::from("netlink(generic)")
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

    #[test]
    fn parses_cgroupstats_struct() {
        // Build a cgroupstats payload: 5 u64 (nr_sleeping, nr_running,
        // nr_stopped, nr_uninterruptible, nr_io_wait).
        let mut stats = vec![0u8; 40];
        stats[8..16].copy_from_slice(&3u64.to_ne_bytes()); // nr_running
        stats[24..32].copy_from_slice(&2u64.to_ne_bytes()); // nr_uninterruptible

        // CGROUPSTATS_TYPE_CGROUP_STATS attribute wrapping the struct.
        let mut attr = vec![0u8; 4 + 40];
        put_u16(&mut attr, 0, 44);
        put_u16(&mut attr, 2, CGROUPSTATS_TYPE_CGROUP_STATS);
        attr[4..].copy_from_slice(&stats);

        // nlmsghdr + genl header + attribute.
        let mut buf = vec![0u8; 20];
        put_u32(&mut buf, 0, (20 + attr.len()) as u32);
        put_u16(&mut buf, 4, 42); // arbitrary family id
        buf[16] = CGROUPSTATS_CMD_GET; // genl cmd
        buf[17] = 1; // genl version
        buf.extend_from_slice(&attr);

        let load = parse_cgroup_load(&buf).expect("parse");
        assert_eq!(load.nr_running, 3);
        assert_eq!(load.nr_uninterruptible, 2);
    }

    #[test]
    fn rejects_short_cgroupstats() {
        let mut buf = vec![0u8; 20];
        put_u32(&mut buf, 0, 24);
        put_u16(&mut buf, 4, 42);
        // CGROUPSTATS_TYPE_CGROUP_STATS with only 4 bytes of payload.
        let mut attr = vec![0u8; 8];
        put_u16(&mut attr, 0, 8);
        put_u16(&mut attr, 2, CGROUPSTATS_TYPE_CGROUP_STATS);
        buf.extend_from_slice(&attr);
        assert!(matches!(
            parse_cgroup_load(&buf),
            Err(PlatformError::Malformed { .. })
        ));
    }
}
