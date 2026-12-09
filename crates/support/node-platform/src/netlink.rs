//! Shared rtnetlink/RDMA netlink socket helpers (Linux-only).
//!
//! The socket primitives only exist on Linux; the byte-level attribute
//! decoding is a pure function so collectors can unit-test it without a
//! socket. The qdisc/dcb/rdma modules build their own requests on top of
//! these primitives.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::io;
use std::path::PathBuf;

use crate::PlatformError;

pub const NL_MSG_HDR_LEN: usize = 16;
pub const NL_ATTR_HDR_LEN: usize = 4;
pub const NL_ATTR_TYPE_MASK: u16 = 0x3fff;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_ERROR: u16 = 2;

pub fn netlink_path() -> PathBuf {
    PathBuf::from("netlink")
}

pub fn malformed(detail: String) -> PlatformError {
    PlatformError::Malformed {
        path: netlink_path(),
        detail,
    }
}

#[cfg(target_os = "linux")]
pub fn io_err(op: &str) -> PlatformError {
    PlatformError::Read {
        path: netlink_path(),
        source: io::Error::other(format!("{op}: {}", io::Error::last_os_error())),
    }
}

/// Open and bind a netlink socket of the given family.
#[cfg(target_os = "linux")]
pub fn open_socket(family: libc::c_int) -> Result<libc::c_int, PlatformError> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            family,
        )
    };
    if fd < 0 {
        return Err(io_err("socket netlink"));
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

/// Send a netlink request with the given type/flags and payload.
#[cfg(target_os = "linux")]
pub fn send_request(
    fd: libc::c_int,
    msg_type: u16,
    flags: u16,
    payload: &[u8],
) -> Result<(), PlatformError> {
    let mut request = vec![0u8; NL_MSG_HDR_LEN + payload.len()];
    put_u32(&mut request, 0, (NL_MSG_HDR_LEN + payload.len()) as u32);
    put_u16(&mut request, 4, msg_type);
    put_u16(&mut request, 6, NLM_F_REQUEST | flags);
    request[NL_MSG_HDR_LEN..].copy_from_slice(payload);
    let sent = unsafe {
        libc::send(
            fd,
            request.as_ptr() as *const libc::c_void,
            request.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(io_err("send netlink request"));
    }
    Ok(())
}

/// Receive netlink messages until a `NLMSG_DONE` (or EOF) is seen.
#[cfg(target_os = "linux")]
pub fn recv_until_done(fd: libc::c_int) -> Result<Vec<u8>, PlatformError> {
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
    Ok(received)
}

/// Receive one netlink datagram (a single non-dump response).
#[cfg(target_os = "linux")]
pub fn recv_once(fd: libc::c_int) -> Result<Vec<u8>, PlatformError> {
    let mut buf = vec![0u8; 32 * 1024];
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

/// Scan a buffer for a trailing `NLMSG_DONE` message.
#[cfg(target_os = "linux")]
pub fn contains_done(buf: &[u8]) -> bool {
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

/// Split one netlink attribute into `(type, payload, remaining)`.
pub fn next_attribute(data: &[u8]) -> Result<(u16, &[u8], &[u8]), PlatformError> {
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
    let next_offset = ((attr_len + 3) & !3).min(data.len());
    let attr_type = u16_ne(data, 2) & NL_ATTR_TYPE_MASK;
    Ok((
        attr_type,
        &data[NL_ATTR_HDR_LEN..attr_len],
        &data[next_offset..],
    ))
}

pub fn u16_ne(data: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([data[off], data[off + 1]])
}

pub fn u32_ne(data: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

pub fn u64_ne(data: &[u8], off: usize) -> u64 {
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

pub fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_ne_bytes());
}

pub fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_ne_bytes());
}
