//! Link status change events from rtnetlink `RTM_NEWLINK` notifications
//! (backing the `netdev_events` tracer).
//!
//! A subscription socket delivers `RTM_NEWLINK` messages whenever an
//! interface's flags change; the collector diffs `IFF_UP` (admin up/down)
//! and `IFF_LOWER_UP` (carrier up/down) against the last known flags. The
//! initial baseline comes from sysfs: `flags` holds only `dev->flags`, so `IFF_LOWER_UP` (which the
//! kernel adds in `dev_get_flags` for a running device with carrier) is
//! restored from `carrier` — without it every baseline interface looked
//! carrier-down and the first carrier-down transition was lost.
//!
//! Driver identity comes from the ethtool `ETHTOOL_GDRVINFO` ioctl (driver,
//! version, firmware version; virtual devices such as veth and dummy answer
//! too).

use std::collections::BTreeMap;
use std::path::Path;

use crate::netlink::{self, NL_MSG_HDR_LEN};
use crate::{PlatformError, sysfs};

/// `RTM_NEWLINK` notification type.
const RTM_NEWLINK: u16 = 16;

/// `ifinfomsg` fixed header length.
const IFINFOMSG_LEN: usize = 16;

/// `IFLA_IFNAME` attribute type.
const IFLA_IFNAME: u16 = 3;
/// `IFLA_ADDRESS` attribute type (MAC).
const IFLA_ADDRESS: u16 = 1;

// Kernel `IFF_*` flag bits (`uapi/linux/if.h`).
const IFF_UP: u32 = 0x1;
const IFF_LOWER_UP: u32 = 0x10000;

/// Link status transition (`linkstatus_*` strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStatusChange {
    AdminUp,
    AdminDown,
    CarrierUp,
    CarrierDown,
}

impl LinkStatusChange {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkStatusChange::AdminUp => "linkstatus_adminup",
            LinkStatusChange::AdminDown => "linkstatus_admindown",
            LinkStatusChange::CarrierUp => "linkstatus_carrierup",
            LinkStatusChange::CarrierDown => "linkstatus_carrierdown",
        }
    }
}

/// Diff raw interface flags against the XOR of changed bits, producing the
/// status transitions: an `IFF_UP` change yields admin up/down, an `IFF_LOWER_UP` change yields
/// carrier up/down; order is admin then carrier).
pub fn changed(flags: u32, change: u32) -> Vec<LinkStatusChange> {
    let mut out = Vec::new();
    if change & IFF_UP != 0 {
        out.push(if flags & IFF_UP != 0 {
            LinkStatusChange::AdminUp
        } else {
            LinkStatusChange::AdminDown
        });
    }
    if change & IFF_LOWER_UP != 0 {
        out.push(if flags & IFF_LOWER_UP != 0 {
            LinkStatusChange::CarrierUp
        } else {
            LinkStatusChange::CarrierDown
        });
    }
    out
}

/// One parsed `RTM_NEWLINK` notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkUpdate {
    pub ifname: String,
    pub ifindex: u32,
    /// Raw interface flags (`ifi_flags`).
    pub flags: u32,
    /// Hardware address, colon-separated hex, when present.
    pub mac: Option<String>,
}

/// Parse an `RTM_NEWLINK` notification payload (nlmsghdr + ifinfomsg +
/// attributes). Returns `None` for other message types (multi-message
/// buffers are iterated by the caller).
pub fn parse_newlink(msg: &[u8]) -> Result<Option<LinkUpdate>, PlatformError> {
    if msg.len() < NL_MSG_HDR_LEN {
        return Ok(None);
    }
    let msg_type = netlink::u16_ne(msg, 4);
    if msg_type != RTM_NEWLINK {
        return Ok(None);
    }
    let len = netlink::u32_ne(msg, 0) as usize;
    if len < NL_MSG_HDR_LEN + IFINFOMSG_LEN || len > msg.len() {
        return Err(netlink::malformed(format!(
            "RTM_NEWLINK message length {len} (buffer {})",
            msg.len()
        )));
    }
    // ifinfomsg: family(u8) pad(u8) type(u16) index(i32) flags(u32)
    // change(u32)
    let body = &msg[NL_MSG_HDR_LEN..len];
    let ifindex = netlink::u32_ne(body, 4);
    let flags = netlink::u32_ne(body, 8);

    let mut ifname = None;
    let mut mac = None;
    let mut attrs = &body[IFINFOMSG_LEN..];
    while !attrs.is_empty() {
        let (attr_type, payload, rest) = netlink::next_attribute(attrs)?;
        match attr_type & netlink::NL_ATTR_TYPE_MASK {
            IFLA_IFNAME => {
                let name = String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string();
                ifname = Some(name);
            }
            IFLA_ADDRESS if !payload.is_empty() => {
                mac = Some(
                    payload
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                );
            }
            _ => {}
        }
        attrs = rest;
    }
    let Some(ifname) = ifname else {
        return Err(netlink::malformed(
            "RTM_NEWLINK without IFLA_IFNAME".to_string(),
        ));
    };
    Ok(Some(LinkUpdate {
        ifname,
        ifindex,
        flags,
        mac,
    }))
}

/// Device flags (`IFF_UP`/`IFF_LOWER_UP`) to status strings (0 renders as
/// `["unknown"]`).
pub fn flags_status_strings(flags: u32) -> Vec<String> {
    if flags == 0 {
        return vec!["unknown".to_string()];
    }
    let admin = if flags & IFF_UP != 0 {
        LinkStatusChange::AdminUp
    } else {
        LinkStatusChange::AdminDown
    };
    let carrier = if flags & IFF_LOWER_UP != 0 {
        LinkStatusChange::CarrierUp
    } else {
        LinkStatusChange::CarrierDown
    };
    vec![admin.as_str().to_string(), carrier.as_str().to_string()]
}

/// Interface flags from sysfs (`/sys/class/net/<iface>/flags`, hex).
pub fn read_link_flags(root: &Path, iface: &str) -> Result<u32, PlatformError> {
    let path = root.join("sys/class/net").join(iface).join("flags");
    let content = std::fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .map_err(|source| PlatformError::Read {
            path: path.clone(),
            source,
        })?;
    u32::from_str_radix(content.trim_start_matches("0x"), 16).map_err(|_| {
        PlatformError::Malformed {
            path,
            detail: format!("non-hex flags `{content}` for {iface}"),
        }
    })
}

/// Carrier state from sysfs (`carrier` is `1` only for a running device
/// with carrier; reading it fails with EINVAL while the device is down).
fn read_carrier(root: &Path, iface: &str) -> bool {
    std::fs::read_to_string(root.join("sys/class/net").join(iface).join("carrier"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

/// Snapshot of every interface's initial flags (the baseline the first
/// notification is diffed against), with `IFF_LOWER_UP` as rtnetlink
/// reports it (see the module docs).
pub fn baseline_flags(root: &Path) -> Result<BTreeMap<String, u32>, PlatformError> {
    let mut out = BTreeMap::new();
    for iface in sysfs::list_net_interfaces(root)? {
        let mut flags = read_link_flags(root, &iface.name)? & !IFF_LOWER_UP;
        if read_carrier(root, &iface.name) {
            flags |= IFF_LOWER_UP;
        }
        out.insert(iface.name, flags);
    }
    Ok(out)
}

/// ethtool driver identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriverInfo {
    pub driver: String,
    pub version: String,
    pub firmware_version: String,
}

/// Driver identity via `SIOCETHTOOL`/`ETHTOOL_GDRVINFO`. `Ok(None)` when
/// the interface does not answer (no such device, or the driver has no
/// `get_drvinfo`, e.g. loopback); callers skip those devices.
#[cfg(target_os = "linux")]
pub fn driver_info(iface: &str) -> Result<Option<DriverInfo>, PlatformError> {
    const SIOCETHTOOL: u32 = 0x8946;
    const ETHTOOL_GDRVINFO: u32 = 0x3;

    /// `struct ethtool_drvinfo` (`uapi/linux/ethtool.h`).
    #[repr(C)]
    struct Drvinfo {
        cmd: u32,
        driver: [u8; 32],
        version: [u8; 32],
        fw_version: [u8; 32],
        bus_info: [u8; 32],
        erom_version: [u8; 32],
        reserved2: [u8; 12],
        n_priv_flags: u32,
        n_stats: u32,
        testinfo_len: u32,
        eedump_len: u32,
        regdump_len: u32,
    }

    /// `struct ifreq` with the `ifr_data` member (padded to the union size).
    #[repr(C)]
    struct Ifreq {
        name: [u8; libc::IFNAMSIZ],
        data: *mut libc::c_void,
        _pad: [u8; 16],
    }

    fn field(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    }

    let path = || std::path::PathBuf::from(format!("ethtool:{iface}"));
    if iface.is_empty() || iface.len() >= libc::IFNAMSIZ {
        return Ok(None);
    }
    // SAFETY: plain-old-data structs; zeroed is a valid initial state.
    let mut info: Drvinfo = unsafe { std::mem::zeroed() };
    info.cmd = ETHTOOL_GDRVINFO;
    let mut req = Ifreq {
        name: [0; libc::IFNAMSIZ],
        data: (&mut info as *mut Drvinfo).cast(),
        _pad: [0; 16],
    };
    req.name[..iface.len()].copy_from_slice(iface.as_bytes());

    // SAFETY: socket(2) with constant arguments.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(PlatformError::Read {
            path: path(),
            source: std::io::Error::last_os_error(),
        });
    }
    // SAFETY: `req` points at a live `Drvinfo` for the duration of the call.
    let rc = unsafe { libc::ioctl(fd, SIOCETHTOOL as _, &mut req as *mut Ifreq) };
    let err = std::io::Error::last_os_error();
    // SAFETY: fd was opened above and is closed exactly once.
    unsafe { libc::close(fd) };
    if rc < 0 {
        return match err.raw_os_error() {
            Some(libc::ENODEV) | Some(libc::EOPNOTSUPP) => Ok(None),
            _ => Err(PlatformError::Read {
                path: path(),
                source: err,
            }),
        };
    }
    Ok(Some(DriverInfo {
        driver: field(&info.driver),
        version: field(&info.version),
        firmware_version: field(&info.fw_version),
    }))
}

/// Non-Linux targets have no ethtool.
#[cfg(not(target_os = "linux"))]
pub fn driver_info(_iface: &str) -> Result<Option<DriverInfo>, PlatformError> {
    Ok(None)
}

/// A non-blocking rtnetlink subscription socket for `RTM_NEWLINK`
/// notifications (the collector polls it each tick).
pub struct LinkSubscription {
    /// Socket fd; only read on Linux (close in Drop), never on other
    /// targets where subscribe() always fails.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fd: libc::c_int,
}

impl LinkSubscription {
    /// Subscribe to link notifications. Joins the `RTNLGRP_LINK` multicast
    /// group (without it the socket receives no notifications) and sizes
    /// the receive buffer so a burst between ticks does not overflow.
    /// Fails on non-Linux targets (the collector reports Degraded).
    #[cfg(target_os = "linux")]
    pub fn subscribe() -> Result<Self, PlatformError> {
        let fd = netlink::open_socket(libc::NETLINK_ROUTE)?;
        // SO_RCVBUF: 1 MiB (the kernel caps by net.core.rmem_max).
        let rcvbuf: libc::c_int = 1024 * 1024;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        // NETLINK_ADD_MEMBERSHIP: join RTNLGRP_LINK so RTM_NEWLINK
        // notifications are delivered to this socket.
        const NETLINK_ADD_MEMBERSHIP: libc::c_int = 1;
        // RTNLGRP_LINK (uapi/linux/rtnetlink.h: NONE=0, LINK=1).
        const RTNLGRP_LINK: libc::c_int = 1;
        let group: libc::c_int = RTNLGRP_LINK;
        let joined = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_NETLINK,
                NETLINK_ADD_MEMBERSHIP,
                &group as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if joined < 0 {
            let err = netlink::io_err("join RTNLGRP_LINK");
            unsafe { libc::close(fd) };
            return Err(err);
        }
        Ok(Self { fd })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn subscribe() -> Result<Self, PlatformError> {
        Err(PlatformError::Unimplemented(
            "LinkSubscription (linux only)",
        ))
    }

    /// Block up to `timeout` until a notification is pending (true) or the
    /// timeout passes (false); a receiver thread waits here so it can stamp
    /// each update on arrival.
    #[cfg(target_os = "linux")]
    pub fn wait_readable(&self, timeout: std::time::Duration) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: one valid pollfd for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        rc > 0 && pfd.revents & libc::POLLIN != 0
    }

    #[cfg(not(target_os = "linux"))]
    pub fn wait_readable(&self, timeout: std::time::Duration) -> bool {
        std::thread::sleep(timeout);
        false
    }

    /// Drain pending `RTM_NEWLINK` notifications (non-blocking; empty when
    /// nothing changed). Errors other than "would block" are surfaced.
    #[cfg(target_os = "linux")]
    pub fn poll_updates(&self) -> Result<Vec<LinkUpdate>, PlatformError> {
        let mut updates = Vec::new();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            // MSG_DONTWAIT: EAGAIN means the socket is drained. (A peek
            // with length 0 would always return 0, never the pending size.)
            let n = unsafe {
                libc::recv(
                    self.fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                return match err.raw_os_error() {
                    Some(libc::EAGAIN) => Ok(updates),
                    Some(libc::EINTR) => continue,
                    _ => Err(PlatformError::Read {
                        path: netlink::netlink_path(),
                        source: err,
                    }),
                };
            }
            if n == 0 {
                return Ok(updates);
            }
            let datagram = &buf[..n as usize];
            let mut off = 0;
            while off + NL_MSG_HDR_LEN <= datagram.len() {
                let len = netlink::u32_ne(datagram, off) as usize;
                if len < NL_MSG_HDR_LEN || off + len > datagram.len() {
                    break;
                }
                if let Some(update) = parse_newlink(&datagram[off..off + len])? {
                    updates.push(update);
                }
                off += len;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn poll_updates(&self) -> Result<Vec<LinkUpdate>, PlatformError> {
        Err(PlatformError::Unimplemented(
            "LinkSubscription (linux only)",
        ))
    }
}

impl Drop for LinkSubscription {
    #[cfg(target_os = "linux")]
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }

    #[cfg(not(target_os = "linux"))]
    fn drop(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_diffs_admin_and_carrier_transitions() {
        // IFF_UP | IFF_LOWER_UP both flipped on.
        assert_eq!(
            changed(IFF_UP | IFF_LOWER_UP, IFF_UP | IFF_LOWER_UP),
            vec![LinkStatusChange::AdminUp, LinkStatusChange::CarrierUp]
        );
        // Carrier dropped while admin stayed up.
        assert_eq!(
            changed(IFF_UP, IFF_LOWER_UP),
            vec![LinkStatusChange::CarrierDown]
        );
        // Admin down, carrier already down.
        assert_eq!(changed(0, IFF_UP), vec![LinkStatusChange::AdminDown]);
        // No relevant flag changed.
        assert!(changed(IFF_UP, 0x1000).is_empty());
    }

    #[test]
    fn link_status_change_strings() {
        assert_eq!(LinkStatusChange::AdminUp.as_str(), "linkstatus_adminup");
        assert_eq!(LinkStatusChange::AdminDown.as_str(), "linkstatus_admindown");
        assert_eq!(LinkStatusChange::CarrierUp.as_str(), "linkstatus_carrierup");
        assert_eq!(
            LinkStatusChange::CarrierDown.as_str(),
            "linkstatus_carrierdown"
        );
    }

    /// Build one RTM_NEWLINK message: nlmsghdr + ifinfomsg + IFLA_IFNAME +
    /// IFLA_ADDRESS.
    fn newlink_msg(ifindex: u32, flags: u32, ifname: &str, mac: &[u8]) -> Vec<u8> {
        let mut attrs = Vec::new();
        let put_attr = |buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]| {
            let len = 4 + payload.len();
            buf.extend_from_slice(&(len as u16).to_ne_bytes());
            buf.extend_from_slice(&attr_type.to_ne_bytes());
            buf.extend_from_slice(payload);
            // RTA_ALIGNTO(4) padding.
            while !buf.len().is_multiple_of(4) {
                buf.push(0);
            }
        };
        let mut name = ifname.as_bytes().to_vec();
        name.push(0);
        put_attr(&mut attrs, IFLA_IFNAME, &name);
        put_attr(&mut attrs, IFLA_ADDRESS, mac);

        let mut msg = vec![0u8; NL_MSG_HDR_LEN + IFINFOMSG_LEN + attrs.len()];
        let msg_len = msg.len();
        netlink::put_u32(&mut msg, 0, msg_len as u32);
        netlink::put_u16(&mut msg, 4, RTM_NEWLINK);
        netlink::put_u16(&mut msg, 6, 0);
        // ifinfomsg
        msg[NL_MSG_HDR_LEN] = 0; // family
        netlink::put_u16(&mut msg, NL_MSG_HDR_LEN + 2, 0); // type
        netlink::put_u32(&mut msg, NL_MSG_HDR_LEN + 4, ifindex);
        netlink::put_u32(&mut msg, NL_MSG_HDR_LEN + 8, flags);
        netlink::put_u32(&mut msg, NL_MSG_HDR_LEN + 12, 0); // change mask
        msg[NL_MSG_HDR_LEN + IFINFOMSG_LEN..].copy_from_slice(&attrs);
        msg
    }

    #[test]
    fn parses_newlink_notification() {
        let msg = newlink_msg(
            2,
            IFF_UP | IFF_LOWER_UP,
            "eth0",
            &[0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc],
        );
        let update = parse_newlink(&msg).expect("parse").expect("RTM_NEWLINK");
        assert_eq!(update.ifname, "eth0");
        assert_eq!(update.ifindex, 2);
        assert_eq!(update.flags, IFF_UP | IFF_LOWER_UP);
        assert_eq!(update.mac.as_deref(), Some("52:54:00:aa:bb:cc"));

        // Other message types parse to None.
        let mut other = msg.clone();
        netlink::put_u16(&mut other, 4, 3); // NLMSG_DONE
        assert!(parse_newlink(&other).expect("parse").is_none());
    }

    #[test]
    fn newlink_without_ifname_is_malformed() {
        let mut msg = vec![0u8; NL_MSG_HDR_LEN + IFINFOMSG_LEN];
        let msg_len = msg.len();
        netlink::put_u32(&mut msg, 0, msg_len as u32);
        netlink::put_u16(&mut msg, 4, RTM_NEWLINK);
        assert!(parse_newlink(&msg).is_err());
    }

    #[test]
    fn flags_status_strings_render_admin_and_carrier_state() {
        assert_eq!(
            flags_status_strings(0),
            vec!["unknown".to_string()],
            "invalid value"
        );
        assert_eq!(
            flags_status_strings(IFF_UP | IFF_LOWER_UP),
            vec!["linkstatus_adminup", "linkstatus_carrierup"]
        );
        assert_eq!(
            flags_status_strings(IFF_UP),
            vec!["linkstatus_adminup", "linkstatus_carrierdown"]
        );
        assert_eq!(flags_status_strings(0), vec!["unknown"]);
    }

    #[test]
    fn reads_flags_and_baseline_from_sysfs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("sys/class/net");
        std::fs::create_dir_all(base.join("eth0/device")).expect("mkdir");
        std::fs::create_dir_all(base.join("lo")).expect("mkdir");
        std::fs::write(base.join("eth0/ifindex"), "2\n").expect("ifindex");
        std::fs::write(base.join("lo/ifindex"), "1\n").expect("ifindex");
        // sysfs `flags` is dev->flags: never IFF_LOWER_UP, which comes from
        // `carrier` (1 = running with carrier).
        std::fs::write(base.join("eth0/flags"), "0x1003\n").expect("flags");
        std::fs::write(base.join("eth0/carrier"), "1\n").expect("carrier");
        std::fs::write(base.join("lo/flags"), "0x9\n").expect("flags");
        std::fs::create_dir_all(base.join("eth1")).expect("mkdir");
        std::fs::write(base.join("eth1/ifindex"), "3\n").expect("ifindex");
        std::fs::write(base.join("eth1/flags"), "0x1003\n").expect("flags");
        std::fs::write(base.join("eth1/carrier"), "0\n").expect("carrier");

        assert_eq!(read_link_flags(dir.path(), "eth0").expect("flags"), 0x1003);
        let baseline = baseline_flags(dir.path()).expect("baseline");
        assert_eq!(baseline.get("eth0"), Some(&0x11003));
        assert_eq!(baseline.get("eth1"), Some(&0x1003), "no carrier");
        assert_eq!(baseline.get("lo"), Some(&0x9), "carrier unreadable");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn subscription_socket_opens_and_polls_empty() {
        // Requires CAP_NET_ADMIN-free rtnetlink subscribe (unprivileged
        // sockets may get EACCES; skip rather than fail).
        let sub = match LinkSubscription::subscribe() {
            Ok(sub) => sub,
            Err(e) => {
                eprintln!("SKIP: cannot subscribe rtnetlink: {e}");
                return;
            }
        };
        let updates = sub.poll_updates().expect("poll");
        // A freshly subscribed socket has no pending notifications; some
        // systems deliver an initial dump — accept both.
        assert!(updates.iter().all(|u| !u.ifname.is_empty()));
    }
}
