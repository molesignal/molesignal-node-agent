//! RAII-owned `net_rx_latency` probe: per-stage receive latency for
//! IPv4/TCP (driver -> netif -> TCP -> userspace). The probe enables the
//! system-wide skb receive timestamp (a SO_TIMESTAMPING socket held for
//! the probe's lifetime), measures the monotonic-to-realtime offset for
//! kernels whose skb timestamps are wallclock, and patches the stage
//! thresholds into the loaded object.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder, TracepointCategory};

use super::{map_attach_err, map_load_err, net_rx_latency_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{NetRxLatencyEvent, NetRxLatencyProbeStats};

/// Stage thresholds (ns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxLatThresholds {
    pub netif_ns: u64,
    pub tcpv4_ns: u64,
    pub usercopy_ns: u64,
}

impl Default for RxLatThresholds {
    fn default() -> Self {
        Self {
            netif_ns: 5 * 1_000_000,
            tcpv4_ns: 10 * 1_000_000,
            usercopy_ns: 115 * 1_000_000,
        }
    }
}

/// Measure the CLOCK_MONOTONIC -> CLOCK_REALTIME offset (5 bracketed
/// samples, keeping the tightest).
#[cfg(target_os = "linux")]
pub fn mono_to_real_offset_ns() -> Result<i64, BpfError> {
    const GOOD_ENOUGH_DELTA_NS: i64 = 1_000;
    let mut best_delta = i64::MAX;
    let mut offset = 0i64;
    for i in 0..5 {
        let r1 = clock_ns(libc::CLOCK_REALTIME)?;
        let m = clock_ns(libc::CLOCK_MONOTONIC)?;
        let r2 = clock_ns(libc::CLOCK_REALTIME)?;
        let delta = r2 - r1;
        if i == 0 || delta < best_delta {
            best_delta = delta;
            offset = (r1 + r2) / 2 - m;
        }
        if best_delta <= GOOD_ENOUGH_DELTA_NS {
            break;
        }
    }
    Ok(offset)
}

#[cfg(target_os = "linux")]
fn clock_ns(clock: libc::clockid_t) -> Result<i64, BpfError> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return Err(BpfError::KernelFeatureMissing {
            detail: format!(
                "clock_gettime({clock}): {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64)
}

/// A held SO_TIMESTAMPING socket: SOF_TIMESTAMPING_RX_SOFTWARE makes the
/// kernel timestamp received packets system-wide (net_enable_timestamp);
/// dropping the fd disables it again.
struct TimestampSocket {
    fd: i32,
}

impl TimestampSocket {
    #[cfg(target_os = "linux")]
    fn enable() -> Result<Self, BpfError> {
        const SOL_SOCKET: i32 = 1;
        const SO_TIMESTAMPING: i32 = 37;
        const SOF_TIMESTAMPING_RX_SOFTWARE: i32 = 1 << 4;
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(BpfError::KernelFeatureMissing {
                detail: format!("timestamp socket: {}", std::io::Error::last_os_error()),
            });
        }
        let val = SOF_TIMESTAMPING_RX_SOFTWARE;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                SOL_SOCKET,
                SO_TIMESTAMPING,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(BpfError::KernelFeatureMissing {
                detail: format!("enable skb rx timestamp: {err}"),
            });
        }
        Ok(Self { fd })
    }
}

impl Drop for TimestampSocket {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        unsafe {
            libc::close(self.fd)
        };
    }
}

/// Loaded and attached `net_rx_latency` probe (see `OomProbe` for the
/// ownership and drop-order contract). The timestamp socket is held as a
/// field so its Drop (disabling timestamps) happens after the perf buffer
/// stops reading.
pub struct NetRxLatencyProbe {
    _timestamp_socket: Option<TimestampSocket>,
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Vec<Link>,
    #[allow(dead_code)]
    skel: net_rx_latency_skel::NetRxLatencySkel<'static>,
    events: Arc<Mutex<Vec<NetRxLatencyEvent>>>,
    stats: Arc<Mutex<NetRxLatencyProbeStats>>,
}

impl NetRxLatencyProbe {
    /// Load `bpf/net_rx_latency.bpf.o` with the given thresholds, enable
    /// skb receive timestamps and attach the three hooks.
    pub fn attach(thresholds: RxLatThresholds) -> Result<Self, BpfError> {
        let timestamp_socket = TimestampSocket::enable()?;
        let mono_wall_offset = mono_to_real_offset_ns()?;

        let mut builder = net_rx_latency_skel::NetRxLatencySkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("net_rx_latency.bpf.o", e))?;

        // Patch the volatile consts before load, through the skeleton's
        // typed view of the mmapped .rodata: the section layout is compiler-chosen (it
        // carries leading padding), so raw byte offsets are not stable.
        {
            let rodata = open.maps.rodata_data.as_deref_mut().ok_or_else(|| {
                BpfError::KernelFeatureMissing {
                    detail: "net_rx_latency: .rodata is not mmapped".into(),
                }
            })?;
            rodata.mono_wall_offset = mono_wall_offset;
            rodata.rxlat_thresh_netif = thresholds.netif_ns as i64;
            rodata.rxlat_thresh_tcpv4 = thresholds.tcpv4_ns as i64;
            rodata.rxlat_thresh_usercopy = thresholds.usercopy_ns as i64;
        }

        let skel = open
            .load()
            .map_err(|e| map_load_err("net_rx_latency.bpf.o", e))?;

        let mut links = Vec::new();
        let netif = skel
            .progs
            .netif_receive_skb_prog
            .attach_tracepoint(TracepointCategory::Net, "netif_receive_skb")
            .map_err(|e| {
                map_attach_err(
                    "netif_receive_skb_prog",
                    "tracepoint/net/netif_receive_skb",
                    e,
                )
            })?;
        links.push(netif);
        let tcpv4 = skel
            .progs
            .tcp_v4_rcv_prog
            .attach_kprobe(false, "tcp_v4_rcv")
            .map_err(|e| map_attach_err("tcp_v4_rcv_prog", "kprobe/tcp_v4_rcv", e))?;
        links.push(tcpv4);
        let usercopy = skel
            .progs
            .skb_copy_datagram_iovec_prog
            .attach_tracepoint(TracepointCategory::Skb, "skb_copy_datagram_iovec")
            .map_err(|e| {
                map_attach_err(
                    "skb_copy_datagram_iovec_prog",
                    "tracepoint/skb/skb_copy_datagram_iovec",
                    e,
                )
            })?;
        links.push(usercopy);

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(NetRxLatencyProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.net_recv_lat_event_map)
            .sample_cb(
                move |_cpu, data| match NetRxLatencyEvent::from_le_bytes(data) {
                    Ok(ev) => perf_events.lock().unwrap().push(ev),
                    Err(crate::abi::AbiError::BadSampleLength { .. }) => {
                        sample_stats.lock().unwrap().malformed_samples += 1;
                    }
                },
            )
            .lost_cb(move |_cpu, count| {
                lost_stats.lock().unwrap().lost_samples += count;
            })
            .build()
            .map_err(|e| map_load_err("net_rx_latency perf buffer", e))?;

        Ok(Self {
            _timestamp_socket: Some(timestamp_socket),
            perf: Mutex::new(Some(perf)),
            links,
            skel,
            events,
            stats,
        })
    }

    /// Read the perf buffer for up to `timeout_ms`.
    pub fn poll(&mut self, timeout_ms: u64) -> Result<(), BpfError> {
        let perf = self.perf.lock().unwrap();
        match perf.as_ref() {
            Some(perf) => perf
                .poll(Duration::from_millis(timeout_ms))
                .map_err(|e| map_load_err("poll", e)),
            None => Ok(()),
        }
    }

    /// Drain the records collected since the last call.
    pub fn take_events(&self) -> Vec<NetRxLatencyEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> NetRxLatencyProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for NetRxLatencyProbe {
    fn name(&self) -> &str {
        "net_rx_latency"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        self.poll(10)
    }

    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.clear();
    }
}
