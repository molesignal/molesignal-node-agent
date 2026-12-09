//! C/Rust ABI alignment for BPF event structs.
//!
//! The C headers under `bpf/include/abi/` are the single source of truth for
//! the on-wire event layout. `scripts/gen-abi-layout.sh` measures the C
//! layout into `abi-layout.json`; build.rs turns that into the `*_SIZE`,
//! `*_ALIGN` and `*_<FIELD>` consts included below. The `const _` checks
//! fail the build when either the C header or this Rust binding drifts from
//! the locked layout — CI regenerates the JSON (`make gen-abi`) so a header
//! edit without a binding update also fails.
//!
//! Decoding goes through an explicit little-endian byte layer, never
//! `transmute`, so endianness, padding and length mismatches are always
//! diagnosed instead of read as garbage.

use core::mem::offset_of;
use std::borrow::Cow;

use thiserror::Error;

include!(concat!(env!("OUT_DIR"), "/abi_layout.rs"));

mod cgroup_css;
mod iotracing;
mod memory_reclaim;
mod memprof;
mod offcpu;
mod perf;
pub use cgroup_css::{CGROUP_CSS_KNODE_NAME_LEN, CgroupCssEvent, CgroupCssOp, CgroupCssProbeStats};
pub use iotracing::{
    IOTRACING_DNAME_LEN, IOTRACING_FILEPATH_DEPTH, IOTRACING_FILTER_DEVS, IOTRACING_STACK_DEPTH,
    IotracingIoData, IotracingLatency, IotracingProbeStats, IotracingScheduleDelayEvent,
};
pub use memory_reclaim::{MemoryReclaimEvent, MemoryReclaimEventsProbeStats, MemoryReclaimStat};
pub use memprof::{MemprofKey, MemprofValue};
pub use offcpu::{OffcpuKey, OffcpuKind, OffcpuValue};
pub use perf::{PERF_SAMPLE_STACK_DEPTH, PerfStackKey};

/// Kernel `task_struct.comm` length (`COMPAT_TASK_COMM_LEN` in bpf_common.h).
pub const TASK_COMM_LEN: usize = 16;

/// Softirq latency histogram bucket count (`SOFTIRQ_LAT_ZONE_MAX` in
/// abi/softirq_types.h).
pub const SOFTIRQ_ZONE_MAX: usize = 4;

/// Run-queue latency histogram bucket count (`RUNQLAT_ZONE_MAX` in
/// abi/runqlat_types.h).
pub const RUNQLAT_ZONE_MAX: usize = 4;

/// Block I/O latency histogram bucket count (`IOLATENCY_ZONE_MAX` in
/// abi/iolatency_types.h).
pub const IOLATENCY_ZONE_MAX: usize = 6;

/// OOM kill event as produced by `bpf/oom.bpf.c` (`struct oom_event`).
///
/// Field order and types mirror `bpf/include/abi/oom_types.h` exactly; the
/// assertions below enforce that.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OomEvent {
    pub trigger_comm: [u8; TASK_COMM_LEN],
    pub victim_comm: [u8; TASK_COMM_LEN],
    pub trigger_pid: u32,
    pub victim_pid: u32,
    pub trigger_memcg_css: u64,
    pub victim_memcg_css: u64,
    pub mem_limit_pages: u64,
    pub mem_usage_pages: u64,
    /// Kernel clock at `oom_kill_process` (`bpf_ktime_get_ns`), the
    /// occurrence time of the normalized HostEvent.
    pub occurrence_ns: u64,
}

/// Lost-sample and malformed-sample counters for the `oom` probe,
/// cross-platform so the collector's self-monitoring and health-event logic
/// can compile and test on any host (the attach path stays Linux-only).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OomProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI (kernel/user
    /// ABI version skew) and were rejected instead of decoded.
    pub malformed_samples: u64,
    /// Byte length of the most recent malformed sample, for skew diagnosis.
    pub last_malformed_len: Option<usize>,
    /// First 16 bytes of the most recent malformed sample, hex-encoded.
    pub last_malformed_head: Option<String>,
}

// Compile-time lock against abi-layout.json (which is the compiler's view of
// the C header). A field added/removed/renamed on either side breaks a build
// assertion below.
const _: () = assert!(core::mem::size_of::<OomEvent>() == OOM_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<OomEvent>() == OOM_EVENT_ALIGN);
const _: () = assert!(offset_of!(OomEvent, trigger_comm) == OOM_EVENT_TRIGGER_COMM);
const _: () = assert!(offset_of!(OomEvent, victim_comm) == OOM_EVENT_VICTIM_COMM);
const _: () = assert!(offset_of!(OomEvent, trigger_pid) == OOM_EVENT_TRIGGER_PID);
const _: () = assert!(offset_of!(OomEvent, victim_pid) == OOM_EVENT_VICTIM_PID);
const _: () = assert!(offset_of!(OomEvent, trigger_memcg_css) == OOM_EVENT_TRIGGER_MEMCG_CSS);
const _: () = assert!(offset_of!(OomEvent, victim_memcg_css) == OOM_EVENT_VICTIM_MEMCG_CSS);
const _: () = assert!(offset_of!(OomEvent, mem_limit_pages) == OOM_EVENT_MEM_LIMIT_PAGES);
const _: () = assert!(offset_of!(OomEvent, mem_usage_pages) == OOM_EVENT_MEM_USAGE_PAGES);
const _: () = assert!(offset_of!(OomEvent, occurrence_ns) == OOM_EVENT_OCCURRENCE_NS);

/// Softirq latency histogram value as produced by `bpf/softirq.bpf.c`
/// (`struct softirq_lat`).
///
/// Field order and types mirror `bpf/include/abi/softirq_types.h` exactly; the
/// assertions below enforce that.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftirqLat {
    /// BPF-side internal state (whether a raise is in flight).
    pub enable: u64,
    /// BPF-side `softirq_raise` timestamp.
    pub timestamp: u64,
    /// Cumulative entry counts per latency zone.
    pub total_latency: [u64; SOFTIRQ_ZONE_MAX],
}

const _: () = assert!(core::mem::size_of::<SoftirqLat>() == SOFTIRQ_LAT_SIZE);
const _: () = assert!(core::mem::align_of::<SoftirqLat>() == SOFTIRQ_LAT_ALIGN);
const _: () = assert!(offset_of!(SoftirqLat, enable) == SOFTIRQ_LAT_ENABLE);
const _: () = assert!(offset_of!(SoftirqLat, timestamp) == SOFTIRQ_LAT_TIMESTAMP);
const _: () = assert!(offset_of!(SoftirqLat, total_latency) == SOFTIRQ_LAT_TOTAL_LATENCY);

/// One decoded softirq map value plus its `(vector, cpu)` key — the collector's
/// input unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftirqSample {
    /// Softirq vector (`2` = NET_TX, `3` = NET_RX).
    pub irq: u32,
    /// Logical CPU id the value belongs to.
    pub cpu: u32,
    /// Cumulative entry counts per latency zone.
    pub zones: [u64; SOFTIRQ_ZONE_MAX],
}

/// Self-monitoring counters for the softirq probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SoftirqProbeStats {
    /// Map values whose byte length did not match the locked ABI (kernel/user
    /// ABI version skew), rejected instead of decoded.
    pub malformed_samples: u64,
}

/// Run-queue latency histogram value as produced by `bpf/runqlat.bpf.c`
/// (`struct runqlat_stat`).
///
/// Field order and types mirror `bpf/include/abi/runqlat_types.h` exactly; the
/// assertions below enforce that.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunqlatStat {
    /// Cumulative wakeup -> on-cpu latency counts per zone.
    pub zones: [u64; RUNQLAT_ZONE_MAX],
}

const _: () = assert!(core::mem::size_of::<RunqlatStat>() == RUNQLAT_STAT_SIZE);
const _: () = assert!(core::mem::align_of::<RunqlatStat>() == RUNQLAT_STAT_ALIGN);
const _: () = assert!(offset_of!(RunqlatStat, zones) == RUNQLAT_STAT_ZONES);

/// Self-monitoring counters for the runqlat probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunqlatProbeStats {
    /// Map values whose byte length did not match the locked ABI (kernel/user
    /// ABI version skew), rejected instead of decoded.
    pub malformed_samples: u64,
}

/// Block I/O latency histogram value as produced by `bpf/iolatency.bpf.c`
/// (`struct iolatency_disk`).
///
/// Field order and types mirror `bpf/include/abi/iolatency_types.h` exactly;
/// the assertions below enforce that.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IolatencyDisk {
    pub major: u32,
    pub minor: u32,
    /// Queue-to-complete latency counts per zone.
    pub q2c_zones: [u64; IOLATENCY_ZONE_MAX],
    /// Dispatch-to-complete latency counts per zone.
    pub d2c_zones: [u64; IOLATENCY_ZONE_MAX],
}

const _: () = assert!(core::mem::size_of::<IolatencyDisk>() == IOLATENCY_DISK_SIZE);
const _: () = assert!(core::mem::align_of::<IolatencyDisk>() == IOLATENCY_DISK_ALIGN);
const _: () = assert!(offset_of!(IolatencyDisk, major) == IOLATENCY_DISK_MAJOR);
const _: () = assert!(offset_of!(IolatencyDisk, minor) == IOLATENCY_DISK_MINOR);
const _: () = assert!(offset_of!(IolatencyDisk, q2c_zones) == IOLATENCY_DISK_Q2C_ZONE);
const _: () = assert!(offset_of!(IolatencyDisk, d2c_zones) == IOLATENCY_DISK_D2C_ZONE);

/// Per-cgroup iolatency map key (`struct iolatency_cg_key`): blkcg / io
/// css address and target device.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IolatencyCgKey {
    pub blkcg: u64,
    pub major: u32,
    pub minor: u32,
}

const _: () = assert!(core::mem::size_of::<IolatencyCgKey>() == IOLATENCY_CG_KEY_SIZE);
const _: () = assert!(core::mem::align_of::<IolatencyCgKey>() == IOLATENCY_CG_KEY_ALIGN);
const _: () = assert!(offset_of!(IolatencyCgKey, blkcg) == IOLATENCY_CG_KEY_BLKCG);
const _: () = assert!(offset_of!(IolatencyCgKey, major) == IOLATENCY_CG_KEY_MAJOR);
const _: () = assert!(offset_of!(IolatencyCgKey, minor) == IOLATENCY_CG_KEY_MINOR);

impl IolatencyCgKey {
    /// Wire size of the map key.
    pub const SIZE: usize = IOLATENCY_CG_KEY_SIZE;

    /// Decode one exact-size map key.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let at = |off: usize, n: usize| &bytes[off..off + n];
        Ok(Self {
            blkcg: u64::from_le_bytes(at(offset_of!(IolatencyCgKey, blkcg), 8).try_into().unwrap()),
            major: u32::from_le_bytes(at(offset_of!(IolatencyCgKey, major), 4).try_into().unwrap()),
            minor: u32::from_le_bytes(at(offset_of!(IolatencyCgKey, minor), 4).try_into().unwrap()),
        })
    }
}

/// One decoded disk map value — the collector's input unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IolatencySample {
    pub major: u32,
    pub minor: u32,
    pub q2c_zones: [u64; IOLATENCY_ZONE_MAX],
    pub d2c_zones: [u64; IOLATENCY_ZONE_MAX],
}

/// Self-monitoring counters for the iolatency probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IolatencyProbeStats {
    /// Map values whose byte length did not match the locked ABI (kernel/user
    /// ABI version skew), rejected instead of decoded.
    pub malformed_samples: u64,
}

/// TX queue timeout event as produced by `bpf/netdev_txqueue_timeout.bpf.c`
/// (`struct netdev_txqueue_timeout_event`).
///
/// Field order and types mirror `bpf/include/abi/netdev_types.h` exactly;
/// the assertions below enforce that.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetdevTxqueueTimeoutEvent {
    pub queue_index: u32,
    /// Device name, NUL-terminated (`IFNAMSIZ`).
    pub name: [u8; 16],
    /// Driver name, NUL-terminated (`IFNAMSIZ`).
    pub driver: [u8; 16],
    /// `bpf_ktime_get_ns()` at the event (CLOCK_MONOTONIC); see
    /// `node_platform::clock` for the wall-clock conversion.
    pub ktime_ns: u64,
}

const _: () =
    assert!(core::mem::size_of::<NetdevTxqueueTimeoutEvent>() == NETDEV_TXQUEUE_TIMEOUT_EVENT_SIZE);
const _: () = assert!(
    core::mem::align_of::<NetdevTxqueueTimeoutEvent>() == NETDEV_TXQUEUE_TIMEOUT_EVENT_ALIGN
);
const _: () = assert!(
    offset_of!(NetdevTxqueueTimeoutEvent, queue_index) == NETDEV_TXQUEUE_TIMEOUT_EVENT_QUEUE_INDEX
);
const _: () =
    assert!(offset_of!(NetdevTxqueueTimeoutEvent, name) == NETDEV_TXQUEUE_TIMEOUT_EVENT_NAME);
const _: () =
    assert!(offset_of!(NetdevTxqueueTimeoutEvent, driver) == NETDEV_TXQUEUE_TIMEOUT_EVENT_DRIVER);
const _: () = assert!(
    offset_of!(NetdevTxqueueTimeoutEvent, ktime_ns) == NETDEV_TXQUEUE_TIMEOUT_EVENT_KTIME_NS
);

/// Self-monitoring counters for the txqueue-timeout probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NetdevTxqueueTimeoutProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// Bonding LACP notification record as produced by
/// `bpf/netdev_bonding_lacp.bpf.c` (`struct netdev_bonding_lacp_event`).
/// Notification-only: the payload is the event's kernel time; user space
/// enriches from `/proc/net/bonding`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetdevBondingLacpEvent {
    /// `bpf_ktime_get_ns()` at the event (CLOCK_MONOTONIC); see
    /// `node_platform::clock` for the wall-clock conversion.
    pub ktime_ns: u64,
}

const _: () =
    assert!(core::mem::size_of::<NetdevBondingLacpEvent>() == NETDEV_BONDING_LACP_EVENT_SIZE);
const _: () =
    assert!(core::mem::align_of::<NetdevBondingLacpEvent>() == NETDEV_BONDING_LACP_EVENT_ALIGN);
const _: () =
    assert!(offset_of!(NetdevBondingLacpEvent, ktime_ns) == NETDEV_BONDING_LACP_EVENT_KTIME_NS);

impl NetdevBondingLacpEvent {
    /// Wire size of the record.
    pub const SIZE: usize = NETDEV_BONDING_LACP_EVENT_SIZE;

    /// Decode one perf-buffer sample (see `OomEvent::from_le_bytes` for
    /// the kernel padding rule).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() < Self::SIZE || bytes.len() >= Self::SIZE + 8 {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        Ok(Self {
            ktime_ns: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        })
    }
}

/// Self-monitoring counters for the bonding LACP probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NetdevBondingLacpProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// Hung-task event as produced by `bpf/hungtask.bpf.c`
/// (`struct hungtask_event`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HungtaskEvent {
    pub pid: i32,
    pub comm: [u8; TASK_COMM_LEN],
    /// `bpf_ktime_get_ns()` at the event (CLOCK_MONOTONIC); see
    /// `node_platform::clock` for the wall-clock conversion.
    pub ktime_ns: u64,
    /// `sysctl_hung_task_timeout_secs` at the event; -1 when unresolved.
    pub timeout_secs: i64,
}

const _: () = assert!(core::mem::size_of::<HungtaskEvent>() == HUNGTASK_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<HungtaskEvent>() == HUNGTASK_EVENT_ALIGN);
const _: () = assert!(offset_of!(HungtaskEvent, pid) == HUNGTASK_EVENT_PID);
const _: () = assert!(offset_of!(HungtaskEvent, comm) == HUNGTASK_EVENT_COMM);
const _: () = assert!(offset_of!(HungtaskEvent, ktime_ns) == HUNGTASK_EVENT_KTIME_NS);
const _: () = assert!(offset_of!(HungtaskEvent, timeout_secs) == HUNGTASK_EVENT_TIMEOUT_SECS);

/// Soft-lockup event as produced by `bpf/softlockup.bpf.c`
/// (`struct softlockup_event`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftlockupEvent {
    pub cpu: u32,
    pub pid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    /// `bpf_ktime_get_ns()` at the event (CLOCK_MONOTONIC); see
    /// `node_platform::clock` for the wall-clock conversion.
    pub ktime_ns: u64,
}

const _: () = assert!(core::mem::size_of::<SoftlockupEvent>() == SOFTLOCKUP_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<SoftlockupEvent>() == SOFTLOCKUP_EVENT_ALIGN);
const _: () = assert!(offset_of!(SoftlockupEvent, cpu) == SOFTLOCKUP_EVENT_CPU);
const _: () = assert!(offset_of!(SoftlockupEvent, pid) == SOFTLOCKUP_EVENT_PID);
const _: () = assert!(offset_of!(SoftlockupEvent, comm) == SOFTLOCKUP_EVENT_COMM);
const _: () = assert!(offset_of!(SoftlockupEvent, ktime_ns) == SOFTLOCKUP_EVENT_KTIME_NS);

/// Decode helper shared by the perf-event records with a fixed-size comm
/// field: accepts the kernel's 8-byte-alignment padding window.
fn decode_with_padding<T>(
    bytes: &[u8],
    size: usize,
    build: impl Fn(&[u8]) -> T,
) -> Result<T, AbiError> {
    if bytes.len() < size || bytes.len() >= size + 8 {
        return Err(AbiError::BadSampleLength {
            expected: size,
            got: bytes.len(),
        });
    }
    Ok(build(&bytes[..size]))
}

impl HungtaskEvent {
    /// Wire size of the record.
    pub const SIZE: usize = HUNGTASK_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| Self {
            pid: i32::from_le_bytes(b[0..4].try_into().unwrap()),
            comm: b[4..20].try_into().unwrap(),
            ktime_ns: u64::from_le_bytes(b[HUNGTASK_EVENT_KTIME_NS..][..8].try_into().unwrap()),
            timeout_secs: i64::from_le_bytes(
                b[HUNGTASK_EVENT_TIMEOUT_SECS..][..8].try_into().unwrap(),
            ),
        })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[..4].copy_from_slice(&self.pid.to_le_bytes());
        out[4..20].copy_from_slice(&self.comm);
        out[HUNGTASK_EVENT_KTIME_NS..][..8].copy_from_slice(&self.ktime_ns.to_le_bytes());
        out[HUNGTASK_EVENT_TIMEOUT_SECS..][..8].copy_from_slice(&self.timeout_secs.to_le_bytes());
        out
    }

    /// Task comm as a string.
    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }
}

impl SoftlockupEvent {
    /// Wire size of the record.
    pub const SIZE: usize = SOFTLOCKUP_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| Self {
            cpu: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            pid: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            comm: b[8..24].try_into().unwrap(),
            ktime_ns: u64::from_le_bytes(b[SOFTLOCKUP_EVENT_KTIME_NS..][..8].try_into().unwrap()),
        })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[..4].copy_from_slice(&self.cpu.to_le_bytes());
        out[4..8].copy_from_slice(&self.pid.to_le_bytes());
        out[8..24].copy_from_slice(&self.comm);
        out[SOFTLOCKUP_EVENT_KTIME_NS..][..8].copy_from_slice(&self.ktime_ns.to_le_bytes());
        out
    }

    /// Task comm as a string.
    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }
}

/// Raw tracepoint payload size carried by a `ras_event`.
pub const RAS_EVENT_INFO_SIZE: usize = 512;

/// RAS hardware-error event as produced by `bpf/ras.bpf.c`
/// (`struct ras_event`): a union tag plus the raw tracepoint payload;
/// per-type decoding is the userspace decoder's job.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasEvent {
    /// HW_ERR_* union tag (see `RasHwErrType`).
    pub type_: u32,
    pub pad0: u32,
    pub timestamp: u64,
    pub info: [u8; RAS_EVENT_INFO_SIZE],
}

const _: () = assert!(core::mem::size_of::<RasEvent>() == RAS_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<RasEvent>() == RAS_EVENT_ALIGN);
const _: () = assert!(offset_of!(RasEvent, type_) == RAS_EVENT_TYPE);
const _: () = assert!(offset_of!(RasEvent, pad0) == RAS_EVENT_PAD0);
const _: () = assert!(offset_of!(RasEvent, timestamp) == RAS_EVENT_TIMESTAMP);
const _: () = assert!(offset_of!(RasEvent, info) == RAS_EVENT_INFO);

impl RasEvent {
    /// Wire size of the record.
    pub const SIZE: usize = RAS_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| Self {
            type_: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            pad0: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            timestamp: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            info: b[16..Self::SIZE].try_into().unwrap(),
        })
    }
}

/// MCE-threshold interrupt info stored in a `HW_ERR_THR` event payload.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasThrInfo {
    pub vector: u32,
    pub cpu: u32,
}

/// Softirq-off stall report as produced by `bpf/softirq_tracing.bpf.c`
/// (`struct softirq_tracing_event`): the stall duration plus a captured
/// kernel stack (raw addresses; symbolized in userspace).
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftirqTracingEvent {
    /// Kernel stack, innermost frame first (bpf_get_stack order).
    pub stack: [u64; 127],
    /// Bytes of `stack` filled by bpf_get_stack; <= 0 when unavailable.
    pub stack_size: i64,
    /// Kernel clock at the reporting tick.
    pub now: u64,
    /// Gap since the previous tick (the stall duration).
    pub stall_time: u64,
    pub comm: [u8; TASK_COMM_LEN],
    pub pid: u32,
    pub cpu: u32,
}

const _: () = assert!(core::mem::size_of::<SoftirqTracingEvent>() == SOFTIRQ_TRACING_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<SoftirqTracingEvent>() == SOFTIRQ_TRACING_EVENT_ALIGN);
const _: () = assert!(offset_of!(SoftirqTracingEvent, stack) == SOFTIRQ_TRACING_EVENT_STACK);
const _: () =
    assert!(offset_of!(SoftirqTracingEvent, stack_size) == SOFTIRQ_TRACING_EVENT_STACK_SIZE);
const _: () = assert!(offset_of!(SoftirqTracingEvent, now) == SOFTIRQ_TRACING_EVENT_NOW);
const _: () =
    assert!(offset_of!(SoftirqTracingEvent, stall_time) == SOFTIRQ_TRACING_EVENT_STALL_TIME);
const _: () = assert!(offset_of!(SoftirqTracingEvent, comm) == SOFTIRQ_TRACING_EVENT_COMM);
const _: () = assert!(offset_of!(SoftirqTracingEvent, pid) == SOFTIRQ_TRACING_EVENT_PID);
const _: () = assert!(offset_of!(SoftirqTracingEvent, cpu) == SOFTIRQ_TRACING_EVENT_CPU);

impl SoftirqTracingEvent {
    /// Wire size of the record.
    pub const SIZE: usize = SOFTIRQ_TRACING_EVENT_SIZE;

    /// Decode one perf-buffer sample. The record is 8-byte aligned and a
    /// whole multiple of 8, so the kernel adds no padding — but keep the
    /// shared window rule for uniformity.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() < Self::SIZE || bytes.len() >= Self::SIZE + 8 {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let b = &bytes[..Self::SIZE];
        let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
        let mut stack = [0u64; 127];
        for (i, slot) in stack.iter_mut().enumerate() {
            *slot = u64_at(i * 8);
        }
        let mut comm = [0u8; TASK_COMM_LEN];
        comm.copy_from_slice(&b[1040..1056]);
        Ok(Self {
            stack,
            stack_size: u64_at(1016) as i64,
            now: u64_at(1024),
            stall_time: u64_at(1032),
            comm,
            pid: u32::from_le_bytes(b[1056..1060].try_into().unwrap()),
            cpu: u32::from_le_bytes(b[1060..1064].try_into().unwrap()),
        })
    }

    /// Task comm as a string.
    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }

    /// The filled portion of the stack (raw addresses).
    pub fn stack_frames(&self) -> &[u64] {
        let n = (self.stack_size.max(0) as usize / 8).min(127);
        &self.stack[..n]
    }
}

/// Drop-source union tag (`enum dropwatch_drop_source` in the C ABI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropwatchDropSource {
    Unknown,
    Software,
    Hardware,
}

impl DropwatchDropSource {
    pub fn from_tag(tag: u32) -> Self {
        match tag {
            1 => DropwatchDropSource::Software,
            2 => DropwatchDropSource::Hardware,
            _ => DropwatchDropSource::Unknown,
        }
    }

    /// Event body value (`drop_source` json tag).
    pub fn as_str(self) -> &'static str {
        match self {
            DropwatchDropSource::Software => "software",
            DropwatchDropSource::Hardware => "hardware",
            DropwatchDropSource::Unknown => "unknown",
        }
    }
}

/// Dropwatch packet metadata as produced by `bpf/dropwatch.bpf.c`
/// (`struct dropwatch_packet_meta`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropwatchPacketMeta {
    pub ktime_ns: u64,
    pub tgid_pid: u64,
    pub netns_cookie: u64,
    pub skb_addr: u64,
    pub drop_location: u64,
    pub memcg_css_addr: u64,
    pub ifindex: u32,
    pub dev_flags: u32,
    pub queue_mapping: u32,
    pub drop_reason: u32,
    pub netns_inum: u32,
    pub drop_source: u32,
    pub dev_name: [u8; 16],
    pub comm: [u8; TASK_COMM_LEN],
    pub trap_name: [u8; 64],
    pub trap_group_name: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<DropwatchPacketMeta>() == DROPWATCH_PACKET_META_SIZE);
const _: () = assert!(core::mem::align_of::<DropwatchPacketMeta>() == DROPWATCH_PACKET_META_ALIGN);
const _: () = assert!(offset_of!(DropwatchPacketMeta, ktime_ns) == DROPWATCH_PACKET_META_KTIME_NS);
const _: () = assert!(offset_of!(DropwatchPacketMeta, tgid_pid) == DROPWATCH_PACKET_META_TGID_PID);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, netns_cookie) == DROPWATCH_PACKET_META_NETNS_COOKIE);
const _: () = assert!(offset_of!(DropwatchPacketMeta, skb_addr) == DROPWATCH_PACKET_META_SKB_ADDR);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, drop_location) == DROPWATCH_PACKET_META_DROP_LOCATION);
const _: () = assert!(
    offset_of!(DropwatchPacketMeta, memcg_css_addr) == DROPWATCH_PACKET_META_MEMCG_CSS_ADDR
);
const _: () = assert!(offset_of!(DropwatchPacketMeta, ifindex) == DROPWATCH_PACKET_META_IFINDEX);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, dev_flags) == DROPWATCH_PACKET_META_DEV_FLAGS);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, queue_mapping) == DROPWATCH_PACKET_META_QUEUE_MAPPING);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, drop_reason) == DROPWATCH_PACKET_META_DROP_REASON);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, netns_inum) == DROPWATCH_PACKET_META_NETNS_INUM);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, drop_source) == DROPWATCH_PACKET_META_DROP_SOURCE);
const _: () = assert!(offset_of!(DropwatchPacketMeta, dev_name) == DROPWATCH_PACKET_META_DEV_NAME);
const _: () = assert!(offset_of!(DropwatchPacketMeta, comm) == DROPWATCH_PACKET_META_COMM);
const _: () =
    assert!(offset_of!(DropwatchPacketMeta, trap_name) == DROPWATCH_PACKET_META_TRAP_NAME);
const _: () = assert!(
    offset_of!(DropwatchPacketMeta, trap_group_name) == DROPWATCH_PACKET_META_TRAP_GROUP_NAME
);

/// Raw packet bytes captured by `bpf/dropwatch.bpf.c`
/// (`struct dropwatch_packet_raw`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropwatchPacketRaw {
    pub eth_proto: u16,
    pub raw_len: u16,
    pub has_eth_hdr: u16,
    pub pad: u16,
    pub pkt_len: u32,
    pub sk_state: u32,
    pub raw: [u8; 120],
}

const _: () = assert!(core::mem::size_of::<DropwatchPacketRaw>() == DROPWATCH_PACKET_RAW_SIZE);
const _: () = assert!(core::mem::align_of::<DropwatchPacketRaw>() == DROPWATCH_PACKET_RAW_ALIGN);
const _: () = assert!(offset_of!(DropwatchPacketRaw, eth_proto) == DROPWATCH_PACKET_RAW_ETH_PROTO);
const _: () = assert!(offset_of!(DropwatchPacketRaw, raw_len) == DROPWATCH_PACKET_RAW_RAW_LEN);
const _: () =
    assert!(offset_of!(DropwatchPacketRaw, has_eth_hdr) == DROPWATCH_PACKET_RAW_HAS_ETH_HDR);
const _: () = assert!(offset_of!(DropwatchPacketRaw, pad) == DROPWATCH_PACKET_RAW_PAD);
const _: () = assert!(offset_of!(DropwatchPacketRaw, pkt_len) == DROPWATCH_PACKET_RAW_PKT_LEN);
const _: () = assert!(offset_of!(DropwatchPacketRaw, sk_state) == DROPWATCH_PACKET_RAW_SK_STATE);
const _: () = assert!(offset_of!(DropwatchPacketRaw, raw) == DROPWATCH_PACKET_RAW_RAW);

/// Full dropwatch event as produced by `bpf/dropwatch.bpf.c`
/// (`struct dropwatch_packet_event`): metadata, captured packet bytes and
/// the kernel stack.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropwatchPacketEvent {
    pub meta: DropwatchPacketMeta,
    pub pkt_hdr: DropwatchPacketRaw,
    pub stack_size: u64,
    pub stack: [u64; 127],
}

const _: () = assert!(core::mem::size_of::<DropwatchPacketEvent>() == DROPWATCH_PACKET_EVENT_SIZE);
const _: () =
    assert!(core::mem::align_of::<DropwatchPacketEvent>() == DROPWATCH_PACKET_EVENT_ALIGN);
const _: () = assert!(offset_of!(DropwatchPacketEvent, meta) == DROPWATCH_PACKET_EVENT_META);
const _: () = assert!(offset_of!(DropwatchPacketEvent, pkt_hdr) == DROPWATCH_PACKET_EVENT_PKT_HDR);
const _: () =
    assert!(offset_of!(DropwatchPacketEvent, stack_size) == DROPWATCH_PACKET_EVENT_STACK_SIZE);
const _: () = assert!(offset_of!(DropwatchPacketEvent, stack) == DROPWATCH_PACKET_EVENT_STACK);

impl DropwatchPacketEvent {
    /// Wire size of the record.
    pub const SIZE: usize = DROPWATCH_PACKET_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| {
            let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
            let u32_at = |off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
            let u16_at = |off: usize| u16::from_le_bytes(b[off..off + 2].try_into().unwrap());
            let mut meta = DropwatchPacketMeta {
                ktime_ns: u64_at(DROPWATCH_PACKET_META_KTIME_NS),
                tgid_pid: u64_at(DROPWATCH_PACKET_META_TGID_PID),
                netns_cookie: u64_at(DROPWATCH_PACKET_META_NETNS_COOKIE),
                skb_addr: u64_at(DROPWATCH_PACKET_META_SKB_ADDR),
                drop_location: u64_at(DROPWATCH_PACKET_META_DROP_LOCATION),
                memcg_css_addr: u64_at(DROPWATCH_PACKET_META_MEMCG_CSS_ADDR),
                ifindex: u32_at(DROPWATCH_PACKET_META_IFINDEX),
                dev_flags: u32_at(DROPWATCH_PACKET_META_DEV_FLAGS),
                queue_mapping: u32_at(DROPWATCH_PACKET_META_QUEUE_MAPPING),
                drop_reason: u32_at(DROPWATCH_PACKET_META_DROP_REASON),
                netns_inum: u32_at(DROPWATCH_PACKET_META_NETNS_INUM),
                drop_source: u32_at(DROPWATCH_PACKET_META_DROP_SOURCE),
                dev_name: [0u8; 16],
                comm: [0u8; TASK_COMM_LEN],
                trap_name: [0u8; 64],
                trap_group_name: [0u8; 64],
            };
            meta.dev_name
                .copy_from_slice(&b[DROPWATCH_PACKET_META_DEV_NAME..][..16]);
            meta.comm
                .copy_from_slice(&b[DROPWATCH_PACKET_META_COMM..][..TASK_COMM_LEN]);
            meta.trap_name
                .copy_from_slice(&b[DROPWATCH_PACKET_META_TRAP_NAME..][..64]);
            meta.trap_group_name
                .copy_from_slice(&b[DROPWATCH_PACKET_META_TRAP_GROUP_NAME..][..64]);

            let pkt_hdr = DropwatchPacketRaw {
                eth_proto: u16_at(DROPWATCH_PACKET_EVENT_PKT_HDR + DROPWATCH_PACKET_RAW_ETH_PROTO),
                raw_len: u16_at(DROPWATCH_PACKET_EVENT_PKT_HDR + DROPWATCH_PACKET_RAW_RAW_LEN),
                has_eth_hdr: u16_at(
                    DROPWATCH_PACKET_EVENT_PKT_HDR + DROPWATCH_PACKET_RAW_HAS_ETH_HDR,
                ),
                pad: u16_at(DROPWATCH_PACKET_EVENT_PKT_HDR + DROPWATCH_PACKET_RAW_PAD),
                pkt_len: u32_at(DROPWATCH_PACKET_EVENT_PKT_HDR + DROPWATCH_PACKET_RAW_PKT_LEN),
                sk_state: u32_at(DROPWATCH_PACKET_EVENT_PKT_HDR + DROPWATCH_PACKET_RAW_SK_STATE),
                raw: b[DROPWATCH_PACKET_EVENT_PKT_HDR + DROPWATCH_PACKET_RAW_RAW..][..120]
                    .try_into()
                    .unwrap(),
            };

            let mut stack = [0u64; 127];
            for (i, slot) in stack.iter_mut().enumerate() {
                *slot = u64_at(DROPWATCH_PACKET_EVENT_STACK + i * 8);
            }

            Self {
                meta,
                pkt_hdr,
                stack_size: u64_at(DROPWATCH_PACKET_EVENT_STACK_SIZE),
                stack,
            }
        })
    }

    /// The filled portion of the stack (raw addresses).
    pub fn stack_frames(&self) -> &[u64] {
        let n = (self.stack_size as usize / 8).min(127);
        &self.stack[..n]
    }
}

/// Retransmit event type (`enum tcp_retransmit_event_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpRetransmitEventType {
    Skb,
    Synack,
    Tlp,
}

impl TcpRetransmitEventType {
    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(TcpRetransmitEventType::Skb),
            2 => Some(TcpRetransmitEventType::Synack),
            3 => Some(TcpRetransmitEventType::Tlp),
            _ => None,
        }
    }

    /// `event_type` body value.
    pub fn as_str(self) -> &'static str {
        match self {
            TcpRetransmitEventType::Skb => "tcp_retransmit_skb",
            TcpRetransmitEventType::Synack => "tcp_retransmit_synack",
            TcpRetransmitEventType::Tlp => "tcp_send_loss_probe",
        }
    }
}

/// TCP retransmit event as produced by `bpf/tcp_retransmit.bpf.c`
/// (`struct tcp_retransmit_event`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRetransmitEvent {
    pub ktime_ns: u64,
    pub tgid_pid: u64,
    pub memcg_css_addr: u64,
    pub skb_addr: u64,
    pub netns_cookie: u64,
    pub netns_inum: u32,
    pub state: u32,
    pub reord_seen: u32,
    pub dsack_dups: u32,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub tcp_end_seq: u32,
    pub sport: u16,
    pub dport: u16,
    pub family: u16,
    pub ca_state: u8,
    pub icsk_retransmits: u8,
    pub event_type: u8,
    pub icsk_pending: u8,
    pub tcp_flags: u8,
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub comm: [u8; TASK_COMM_LEN],
    pub _pad: u8,
}

const _: () = assert!(core::mem::size_of::<TcpRetransmitEvent>() == TCP_RETRANSMIT_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<TcpRetransmitEvent>() == TCP_RETRANSMIT_EVENT_ALIGN);
const _: () = assert!(offset_of!(TcpRetransmitEvent, ktime_ns) == TCP_RETRANSMIT_EVENT_KTIME_NS);
const _: () = assert!(offset_of!(TcpRetransmitEvent, tgid_pid) == TCP_RETRANSMIT_EVENT_TGID_PID);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, memcg_css_addr) == TCP_RETRANSMIT_EVENT_MEMCG_CSS_ADDR);
const _: () = assert!(offset_of!(TcpRetransmitEvent, skb_addr) == TCP_RETRANSMIT_EVENT_SKB_ADDR);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, netns_cookie) == TCP_RETRANSMIT_EVENT_NETNS_COOKIE);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, netns_inum) == TCP_RETRANSMIT_EVENT_NETNS_INUM);
const _: () = assert!(offset_of!(TcpRetransmitEvent, state) == TCP_RETRANSMIT_EVENT_STATE);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, reord_seen) == TCP_RETRANSMIT_EVENT_REORD_SEEN);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, dsack_dups) == TCP_RETRANSMIT_EVENT_DSACK_DUPS);
const _: () = assert!(offset_of!(TcpRetransmitEvent, tcp_seq) == TCP_RETRANSMIT_EVENT_TCP_SEQ);
const _: () = assert!(offset_of!(TcpRetransmitEvent, tcp_ack) == TCP_RETRANSMIT_EVENT_TCP_ACK);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, tcp_end_seq) == TCP_RETRANSMIT_EVENT_TCP_END_SEQ);
const _: () = assert!(offset_of!(TcpRetransmitEvent, sport) == TCP_RETRANSMIT_EVENT_SPORT);
const _: () = assert!(offset_of!(TcpRetransmitEvent, dport) == TCP_RETRANSMIT_EVENT_DPORT);
const _: () = assert!(offset_of!(TcpRetransmitEvent, family) == TCP_RETRANSMIT_EVENT_FAMILY);
const _: () = assert!(offset_of!(TcpRetransmitEvent, ca_state) == TCP_RETRANSMIT_EVENT_CA_STATE);
const _: () = assert!(
    offset_of!(TcpRetransmitEvent, icsk_retransmits) == TCP_RETRANSMIT_EVENT_ICSK_RETRANSMITS
);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, event_type) == TCP_RETRANSMIT_EVENT_EVENT_TYPE);
const _: () =
    assert!(offset_of!(TcpRetransmitEvent, icsk_pending) == TCP_RETRANSMIT_EVENT_ICSK_PENDING);
const _: () = assert!(offset_of!(TcpRetransmitEvent, tcp_flags) == TCP_RETRANSMIT_EVENT_TCP_FLAGS);
const _: () = assert!(offset_of!(TcpRetransmitEvent, saddr) == TCP_RETRANSMIT_EVENT_SADDR);
const _: () = assert!(offset_of!(TcpRetransmitEvent, daddr) == TCP_RETRANSMIT_EVENT_DADDR);
const _: () = assert!(offset_of!(TcpRetransmitEvent, comm) == TCP_RETRANSMIT_EVENT_COMM);
const _: () = assert!(offset_of!(TcpRetransmitEvent, _pad) == TCP_RETRANSMIT_EVENT__PAD);

impl TcpRetransmitEvent {
    /// Wire size of the record.
    pub const SIZE: usize = TCP_RETRANSMIT_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| {
            let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
            let u32_at = |off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
            let u16_at = |off: usize| u16::from_le_bytes(b[off..off + 2].try_into().unwrap());
            let u8_at = |off: usize| b[off];
            let arr16 = |off: usize| -> [u8; 16] { b[off..off + 16].try_into().unwrap() };
            let mut comm = [0u8; TASK_COMM_LEN];
            comm.copy_from_slice(&b[TCP_RETRANSMIT_EVENT_COMM..][..TASK_COMM_LEN]);
            Self {
                ktime_ns: u64_at(TCP_RETRANSMIT_EVENT_KTIME_NS),
                tgid_pid: u64_at(TCP_RETRANSMIT_EVENT_TGID_PID),
                memcg_css_addr: u64_at(TCP_RETRANSMIT_EVENT_MEMCG_CSS_ADDR),
                skb_addr: u64_at(TCP_RETRANSMIT_EVENT_SKB_ADDR),
                netns_cookie: u64_at(TCP_RETRANSMIT_EVENT_NETNS_COOKIE),
                netns_inum: u32_at(TCP_RETRANSMIT_EVENT_NETNS_INUM),
                state: u32_at(TCP_RETRANSMIT_EVENT_STATE),
                reord_seen: u32_at(TCP_RETRANSMIT_EVENT_REORD_SEEN),
                dsack_dups: u32_at(TCP_RETRANSMIT_EVENT_DSACK_DUPS),
                tcp_seq: u32_at(TCP_RETRANSMIT_EVENT_TCP_SEQ),
                tcp_ack: u32_at(TCP_RETRANSMIT_EVENT_TCP_ACK),
                tcp_end_seq: u32_at(TCP_RETRANSMIT_EVENT_TCP_END_SEQ),
                sport: u16_at(TCP_RETRANSMIT_EVENT_SPORT),
                dport: u16_at(TCP_RETRANSMIT_EVENT_DPORT),
                family: u16_at(TCP_RETRANSMIT_EVENT_FAMILY),
                ca_state: u8_at(TCP_RETRANSMIT_EVENT_CA_STATE),
                icsk_retransmits: u8_at(TCP_RETRANSMIT_EVENT_ICSK_RETRANSMITS),
                event_type: u8_at(TCP_RETRANSMIT_EVENT_EVENT_TYPE),
                icsk_pending: u8_at(TCP_RETRANSMIT_EVENT_ICSK_PENDING),
                tcp_flags: u8_at(TCP_RETRANSMIT_EVENT_TCP_FLAGS),
                saddr: arr16(TCP_RETRANSMIT_EVENT_SADDR),
                daddr: arr16(TCP_RETRANSMIT_EVENT_DADDR),
                comm,
                _pad: u8_at(TCP_RETRANSMIT_EVENT__PAD),
            }
        })
    }

    /// Task comm as a string.
    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }

    /// IPv4 source address dotted-quad when the family is AF_INET.
    pub fn saddr_v4(&self) -> Option<std::net::Ipv4Addr> {
        if self.family == 2 {
            let octets: [u8; 4] = self.saddr[..4].try_into().ok()?;
            return Some(std::net::Ipv4Addr::from(octets));
        }
        None
    }

    /// IPv4 destination address dotted-quad when the family is AF_INET.
    pub fn daddr_v4(&self) -> Option<std::net::Ipv4Addr> {
        if self.family == 2 {
            let octets: [u8; 4] = self.daddr[..4].try_into().ok()?;
            return Some(std::net::Ipv4Addr::from(octets));
        }
        None
    }

    /// IPv6 source address when the family is AF_INET6.
    pub fn saddr_v6(&self) -> Option<std::net::Ipv6Addr> {
        if self.family == 10 {
            return Some(std::net::Ipv6Addr::from(self.saddr));
        }
        None
    }

    /// IPv6 destination address when the family is AF_INET6.
    pub fn daddr_v6(&self) -> Option<std::net::Ipv6Addr> {
        if self.family == 10 {
            return Some(std::net::Ipv6Addr::from(self.daddr));
        }
        None
    }
}

/// RX latency stage (`enum rx_lat_stage` in the BPF program).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxLatStage {
    /// driver -> netif receive (netif_receive_skb).
    Netif,
    /// driver -> TCP (tcp_v4_rcv).
    Tcpv4,
    /// driver -> userspace copy (skb_copy_datagram_iovec).
    Usercopy,
}

impl RxLatStage {
    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(RxLatStage::Netif),
            1 => Some(RxLatStage::Tcpv4),
            2 => Some(RxLatStage::Usercopy),
            _ => None,
        }
    }

    /// `lat_stage` body value.
    pub fn as_str(self) -> &'static str {
        match self {
            RxLatStage::Netif => "RX_STAGE_NETIF",
            RxLatStage::Tcpv4 => "RX_STAGE_TCPV4",
            RxLatStage::Usercopy => "RX_STAGE_USERCOPY",
        }
    }
}

/// Per-stage RX latency event as produced by `bpf/net_rx_latency.bpf.c`
/// (`struct net_rx_latency_event`). IPv4/TCP only; addresses/ports are
/// network byte order like the wire.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetRxLatencyEvent {
    pub comm: [u8; TASK_COMM_LEN],
    pub latency: u64,
    pub tgid_pid: u64,
    pub pkt_len: u64,
    pub tcp_sport: u16,
    pub tcp_dport: u16,
    pub tcp_saddr: u32,
    pub tcp_daddr: u32,
    pub tcp_seq: u32,
    pub tcp_ack_seq: u32,
    pub tcp_state: u8,
    pub lat_stage: u8,
    pub pad: [u8; 2],
    pub netdev_name: [u8; 16],
    pub netns_inum: u32,
    pub netns_cookie: u64,
    /// `bpf_ktime_get_ns()` at the event (CLOCK_MONOTONIC); see
    /// `node_platform::clock` for the wall-clock conversion.
    pub ktime_ns: u64,
}

const _: () = assert!(core::mem::size_of::<NetRxLatencyEvent>() == NET_RX_LATENCY_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<NetRxLatencyEvent>() == NET_RX_LATENCY_EVENT_ALIGN);
const _: () = assert!(offset_of!(NetRxLatencyEvent, comm) == NET_RX_LATENCY_EVENT_COMM);
const _: () = assert!(offset_of!(NetRxLatencyEvent, latency) == NET_RX_LATENCY_EVENT_LATENCY);
const _: () = assert!(offset_of!(NetRxLatencyEvent, tgid_pid) == NET_RX_LATENCY_EVENT_TGID_PID);
const _: () = assert!(offset_of!(NetRxLatencyEvent, pkt_len) == NET_RX_LATENCY_EVENT_PKT_LEN);
const _: () = assert!(offset_of!(NetRxLatencyEvent, tcp_sport) == NET_RX_LATENCY_EVENT_TCP_SPORT);
const _: () = assert!(offset_of!(NetRxLatencyEvent, tcp_dport) == NET_RX_LATENCY_EVENT_TCP_DPORT);
const _: () = assert!(offset_of!(NetRxLatencyEvent, tcp_saddr) == NET_RX_LATENCY_EVENT_TCP_SADDR);
const _: () = assert!(offset_of!(NetRxLatencyEvent, tcp_daddr) == NET_RX_LATENCY_EVENT_TCP_DADDR);
const _: () = assert!(offset_of!(NetRxLatencyEvent, tcp_seq) == NET_RX_LATENCY_EVENT_TCP_SEQ);
const _: () =
    assert!(offset_of!(NetRxLatencyEvent, tcp_ack_seq) == NET_RX_LATENCY_EVENT_TCP_ACK_SEQ);
const _: () = assert!(offset_of!(NetRxLatencyEvent, tcp_state) == NET_RX_LATENCY_EVENT_TCP_STATE);
const _: () = assert!(offset_of!(NetRxLatencyEvent, lat_stage) == NET_RX_LATENCY_EVENT_LAT_STAGE);
const _: () = assert!(offset_of!(NetRxLatencyEvent, pad) == NET_RX_LATENCY_EVENT_PAD);
const _: () =
    assert!(offset_of!(NetRxLatencyEvent, netdev_name) == NET_RX_LATENCY_EVENT_NETDEV_NAME);
const _: () = assert!(offset_of!(NetRxLatencyEvent, netns_inum) == NET_RX_LATENCY_EVENT_NETNS_INUM);
const _: () =
    assert!(offset_of!(NetRxLatencyEvent, netns_cookie) == NET_RX_LATENCY_EVENT_NETNS_COOKIE);
const _: () = assert!(offset_of!(NetRxLatencyEvent, ktime_ns) == NET_RX_LATENCY_EVENT_KTIME_NS);

impl NetRxLatencyEvent {
    /// Wire size of the record.
    pub const SIZE: usize = NET_RX_LATENCY_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| {
            let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
            let u32_at = |off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
            let u16_at = |off: usize| u16::from_le_bytes(b[off..off + 2].try_into().unwrap());
            let mut comm = [0u8; TASK_COMM_LEN];
            comm.copy_from_slice(&b[NET_RX_LATENCY_EVENT_COMM..][..TASK_COMM_LEN]);
            let mut netdev_name = [0u8; 16];
            netdev_name.copy_from_slice(&b[NET_RX_LATENCY_EVENT_NETDEV_NAME..][..16]);
            Self {
                comm,
                latency: u64_at(NET_RX_LATENCY_EVENT_LATENCY),
                tgid_pid: u64_at(NET_RX_LATENCY_EVENT_TGID_PID),
                pkt_len: u64_at(NET_RX_LATENCY_EVENT_PKT_LEN),
                tcp_sport: u16_at(NET_RX_LATENCY_EVENT_TCP_SPORT),
                tcp_dport: u16_at(NET_RX_LATENCY_EVENT_TCP_DPORT),
                tcp_saddr: u32_at(NET_RX_LATENCY_EVENT_TCP_SADDR),
                tcp_daddr: u32_at(NET_RX_LATENCY_EVENT_TCP_DADDR),
                tcp_seq: u32_at(NET_RX_LATENCY_EVENT_TCP_SEQ),
                tcp_ack_seq: u32_at(NET_RX_LATENCY_EVENT_TCP_ACK_SEQ),
                tcp_state: b[NET_RX_LATENCY_EVENT_TCP_STATE],
                lat_stage: b[NET_RX_LATENCY_EVENT_LAT_STAGE],
                pad: b[NET_RX_LATENCY_EVENT_PAD..][..2].try_into().unwrap(),
                netdev_name,
                netns_inum: u32_at(NET_RX_LATENCY_EVENT_NETNS_INUM),
                netns_cookie: u64_at(NET_RX_LATENCY_EVENT_NETNS_COOKIE),
                ktime_ns: u64_at(NET_RX_LATENCY_EVENT_KTIME_NS),
            }
        })
    }

    /// Task comm as a string.
    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }

    /// Device name as a string.
    pub fn netdev_str(&self) -> Cow<'_, str> {
        let end = self
            .netdev_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.netdev_name.len());
        String::from_utf8_lossy(&self.netdev_name[..end])
    }
}

/// Self-monitoring counters for the net_rx_latency probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NetRxLatencyProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// Self-monitoring counters for the tcp_retransmit probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TcpRetransmitProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// Self-monitoring counters for the dropwatch probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DropwatchProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
    /// Reports suppressed by the BPF-side rate limit (cumulative).
    pub bpf_rate_limited: u64,
}

/// Self-monitoring counters for the softirq_tracing probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SoftirqTracingProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// Self-monitoring counters for the ras probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RasProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// Self-monitoring counters for the hungtask and softlockup probes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SchedProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// ABI decode error. A malformed perf-buffer sample (length below the locked
/// ABI, i.e. a kernel/user ABI version skew) is rejected here rather than
/// read as a partially valid record.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AbiError {
    #[error("sample length {got} does not match the {expected}-byte ABI record")]
    BadSampleLength { expected: usize, got: usize },
}

impl OomEvent {
    /// Wire size of the record (`sizeof(struct oom_event)`).
    pub const SIZE: usize = OOM_EVENT_SIZE;

    /// Decode one perf-buffer sample into a typed record.
    ///
    /// Explicit little-endian reads. The kernel pads perf raw samples to an
    /// 8-byte multiple *after* a 4-byte size word, so the callback length is
    /// `round_up(8, payload + 4) - 4` — for a 72-byte payload that is 76.
    /// Lengths in `[SIZE, SIZE + 8)` are therefore valid samples carrying
    /// up to 7 padding bytes; anything shorter is a real ABI skew.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() < Self::SIZE || bytes.len() >= Self::SIZE + 8 {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let bytes = &bytes[..Self::SIZE];
        let comm = |off: usize| {
            let mut arr = [0u8; TASK_COMM_LEN];
            arr.copy_from_slice(&bytes[off..off + TASK_COMM_LEN]);
            arr
        };
        let u32_at = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let u64_at = |off: usize| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        Ok(Self {
            trigger_comm: comm(offset_of!(OomEvent, trigger_comm)),
            victim_comm: comm(offset_of!(OomEvent, victim_comm)),
            trigger_pid: u32_at(offset_of!(OomEvent, trigger_pid)),
            victim_pid: u32_at(offset_of!(OomEvent, victim_pid)),
            trigger_memcg_css: u64_at(offset_of!(OomEvent, trigger_memcg_css)),
            victim_memcg_css: u64_at(offset_of!(OomEvent, victim_memcg_css)),
            mem_limit_pages: u64_at(offset_of!(OomEvent, mem_limit_pages)),
            mem_usage_pages: u64_at(offset_of!(OomEvent, mem_usage_pages)),
            occurrence_ns: u64_at(offset_of!(OomEvent, occurrence_ns)),
        })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[offset_of!(OomEvent, trigger_comm)..][..TASK_COMM_LEN]
            .copy_from_slice(&self.trigger_comm);
        out[offset_of!(OomEvent, victim_comm)..][..TASK_COMM_LEN]
            .copy_from_slice(&self.victim_comm);
        out[offset_of!(OomEvent, trigger_pid)..][..4]
            .copy_from_slice(&self.trigger_pid.to_le_bytes());
        out[offset_of!(OomEvent, victim_pid)..][..4]
            .copy_from_slice(&self.victim_pid.to_le_bytes());
        out[offset_of!(OomEvent, trigger_memcg_css)..][..8]
            .copy_from_slice(&self.trigger_memcg_css.to_le_bytes());
        out[offset_of!(OomEvent, victim_memcg_css)..][..8]
            .copy_from_slice(&self.victim_memcg_css.to_le_bytes());
        out[offset_of!(OomEvent, mem_limit_pages)..][..8]
            .copy_from_slice(&self.mem_limit_pages.to_le_bytes());
        out[offset_of!(OomEvent, mem_usage_pages)..][..8]
            .copy_from_slice(&self.mem_usage_pages.to_le_bytes());
        out[offset_of!(OomEvent, occurrence_ns)..][..8]
            .copy_from_slice(&self.occurrence_ns.to_le_bytes());
        out
    }

    /// Trigger process comm, truncated at the first NUL byte.
    pub fn trigger_comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.trigger_comm)
    }

    /// Victim process comm, truncated at the first NUL byte.
    pub fn victim_comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.victim_comm)
    }
}

impl SoftirqLat {
    /// Wire size of the map value (`sizeof(struct softirq_lat)`).
    pub const SIZE: usize = SOFTIRQ_LAT_SIZE;

    /// Decode one exact-size map value into a typed record.
    ///
    /// Unlike perf-buffer samples there is no kernel padding window: the
    /// per-cpu array value size is fixed by the map definition, so any length
    /// other than [`Self::SIZE`] is a real ABI skew.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let u64_at = |off: usize| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        let mut total_latency = [0u64; SOFTIRQ_ZONE_MAX];
        for (i, slot) in total_latency.iter_mut().enumerate() {
            *slot = u64_at(offset_of!(SoftirqLat, total_latency) + i * 8);
        }
        Ok(Self {
            enable: u64_at(offset_of!(SoftirqLat, enable)),
            timestamp: u64_at(offset_of!(SoftirqLat, timestamp)),
            total_latency,
        })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[offset_of!(SoftirqLat, enable)..][..8].copy_from_slice(&self.enable.to_le_bytes());
        out[offset_of!(SoftirqLat, timestamp)..][..8]
            .copy_from_slice(&self.timestamp.to_le_bytes());
        for (i, zone) in self.total_latency.iter().enumerate() {
            let off = offset_of!(SoftirqLat, total_latency) + i * 8;
            out[off..off + 8].copy_from_slice(&zone.to_le_bytes());
        }
        out
    }
}

impl RunqlatStat {
    /// Wire size of the map value (`sizeof(struct runqlat_stat)`).
    pub const SIZE: usize = RUNQLAT_STAT_SIZE;

    /// Decode one exact-size map value into a typed record.
    ///
    /// Unlike perf-buffer samples there is no kernel padding window: the
    /// per-cpu array value size is fixed by the map definition, so any length
    /// other than [`Self::SIZE`] is a real ABI skew.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let mut zones = [0u64; RUNQLAT_ZONE_MAX];
        for (i, slot) in zones.iter_mut().enumerate() {
            let off = offset_of!(RunqlatStat, zones) + i * 8;
            *slot = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        }
        Ok(Self { zones })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        for (i, zone) in self.zones.iter().enumerate() {
            let off = offset_of!(RunqlatStat, zones) + i * 8;
            out[off..off + 8].copy_from_slice(&zone.to_le_bytes());
        }
        out
    }
}

impl IolatencyDisk {
    /// Wire size of the map value (`sizeof(struct iolatency_disk)`).
    pub const SIZE: usize = IOLATENCY_DISK_SIZE;

    /// Decode one exact-size map value into a typed record.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let u32_at = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let zones_at = |off: usize| -> [u64; IOLATENCY_ZONE_MAX] {
            let mut zones = [0u64; IOLATENCY_ZONE_MAX];
            for (i, slot) in zones.iter_mut().enumerate() {
                *slot = u64::from_le_bytes(bytes[off + i * 8..off + i * 8 + 8].try_into().unwrap());
            }
            zones
        };
        Ok(Self {
            major: u32_at(offset_of!(IolatencyDisk, major)),
            minor: u32_at(offset_of!(IolatencyDisk, minor)),
            q2c_zones: zones_at(offset_of!(IolatencyDisk, q2c_zones)),
            d2c_zones: zones_at(offset_of!(IolatencyDisk, d2c_zones)),
        })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[offset_of!(IolatencyDisk, major)..][..4].copy_from_slice(&self.major.to_le_bytes());
        out[offset_of!(IolatencyDisk, minor)..][..4].copy_from_slice(&self.minor.to_le_bytes());
        for (i, zone) in self.q2c_zones.iter().enumerate() {
            let off = offset_of!(IolatencyDisk, q2c_zones) + i * 8;
            out[off..off + 8].copy_from_slice(&zone.to_le_bytes());
        }
        for (i, zone) in self.d2c_zones.iter().enumerate() {
            let off = offset_of!(IolatencyDisk, d2c_zones) + i * 8;
            out[off..off + 8].copy_from_slice(&zone.to_le_bytes());
        }
        out
    }
}

fn comm_str(bytes: &[u8; TASK_COMM_LEN]) -> Cow<'_, str> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
}

/// Memory compaction / direct-reclaim stall latencies (nanoseconds) produced
/// by `bpf/memory_free_compact.bpf.c` (`struct mm_free_compact_entry`).
///
/// Field order and types mirror `bpf/include/abi/memory_free_types.h` exactly.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmFreeCompactEntry {
    pub compaction_stat: u64,
    pub allocstall_stat: u64,
}

const _: () = assert!(core::mem::size_of::<MmFreeCompactEntry>() == MM_FREE_COMPACT_ENTRY_SIZE);
const _: () = assert!(core::mem::align_of::<MmFreeCompactEntry>() == MM_FREE_COMPACT_ENTRY_ALIGN);
const _: () = assert!(
    offset_of!(MmFreeCompactEntry, compaction_stat) == MM_FREE_COMPACT_ENTRY_COMPACTION_STAT
);
const _: () = assert!(
    offset_of!(MmFreeCompactEntry, allocstall_stat) == MM_FREE_COMPACT_ENTRY_ALLOCSTALL_STAT
);

impl MmFreeCompactEntry {
    /// Wire size of the map value (`sizeof(struct mm_free_compact_entry)`).
    pub const SIZE: usize = MM_FREE_COMPACT_ENTRY_SIZE;

    /// Decode one exact-size map value into a typed record.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let u64_at = |off: usize| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
        Ok(Self {
            compaction_stat: u64_at(offset_of!(MmFreeCompactEntry, compaction_stat)),
            allocstall_stat: u64_at(offset_of!(MmFreeCompactEntry, allocstall_stat)),
        })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[offset_of!(MmFreeCompactEntry, compaction_stat)..][..8]
            .copy_from_slice(&self.compaction_stat.to_le_bytes());
        out[offset_of!(MmFreeCompactEntry, allocstall_stat)..][..8]
            .copy_from_slice(&self.allocstall_stat.to_le_bytes());
        out
    }
}

/// Self-monitoring counters for the memory_free probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MmFreeCompactProbeStats {
    /// Map values whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

impl NetdevTxqueueTimeoutEvent {
    /// Wire size of the record.
    pub const SIZE: usize = NETDEV_TXQUEUE_TIMEOUT_EVENT_SIZE;

    /// Decode one perf-buffer sample. The kernel pads perf raw samples to
    /// an 8-byte multiple after the 4-byte size word
    /// (`round_up(8, 48 + 4) - 4 = 52`), so lengths in `[SIZE, SIZE + 8)`
    /// are valid (up to 4 padding bytes).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() < Self::SIZE || bytes.len() >= Self::SIZE + 8 {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        let bytes = &bytes[..Self::SIZE];
        let name = |off: usize| {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&bytes[off..off + 16]);
            arr
        };
        let queue_index = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        Ok(Self {
            queue_index,
            name: name(offset_of!(NetdevTxqueueTimeoutEvent, name)),
            driver: name(offset_of!(NetdevTxqueueTimeoutEvent, driver)),
            ktime_ns: u64::from_le_bytes(
                bytes[NETDEV_TXQUEUE_TIMEOUT_EVENT_KTIME_NS..][..8]
                    .try_into()
                    .unwrap(),
            ),
        })
    }

    /// Encode back to little-endian wire bytes (fixtures, tests).
    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[offset_of!(NetdevTxqueueTimeoutEvent, queue_index)..][..4]
            .copy_from_slice(&self.queue_index.to_le_bytes());
        out[offset_of!(NetdevTxqueueTimeoutEvent, name)..][..16].copy_from_slice(&self.name);
        out[offset_of!(NetdevTxqueueTimeoutEvent, driver)..][..16].copy_from_slice(&self.driver);
        out[NETDEV_TXQUEUE_TIMEOUT_EVENT_KTIME_NS..][..8]
            .copy_from_slice(&self.ktime_ns.to_le_bytes());
        out
    }

    /// Device name as a string (NUL-terminated field).
    pub fn name_str(&self) -> Cow<'_, str> {
        comm_str(&self.name)
    }

    /// Driver name as a string (NUL-terminated field).
    pub fn driver_str(&self) -> Cow<'_, str> {
        comm_str(&self.driver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OomEvent {
        OomEvent {
            trigger_comm: *b"sh\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            victim_comm: *b"oom-killer\x00\x00\x00\x00\x00\x00",
            trigger_pid: 42,
            victim_pid: 1337,
            trigger_memcg_css: 0x1122_3344_5566_7788,
            victim_memcg_css: 0x8877_6655_4433_2211,
            mem_limit_pages: 1024 * 1024,
            mem_usage_pages: 512 * 1024,
            occurrence_ns: 0x0102_0304_0506_0708,
        }
    }

    #[test]
    fn roundtrip_le_bytes() {
        let ev = sample();
        let bytes = ev.to_le_bytes();
        assert_eq!(bytes.len(), OomEvent::SIZE);
        assert_eq!(OomEvent::from_le_bytes(&bytes), Ok(ev));
    }

    #[test]
    fn bad_length_is_rejected() {
        assert_eq!(
            OomEvent::from_le_bytes(&[0u8; 79]),
            Err(AbiError::BadSampleLength {
                expected: 80,
                got: 79
            })
        );
        // SIZE + 8: beyond the kernel's 8-byte-alignment padding window.
        assert_eq!(
            OomEvent::from_le_bytes(&[0u8; 88]),
            Err(AbiError::BadSampleLength {
                expected: 80,
                got: 88
            })
        );
    }

    #[test]
    fn kernel_padding_window_is_accepted() {
        // The kernel pads perf raw samples to an 8-byte multiple after its
        // 4-byte size word: a 72-byte payload arrives as 76 bytes. Lengths in
        // [SIZE, SIZE + 8) decode the locked 72-byte prefix.
        let ev = sample();
        let mut bytes = ev.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0xaa; 4]);
        assert_eq!(OomEvent::from_le_bytes(&bytes), Ok(ev));
        // 73 (minimal padding) also decodes.
        let mut bytes73 = ev.to_le_bytes().to_vec();
        bytes73.push(0xaa);
        assert_eq!(OomEvent::from_le_bytes(&bytes73), Ok(ev));
    }

    #[test]
    fn wire_offsets_match_locked_layout() {
        let ev = sample();
        let bytes = ev.to_le_bytes();
        // Spot-check the byte positions of the first, middle and last fields
        // against the locked JSON offsets; the full set is covered at compile
        // time.
        assert_eq!(
            u32::from_le_bytes(
                bytes[OOM_EVENT_TRIGGER_PID..OOM_EVENT_TRIGGER_PID + 4]
                    .try_into()
                    .unwrap()
            ),
            42
        );
        assert_eq!(
            u64::from_le_bytes(
                bytes[OOM_EVENT_MEM_USAGE_PAGES..OOM_EVENT_MEM_USAGE_PAGES + 8]
                    .try_into()
                    .unwrap()
            ),
            512 * 1024
        );
        assert_eq!(
            u64::from_le_bytes(
                bytes[OOM_EVENT_OCCURRENCE_NS..OOM_EVENT_OCCURRENCE_NS + 8]
                    .try_into()
                    .unwrap()
            ),
            0x0102_0304_0506_0708
        );
    }

    #[test]
    fn comm_str_truncates_at_nul_and_is_lossy() {
        let ev = sample();
        assert_eq!(ev.trigger_comm_str(), "sh");
        assert_eq!(ev.victim_comm_str(), "oom-killer");
    }

    #[test]
    fn no_padding_between_comm_arrays() {
        // 16 + 16 = 32: trigger_pid must land at offset 32 (locked layout),
        // otherwise a padding byte silently changes the on-wire layout.
        assert_eq!(OOM_EVENT_TRIGGER_PID, 32);
    }

    fn softirq_sample() -> SoftirqLat {
        SoftirqLat {
            enable: 1,
            timestamp: 0x0102_0304_0506_0708,
            total_latency: [10, 20, 30, 40],
        }
    }

    #[test]
    fn softirq_lat_roundtrip_le_bytes() {
        let lat = softirq_sample();
        let bytes = lat.to_le_bytes();
        assert_eq!(bytes.len(), SoftirqLat::SIZE);
        assert_eq!(SoftirqLat::from_le_bytes(&bytes), Ok(lat));
    }

    #[test]
    fn softirq_lat_rejects_wrong_length() {
        assert_eq!(
            SoftirqLat::from_le_bytes(&[0u8; 47]),
            Err(AbiError::BadSampleLength {
                expected: 48,
                got: 47
            })
        );
        // A map value has no kernel padding window: 49 bytes is also rejected.
        assert_eq!(
            SoftirqLat::from_le_bytes(&[0u8; 49]),
            Err(AbiError::BadSampleLength {
                expected: 48,
                got: 49
            })
        );
    }

    #[test]
    fn softirq_lat_offsets_match_locked_layout() {
        let bytes = softirq_sample().to_le_bytes();
        assert_eq!(
            u64::from_le_bytes(
                bytes[SOFTIRQ_LAT_TIMESTAMP..SOFTIRQ_LAT_TIMESTAMP + 8]
                    .try_into()
                    .unwrap()
            ),
            0x0102_0304_0506_0708
        );
        // total_latency[3] is the last 8 bytes of the 48-byte record.
        assert_eq!(
            u64::from_le_bytes(
                bytes[SOFTIRQ_LAT_TOTAL_LATENCY + 3 * 8..SOFTIRQ_LAT_TOTAL_LATENCY + 4 * 8]
                    .try_into()
                    .unwrap()
            ),
            40
        );
        // enable at 0, timestamp at 8, total_latency at 16 (locked layout).
        assert_eq!(SOFTIRQ_LAT_ENABLE, 0);
        assert_eq!(SOFTIRQ_LAT_TIMESTAMP, 8);
        assert_eq!(SOFTIRQ_LAT_TOTAL_LATENCY, 16);
    }

    #[test]
    fn runqlat_stat_roundtrip_le_bytes() {
        let stat = RunqlatStat {
            zones: [10, 20, 30, 40],
        };
        let bytes = stat.to_le_bytes();
        assert_eq!(bytes.len(), RunqlatStat::SIZE);
        assert_eq!(RunqlatStat::from_le_bytes(&bytes), Ok(stat));
    }

    #[test]
    fn runqlat_stat_rejects_wrong_length() {
        assert_eq!(
            RunqlatStat::from_le_bytes(&[0u8; 31]),
            Err(AbiError::BadSampleLength {
                expected: 32,
                got: 31
            })
        );
        assert_eq!(
            RunqlatStat::from_le_bytes(&[0u8; 33]),
            Err(AbiError::BadSampleLength {
                expected: 32,
                got: 33
            })
        );
    }

    #[test]
    fn runqlat_stat_offsets_match_locked_layout() {
        let bytes = RunqlatStat {
            zones: [1, 2, 3, 4],
        }
        .to_le_bytes();
        assert_eq!(RUNQLAT_STAT_SIZE, 32);
        assert_eq!(RUNQLAT_STAT_ZONES, 0);
        assert_eq!(
            u64::from_le_bytes(
                bytes[RUNQLAT_STAT_ZONES + 3 * 8..RUNQLAT_STAT_ZONES + 4 * 8]
                    .try_into()
                    .unwrap()
            ),
            4
        );
    }

    fn iolatency_sample() -> IolatencyDisk {
        IolatencyDisk {
            major: 8,
            minor: 0,
            q2c_zones: [1, 2, 3, 4, 5, 6],
            d2c_zones: [7, 8, 9, 10, 11, 12],
        }
    }

    #[test]
    fn iolatency_disk_roundtrip_le_bytes() {
        let disk = iolatency_sample();
        let bytes = disk.to_le_bytes();
        assert_eq!(bytes.len(), IolatencyDisk::SIZE);
        assert_eq!(IolatencyDisk::from_le_bytes(&bytes), Ok(disk));
    }

    #[test]
    fn iolatency_disk_rejects_wrong_length() {
        assert_eq!(
            IolatencyDisk::from_le_bytes(&[0u8; 103]),
            Err(AbiError::BadSampleLength {
                expected: 104,
                got: 103
            })
        );
    }

    #[test]
    fn iolatency_disk_offsets_match_locked_layout() {
        let bytes = iolatency_sample().to_le_bytes();
        assert_eq!(IOLATENCY_DISK_SIZE, 104);
        assert_eq!(IOLATENCY_DISK_MAJOR, 0);
        assert_eq!(IOLATENCY_DISK_MINOR, 4);
        assert_eq!(IOLATENCY_DISK_Q2C_ZONE, 8);
        assert_eq!(IOLATENCY_DISK_D2C_ZONE, 56);
        // d2c_zone[5] is the last 8 bytes of the 104-byte record.
        assert_eq!(
            u64::from_le_bytes(
                bytes[IOLATENCY_DISK_D2C_ZONE + 5 * 8..IOLATENCY_DISK_D2C_ZONE + 6 * 8]
                    .try_into()
                    .unwrap()
            ),
            12
        );
    }

    #[test]
    fn netdev_txqueue_timeout_roundtrip_and_strings() {
        let mut name = [0u8; 16];
        name[..3].copy_from_slice(b"eth");
        name[3] = b'0';
        let mut driver = [0u8; 16];
        driver[..5].copy_from_slice(b"ixgbe");
        let ev = NetdevTxqueueTimeoutEvent {
            queue_index: 7,
            name,
            driver,
            ktime_ns: 0x0102_0304_0506_0708,
        };
        assert_eq!(NetdevTxqueueTimeoutEvent::SIZE, 48);
        let bytes = ev.to_le_bytes();
        assert_eq!(bytes.len(), 48);
        assert_eq!(NetdevTxqueueTimeoutEvent::from_le_bytes(&bytes), Ok(ev));
        assert_eq!(ev.name_str(), "eth0");
        assert_eq!(ev.driver_str(), "ixgbe");

        // Perf-buffer padding window: 48..56.
        let mut padded = bytes.to_vec();
        padded.extend_from_slice(&[0u8; 4]);
        assert_eq!(NetdevTxqueueTimeoutEvent::from_le_bytes(&padded), Ok(ev));
        // Shorter than the locked ABI or past the window: rejected.
        assert!(NetdevTxqueueTimeoutEvent::from_le_bytes(&bytes[..47]).is_err());
        let mut too_long = bytes.to_vec();
        too_long.extend_from_slice(&[0u8; 8]);
        assert!(NetdevTxqueueTimeoutEvent::from_le_bytes(&too_long).is_err());
    }

    #[test]
    fn hungtask_and_softlockup_roundtrip() {
        let mut comm = [0u8; TASK_COMM_LEN];
        comm[..2].copy_from_slice(b"dd");
        let ev = HungtaskEvent {
            pid: 4242,
            comm,
            ktime_ns: 0x0102_0304_0506_0708,
            timeout_secs: 10,
        };
        assert_eq!(HungtaskEvent::SIZE, 40);
        let bytes = ev.to_le_bytes();
        assert_eq!(HungtaskEvent::from_le_bytes(&bytes), Ok(ev));
        assert_eq!(ev.comm_str(), "dd");
        assert_eq!(ev.pid, 4242);

        let mut padded = bytes.to_vec();
        padded.extend_from_slice(&[0u8; 4]);
        assert_eq!(HungtaskEvent::from_le_bytes(&padded), Ok(ev));
        assert!(HungtaskEvent::from_le_bytes(&bytes[..39]).is_err());

        let ev = SoftlockupEvent {
            cpu: 3,
            pid: 1337,
            comm,
            ktime_ns: 0x0807_0605_0403_0201,
        };
        assert_eq!(SoftlockupEvent::SIZE, 32);
        let bytes = ev.to_le_bytes();
        assert_eq!(SoftlockupEvent::from_le_bytes(&bytes), Ok(ev));
        assert_eq!(ev.comm_str(), "dd");
        let mut padded = bytes.to_vec();
        padded.extend_from_slice(&[0u8; 4]);
        assert_eq!(SoftlockupEvent::from_le_bytes(&padded), Ok(ev));
        assert!(SoftlockupEvent::from_le_bytes(&bytes[..31]).is_err());
    }
}
