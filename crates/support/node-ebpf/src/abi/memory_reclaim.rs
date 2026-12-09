//! `struct memory_reclaim_event` / `struct memory_reclaim_stat`
//! (bpf/include/abi/memory_reclaim_types.h).

use core::mem::offset_of;
use std::borrow::Cow;

use super::{
    AbiError, MEMORY_RECLAIM_EVENT_ALIGN, MEMORY_RECLAIM_EVENT_COMM, MEMORY_RECLAIM_EVENT_CSS,
    MEMORY_RECLAIM_EVENT_DELTA_TIME, MEMORY_RECLAIM_EVENT_KTIME_NS, MEMORY_RECLAIM_EVENT_PID,
    MEMORY_RECLAIM_EVENT_SIZE, MEMORY_RECLAIM_STAT_ALIGN, MEMORY_RECLAIM_STAT_DIRECTSTALL_COUNT,
    MEMORY_RECLAIM_STAT_SIZE, TASK_COMM_LEN, comm_str, decode_with_padding,
};

/// Slow direct reclaim as produced by `bpf/memory_reclaim_events.bpf.c`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryReclaimEvent {
    pub comm: [u8; TASK_COMM_LEN],
    /// Time spent in `try_to_free_pages`, ns.
    pub delta_time: u64,
    /// The task's cpu cgroup css address.
    pub css: u64,
    /// Raw `bpf_get_current_pid_tgid()` (tgid in the upper 32 bits).
    pub pid: u64,
    /// `bpf_ktime_get_ns()` at the event (CLOCK_MONOTONIC); see
    /// `node_platform::clock` for the wall-clock conversion.
    pub ktime_ns: u64,
}

const _: () = assert!(core::mem::size_of::<MemoryReclaimEvent>() == MEMORY_RECLAIM_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<MemoryReclaimEvent>() == MEMORY_RECLAIM_EVENT_ALIGN);
const _: () = assert!(offset_of!(MemoryReclaimEvent, comm) == MEMORY_RECLAIM_EVENT_COMM);
const _: () =
    assert!(offset_of!(MemoryReclaimEvent, delta_time) == MEMORY_RECLAIM_EVENT_DELTA_TIME);
const _: () = assert!(offset_of!(MemoryReclaimEvent, css) == MEMORY_RECLAIM_EVENT_CSS);
const _: () = assert!(offset_of!(MemoryReclaimEvent, pid) == MEMORY_RECLAIM_EVENT_PID);
const _: () = assert!(offset_of!(MemoryReclaimEvent, ktime_ns) == MEMORY_RECLAIM_EVENT_KTIME_NS);

impl MemoryReclaimEvent {
    /// Wire size of the record.
    pub const SIZE: usize = MEMORY_RECLAIM_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| {
            let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
            let mut comm = [0u8; TASK_COMM_LEN];
            comm.copy_from_slice(&b[MEMORY_RECLAIM_EVENT_COMM..][..TASK_COMM_LEN]);
            Self {
                comm,
                delta_time: u64_at(MEMORY_RECLAIM_EVENT_DELTA_TIME),
                css: u64_at(MEMORY_RECLAIM_EVENT_CSS),
                pid: u64_at(MEMORY_RECLAIM_EVENT_PID),
                ktime_ns: u64_at(MEMORY_RECLAIM_EVENT_KTIME_NS),
            }
        })
    }

    /// Task comm as a string.
    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }

    /// Thread-group id (the userspace pid).
    pub fn tgid(&self) -> u32 {
        (self.pid >> 32) as u32
    }
}

/// Self-monitoring counters for the memory_reclaim_events probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MemoryReclaimEventsProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

/// Per-memcg direct-stall counter (`memory_cgroup_allocpages_stall` value).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryReclaimStat {
    pub directstall_count: u64,
}

const _: () = assert!(core::mem::size_of::<MemoryReclaimStat>() == MEMORY_RECLAIM_STAT_SIZE);
const _: () = assert!(core::mem::align_of::<MemoryReclaimStat>() == MEMORY_RECLAIM_STAT_ALIGN);
const _: () = assert!(
    offset_of!(MemoryReclaimStat, directstall_count) == MEMORY_RECLAIM_STAT_DIRECTSTALL_COUNT
);

impl MemoryReclaimStat {
    /// Wire size of the map value.
    pub const SIZE: usize = MEMORY_RECLAIM_STAT_SIZE;

    /// Decode one map value (exact length: map values are not padded).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        if bytes.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: bytes.len(),
            });
        }
        Ok(Self {
            directstall_count: u64::from_le_bytes(
                bytes[MEMORY_RECLAIM_STAT_DIRECTSTALL_COUNT..][..8]
                    .try_into()
                    .unwrap(),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_event_layout() {
        let mut b = vec![0u8; MemoryReclaimEvent::SIZE];
        b[..5].copy_from_slice(b"mysql");
        b[MEMORY_RECLAIM_EVENT_DELTA_TIME..][..8].copy_from_slice(&950_000_000u64.to_le_bytes());
        b[MEMORY_RECLAIM_EVENT_CSS..][..8].copy_from_slice(&0xffff_8e8a_0000_0400u64.to_le_bytes());
        b[MEMORY_RECLAIM_EVENT_PID..][..8].copy_from_slice(&((4242u64 << 32) | 4243).to_le_bytes());
        let ev = MemoryReclaimEvent::from_le_bytes(&b).unwrap();
        assert_eq!(ev.comm_str(), "mysql");
        assert_eq!(ev.delta_time, 950_000_000);
        assert_eq!(ev.css, 0xffff_8e8a_0000_0400);
        assert_eq!(ev.tgid(), 4242);
        assert!(MemoryReclaimEvent::from_le_bytes(&b[..39]).is_err());
    }

    #[test]
    fn decodes_stat_value_exactly() {
        let ok = MemoryReclaimStat::from_le_bytes(&7u64.to_le_bytes()).unwrap();
        assert_eq!(ok.directstall_count, 7);
        assert!(MemoryReclaimStat::from_le_bytes(&[0u8; 9]).is_err());
    }
}
