//! `struct cgroup_css_event` (bpf/include/abi/cgroup_css_types.h): the
//! css-address records behind the css -> container map.

use core::mem::offset_of;
use std::borrow::Cow;

use super::{
    AbiError, CGROUP_CSS_EVENT__PAD, CGROUP_CSS_EVENT_ALIGN, CGROUP_CSS_EVENT_CGROUP,
    CGROUP_CSS_EVENT_CGROUP_LEVEL, CGROUP_CSS_EVENT_CGROUP_ROOT, CGROUP_CSS_EVENT_CSS_CPU,
    CGROUP_CSS_EVENT_CSS_CPUACCT, CGROUP_CSS_EVENT_CSS_IO, CGROUP_CSS_EVENT_CSS_MEMORY,
    CGROUP_CSS_EVENT_KNODE_NAME, CGROUP_CSS_EVENT_KTIME_NS, CGROUP_CSS_EVENT_OPS_TYPE,
    CGROUP_CSS_EVENT_SIZE, decode_with_padding,
};

/// `CGROUP_CSS_KNODE_NAME_LEN`.
pub const CGROUP_CSS_KNODE_NAME_LEN: usize = 88;

/// `ops_type` of a cgroup css record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupCssOp {
    /// mkdir, or a sync read of an existing cgroup.
    Upsert,
    /// rmdir.
    Remove,
}

/// One cgroup's subsystem-state addresses as produced by
/// `bpf/cgroup_css.bpf.c`. A css slot is 0 when the controller is absent
/// or not enabled on the cgroup.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupCssEvent {
    pub cgroup: u64,
    pub css_cpu: u64,
    pub css_cpuacct: u64,
    pub css_io: u64,
    pub css_memory: u64,
    pub cgroup_root: i32,
    pub cgroup_level: i32,
    pub ops_type: u32,
    pub _pad: u32,
    pub knode_name: [u8; CGROUP_CSS_KNODE_NAME_LEN],
    /// `bpf_ktime_get_ns()` of the lifecycle change (CLOCK_MONOTONIC).
    pub ktime_ns: u64,
}

const _: () = assert!(core::mem::size_of::<CgroupCssEvent>() == CGROUP_CSS_EVENT_SIZE);
const _: () = assert!(core::mem::align_of::<CgroupCssEvent>() == CGROUP_CSS_EVENT_ALIGN);
const _: () = assert!(offset_of!(CgroupCssEvent, cgroup) == CGROUP_CSS_EVENT_CGROUP);
const _: () = assert!(offset_of!(CgroupCssEvent, css_cpu) == CGROUP_CSS_EVENT_CSS_CPU);
const _: () = assert!(offset_of!(CgroupCssEvent, css_cpuacct) == CGROUP_CSS_EVENT_CSS_CPUACCT);
const _: () = assert!(offset_of!(CgroupCssEvent, css_io) == CGROUP_CSS_EVENT_CSS_IO);
const _: () = assert!(offset_of!(CgroupCssEvent, css_memory) == CGROUP_CSS_EVENT_CSS_MEMORY);
const _: () = assert!(offset_of!(CgroupCssEvent, cgroup_root) == CGROUP_CSS_EVENT_CGROUP_ROOT);
const _: () = assert!(offset_of!(CgroupCssEvent, cgroup_level) == CGROUP_CSS_EVENT_CGROUP_LEVEL);
const _: () = assert!(offset_of!(CgroupCssEvent, ops_type) == CGROUP_CSS_EVENT_OPS_TYPE);
const _: () = assert!(offset_of!(CgroupCssEvent, _pad) == CGROUP_CSS_EVENT__PAD);
const _: () = assert!(offset_of!(CgroupCssEvent, knode_name) == CGROUP_CSS_EVENT_KNODE_NAME);
const _: () = assert!(offset_of!(CgroupCssEvent, ktime_ns) == CGROUP_CSS_EVENT_KTIME_NS);

impl CgroupCssEvent {
    /// Wire size of the record.
    pub const SIZE: usize = CGROUP_CSS_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| {
            let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
            let u32_at = |off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
            let i32_at = |off: usize| i32::from_le_bytes(b[off..off + 4].try_into().unwrap());
            let mut knode_name = [0u8; CGROUP_CSS_KNODE_NAME_LEN];
            knode_name
                .copy_from_slice(&b[CGROUP_CSS_EVENT_KNODE_NAME..][..CGROUP_CSS_KNODE_NAME_LEN]);
            Self {
                cgroup: u64_at(CGROUP_CSS_EVENT_CGROUP),
                css_cpu: u64_at(CGROUP_CSS_EVENT_CSS_CPU),
                css_cpuacct: u64_at(CGROUP_CSS_EVENT_CSS_CPUACCT),
                css_io: u64_at(CGROUP_CSS_EVENT_CSS_IO),
                css_memory: u64_at(CGROUP_CSS_EVENT_CSS_MEMORY),
                cgroup_root: i32_at(CGROUP_CSS_EVENT_CGROUP_ROOT),
                cgroup_level: i32_at(CGROUP_CSS_EVENT_CGROUP_LEVEL),
                ops_type: u32_at(CGROUP_CSS_EVENT_OPS_TYPE),
                _pad: u32_at(CGROUP_CSS_EVENT__PAD),
                knode_name,
                ktime_ns: u64_at(CGROUP_CSS_EVENT_KTIME_NS),
            }
        })
    }

    /// The record's operation; `None` for an unknown tag.
    pub fn op(&self) -> Option<CgroupCssOp> {
        match self.ops_type {
            0 => Some(CgroupCssOp::Upsert),
            1 => Some(CgroupCssOp::Remove),
            _ => None,
        }
    }

    /// The cgroup's kernfs node name (its last path component).
    pub fn knode_name_str(&self) -> Cow<'_, str> {
        let end = self
            .knode_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.knode_name.len());
        String::from_utf8_lossy(&self.knode_name[..end])
    }
}

/// Self-monitoring counters for the cgroup css probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CgroupCssProbeStats {
    /// Perf-buffer samples lost before userspace read them.
    pub lost_samples: u64,
    /// Samples whose byte length did not match the locked ABI.
    pub malformed_samples: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bytes() -> Vec<u8> {
        let mut b = vec![0u8; CgroupCssEvent::SIZE];
        b[CGROUP_CSS_EVENT_CGROUP..][..8].copy_from_slice(&0xffff_0000_0000_1000u64.to_le_bytes());
        b[CGROUP_CSS_EVENT_CSS_MEMORY..][..8]
            .copy_from_slice(&0xffff_8e8a_5103_d000u64.to_le_bytes());
        b[CGROUP_CSS_EVENT_CSS_CPU..][..8].copy_from_slice(&0xffff_8e8a_0000_0400u64.to_le_bytes());
        b[CGROUP_CSS_EVENT_CGROUP_ROOT..][..4].copy_from_slice(&0i32.to_le_bytes());
        b[CGROUP_CSS_EVENT_CGROUP_LEVEL..][..4].copy_from_slice(&3i32.to_le_bytes());
        b[CGROUP_CSS_EVENT_OPS_TYPE..][..4].copy_from_slice(&1u32.to_le_bytes());
        let name = b"docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope";
        b[CGROUP_CSS_EVENT_KNODE_NAME..][..name.len()].copy_from_slice(name);
        b
    }

    #[test]
    fn decodes_the_locked_layout() {
        let event = CgroupCssEvent::from_le_bytes(&sample_bytes()).unwrap();
        assert_eq!(event.cgroup, 0xffff_0000_0000_1000);
        assert_eq!(event.css_memory, 0xffff_8e8a_5103_d000);
        assert_eq!(event.css_cpu, 0xffff_8e8a_0000_0400);
        assert_eq!(event.css_io, 0);
        assert_eq!(event.cgroup_level, 3);
        assert_eq!(event.op(), Some(CgroupCssOp::Remove));
        assert_eq!(
            event.knode_name_str(),
            "docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope"
        );
    }

    #[test]
    fn rejects_wrong_sample_lengths() {
        let bytes = sample_bytes();
        assert!(CgroupCssEvent::from_le_bytes(&bytes[..CgroupCssEvent::SIZE - 1]).is_err());
        // perf pads samples to 8 bytes: up to 7 trailing bytes are accepted.
        let mut padded = bytes.clone();
        padded.extend_from_slice(&[0; 4]);
        assert!(CgroupCssEvent::from_le_bytes(&padded).is_ok());
    }

    #[test]
    fn unknown_op_is_none() {
        let mut bytes = sample_bytes();
        bytes[CGROUP_CSS_EVENT_OPS_TYPE..][..4].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(CgroupCssEvent::from_le_bytes(&bytes).unwrap().op(), None);
    }
}
