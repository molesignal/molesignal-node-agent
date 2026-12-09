//! `struct offcpu_key` / `struct offcpu_value` (bpf/include/abi/offcpu_types.h).

use core::mem::offset_of;
use std::borrow::Cow;

use super::{
    AbiError, OFFCPU_KEY_ALIGN, OFFCPU_KEY_COMM, OFFCPU_KEY_KERNEL_STACK_ID, OFFCPU_KEY_KIND,
    OFFCPU_KEY_PID, OFFCPU_KEY_SIZE, OFFCPU_KEY_USER_STACK_ID, OFFCPU_VALUE_COUNT,
    OFFCPU_VALUE_SIZE, OFFCPU_VALUE_TOTAL_NS, TASK_COMM_LEN, comm_str,
};

/// Off-CPU interval kind (`enum offcpu_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OffcpuKind {
    Unknown,
    Blocked,
    Runqueue,
    RunqueuePreempted,
    RunqueueYielded,
    RunqueueMissedWakeup,
}

impl OffcpuKind {
    pub fn from_tag(tag: u32) -> Self {
        match tag {
            1 => Self::Blocked,
            2 => Self::Runqueue,
            3 => Self::RunqueuePreempted,
            4 => Self::RunqueueYielded,
            5 => Self::RunqueueMissedWakeup,
            _ => Self::Unknown,
        }
    }

    /// Stable name (frame label / pprof label value).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Blocked => "blocked",
            Self::Runqueue => "runqueue",
            Self::RunqueuePreempted => "runqueue_preempted",
            Self::RunqueueYielded => "runqueue_yielded",
            Self::RunqueueMissedWakeup => "runqueue_missed_wakeup",
        }
    }
}

/// One aggregation key of `offcpu_counts`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OffcpuKey {
    pub pid: u32,
    pub kind: u32,
    /// Index into `offcpu_stacks`; negative: capture failed.
    pub user_stack_id: i32,
    pub kernel_stack_id: i32,
    pub comm: [u8; TASK_COMM_LEN],
}

const _: () = assert!(core::mem::size_of::<OffcpuKey>() == OFFCPU_KEY_SIZE);
const _: () = assert!(core::mem::align_of::<OffcpuKey>() == OFFCPU_KEY_ALIGN);
const _: () = assert!(offset_of!(OffcpuKey, pid) == OFFCPU_KEY_PID);
const _: () = assert!(offset_of!(OffcpuKey, kind) == OFFCPU_KEY_KIND);
const _: () = assert!(offset_of!(OffcpuKey, user_stack_id) == OFFCPU_KEY_USER_STACK_ID);
const _: () = assert!(offset_of!(OffcpuKey, kernel_stack_id) == OFFCPU_KEY_KERNEL_STACK_ID);
const _: () = assert!(offset_of!(OffcpuKey, comm) == OFFCPU_KEY_COMM);

/// Summed off-CPU time of one key.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OffcpuValue {
    pub total_ns: u64,
    pub count: u64,
}

const _: () = assert!(core::mem::size_of::<OffcpuValue>() == OFFCPU_VALUE_SIZE);
const _: () = assert!(offset_of!(OffcpuValue, total_ns) == OFFCPU_VALUE_TOTAL_NS);
const _: () = assert!(offset_of!(OffcpuValue, count) == OFFCPU_VALUE_COUNT);

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

impl OffcpuKey {
    pub const SIZE: usize = OFFCPU_KEY_SIZE;

    pub fn from_le_bytes(b: &[u8]) -> Result<Self, AbiError> {
        if b.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: b.len(),
            });
        }
        let mut comm = [0u8; TASK_COMM_LEN];
        comm.copy_from_slice(&b[OFFCPU_KEY_COMM..][..TASK_COMM_LEN]);
        Ok(Self {
            pid: u32_at(b, OFFCPU_KEY_PID),
            kind: u32_at(b, OFFCPU_KEY_KIND),
            user_stack_id: u32_at(b, OFFCPU_KEY_USER_STACK_ID) as i32,
            kernel_stack_id: u32_at(b, OFFCPU_KEY_KERNEL_STACK_ID) as i32,
            comm,
        })
    }

    pub fn kind(&self) -> OffcpuKind {
        OffcpuKind::from_tag(self.kind)
    }

    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }
}

impl OffcpuValue {
    pub const SIZE: usize = OFFCPU_VALUE_SIZE;

    pub fn from_le_bytes(b: &[u8]) -> Result<Self, AbiError> {
        if b.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: b.len(),
            });
        }
        let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
        Ok(Self {
            total_ns: u64_at(OFFCPU_VALUE_TOTAL_NS),
            count: u64_at(OFFCPU_VALUE_COUNT),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_key_and_value() {
        let mut k = vec![0u8; OffcpuKey::SIZE];
        k[OFFCPU_KEY_PID..][..4].copy_from_slice(&77u32.to_le_bytes());
        k[OFFCPU_KEY_KIND..][..4].copy_from_slice(&1u32.to_le_bytes());
        k[OFFCPU_KEY_USER_STACK_ID..][..4].copy_from_slice(&(-14i32).to_le_bytes());
        k[OFFCPU_KEY_KERNEL_STACK_ID..][..4].copy_from_slice(&9i32.to_le_bytes());
        k[OFFCPU_KEY_COMM..][..3].copy_from_slice(b"sql");
        let key = OffcpuKey::from_le_bytes(&k).unwrap();
        assert_eq!(
            (key.pid, key.kind(), key.user_stack_id, key.kernel_stack_id),
            (77, OffcpuKind::Blocked, -14, 9)
        );
        assert_eq!(key.comm_str(), "sql");
        let mut v = vec![0u8; OffcpuValue::SIZE];
        v[..8].copy_from_slice(&5_000_000u64.to_le_bytes());
        v[8..].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(
            OffcpuValue::from_le_bytes(&v).unwrap(),
            OffcpuValue {
                total_ns: 5_000_000,
                count: 3
            }
        );
        assert!(OffcpuKey::from_le_bytes(&k[..31]).is_err());
        assert_eq!(OffcpuKind::from_tag(5).as_str(), "runqueue_missed_wakeup");
    }
}
