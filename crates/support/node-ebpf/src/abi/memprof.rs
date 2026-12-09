//! `struct memprof_key` / `struct memprof_value` (bpf/include/abi/memprof_types.h).

use core::mem::offset_of;
use std::borrow::Cow;

use super::{
    AbiError, MEMPROF_KEY_ALIGN, MEMPROF_KEY_COMM, MEMPROF_KEY_KERNEL_STACK_ID, MEMPROF_KEY_PID,
    MEMPROF_KEY_SIZE, MEMPROF_KEY_USER_STACK_ID, MEMPROF_VALUE_AMOUNT, MEMPROF_VALUE_EVENTS,
    MEMPROF_VALUE_SIZE, TASK_COMM_LEN, comm_str,
};

/// One aggregation key of `memprof_counts`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemprofKey {
    pub pid: u32,
    /// Index into `memprof_stacks`; negative: capture failed.
    pub user_stack_id: i32,
    pub kernel_stack_id: i32,
    pub comm: [u8; TASK_COMM_LEN],
}

const _: () = assert!(core::mem::size_of::<MemprofKey>() == MEMPROF_KEY_SIZE);
const _: () = assert!(core::mem::align_of::<MemprofKey>() == MEMPROF_KEY_ALIGN);
const _: () = assert!(offset_of!(MemprofKey, pid) == MEMPROF_KEY_PID);
const _: () = assert!(offset_of!(MemprofKey, user_stack_id) == MEMPROF_KEY_USER_STACK_ID);
const _: () = assert!(offset_of!(MemprofKey, kernel_stack_id) == MEMPROF_KEY_KERNEL_STACK_ID);
const _: () = assert!(offset_of!(MemprofKey, comm) == MEMPROF_KEY_COMM);

/// Summed memory of one key: bytes (virtual_alloc) or base pages
/// (physical modes; physical_usage nets out frees).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemprofValue {
    pub amount: i64,
    pub events: u64,
}

const _: () = assert!(core::mem::size_of::<MemprofValue>() == MEMPROF_VALUE_SIZE);
const _: () = assert!(offset_of!(MemprofValue, amount) == MEMPROF_VALUE_AMOUNT);
const _: () = assert!(offset_of!(MemprofValue, events) == MEMPROF_VALUE_EVENTS);

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

impl MemprofKey {
    pub const SIZE: usize = MEMPROF_KEY_SIZE;

    pub fn from_le_bytes(b: &[u8]) -> Result<Self, AbiError> {
        if b.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: b.len(),
            });
        }
        let mut comm = [0u8; TASK_COMM_LEN];
        comm.copy_from_slice(&b[MEMPROF_KEY_COMM..][..TASK_COMM_LEN]);
        Ok(Self {
            pid: u32_at(b, MEMPROF_KEY_PID),
            user_stack_id: u32_at(b, MEMPROF_KEY_USER_STACK_ID) as i32,
            kernel_stack_id: u32_at(b, MEMPROF_KEY_KERNEL_STACK_ID) as i32,
            comm,
        })
    }

    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }
}

impl MemprofValue {
    pub const SIZE: usize = MEMPROF_VALUE_SIZE;

    pub fn from_le_bytes(b: &[u8]) -> Result<Self, AbiError> {
        if b.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: b.len(),
            });
        }
        let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
        Ok(Self {
            amount: u64_at(MEMPROF_VALUE_AMOUNT) as i64,
            events: u64_at(MEMPROF_VALUE_EVENTS),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_key_and_value() {
        let mut k = vec![0u8; MemprofKey::SIZE];
        k[MEMPROF_KEY_PID..][..4].copy_from_slice(&77u32.to_le_bytes());
        k[MEMPROF_KEY_USER_STACK_ID..][..4].copy_from_slice(&(-14i32).to_le_bytes());
        k[MEMPROF_KEY_KERNEL_STACK_ID..][..4].copy_from_slice(&9i32.to_le_bytes());
        k[MEMPROF_KEY_COMM..][..4].copy_from_slice(b"java");
        let key = MemprofKey::from_le_bytes(&k).unwrap();
        assert_eq!(
            (key.pid, key.user_stack_id, key.kernel_stack_id),
            (77, -14, 9)
        );
        assert_eq!(key.comm_str(), "java");
        let mut v = vec![0u8; MemprofValue::SIZE];
        v[..8].copy_from_slice(&(-3i64).to_le_bytes());
        v[8..].copy_from_slice(&5u64.to_le_bytes());
        assert_eq!(
            MemprofValue::from_le_bytes(&v).unwrap(),
            MemprofValue {
                amount: -3,
                events: 5
            }
        );
        assert!(MemprofKey::from_le_bytes(&k[..27]).is_err());
    }
}
