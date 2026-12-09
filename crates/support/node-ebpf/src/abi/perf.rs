//! `struct perf_stack_key` (bpf/include/abi/perf_types.h).

use core::mem::offset_of;
use std::borrow::Cow;

use super::{
    AbiError, PERF_STACK_KEY__PAD, PERF_STACK_KEY_ALIGN, PERF_STACK_KEY_COMM,
    PERF_STACK_KEY_KSTACK, PERF_STACK_KEY_KSTACK_SIZE, PERF_STACK_KEY_PID, PERF_STACK_KEY_SIZE,
    PERF_STACK_KEY_USTACK, PERF_STACK_KEY_USTACK_SIZE, TASK_COMM_LEN, comm_str,
};

/// Frames kept per stack (`PERF_SAMPLE_STACK_DEPTH`).
pub const PERF_SAMPLE_STACK_DEPTH: usize = 20;

/// One distinct sampled (process, user stack, kernel stack).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PerfStackKey {
    pub ustack: [u64; PERF_SAMPLE_STACK_DEPTH],
    pub kstack: [u64; PERF_SAMPLE_STACK_DEPTH],
    /// Bytes filled by `bpf_get_stack` (negative: error).
    pub ustack_size: i64,
    pub kstack_size: i64,
    pub pid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    pub _pad: u32,
}

const _: () = assert!(core::mem::size_of::<PerfStackKey>() == PERF_STACK_KEY_SIZE);
const _: () = assert!(core::mem::align_of::<PerfStackKey>() == PERF_STACK_KEY_ALIGN);
const _: () = assert!(offset_of!(PerfStackKey, ustack) == PERF_STACK_KEY_USTACK);
const _: () = assert!(offset_of!(PerfStackKey, kstack) == PERF_STACK_KEY_KSTACK);
const _: () = assert!(offset_of!(PerfStackKey, ustack_size) == PERF_STACK_KEY_USTACK_SIZE);
const _: () = assert!(offset_of!(PerfStackKey, kstack_size) == PERF_STACK_KEY_KSTACK_SIZE);
const _: () = assert!(offset_of!(PerfStackKey, pid) == PERF_STACK_KEY_PID);
const _: () = assert!(offset_of!(PerfStackKey, comm) == PERF_STACK_KEY_COMM);
const _: () = assert!(offset_of!(PerfStackKey, _pad) == PERF_STACK_KEY__PAD);

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

impl PerfStackKey {
    pub const SIZE: usize = PERF_STACK_KEY_SIZE;

    /// An empty key (tests and fixtures).
    pub fn zeroed() -> Self {
        Self {
            ustack: [0; PERF_SAMPLE_STACK_DEPTH],
            kstack: [0; PERF_SAMPLE_STACK_DEPTH],
            ustack_size: 0,
            kstack_size: 0,
            pid: 0,
            comm: [0; TASK_COMM_LEN],
            _pad: 0,
        }
    }

    /// Decode one map key (exact length).
    pub fn from_le_bytes(b: &[u8]) -> Result<Self, AbiError> {
        if b.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: b.len(),
            });
        }
        let mut key = Self::zeroed();
        for i in 0..PERF_SAMPLE_STACK_DEPTH {
            key.ustack[i] = u64_at(b, PERF_STACK_KEY_USTACK + i * 8);
            key.kstack[i] = u64_at(b, PERF_STACK_KEY_KSTACK + i * 8);
        }
        key.ustack_size = u64_at(b, PERF_STACK_KEY_USTACK_SIZE) as i64;
        key.kstack_size = u64_at(b, PERF_STACK_KEY_KSTACK_SIZE) as i64;
        key.pid = u32::from_le_bytes(b[PERF_STACK_KEY_PID..][..4].try_into().unwrap());
        key.comm
            .copy_from_slice(&b[PERF_STACK_KEY_COMM..][..TASK_COMM_LEN]);
        Ok(key)
    }

    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }

    /// Filled user frames (innermost first).
    pub fn user_frames(&self) -> &[u64] {
        &self.ustack[..(self.ustack_size.max(0) as usize / 8).min(PERF_SAMPLE_STACK_DEPTH)]
    }

    /// Filled kernel frames (innermost first).
    pub fn kernel_frames(&self) -> &[u64] {
        &self.kstack[..(self.kstack_size.max(0) as usize / 8).min(PERF_SAMPLE_STACK_DEPTH)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_key_layout() {
        let mut b = vec![0u8; PerfStackKey::SIZE];
        b[PERF_STACK_KEY_USTACK..][..8].copy_from_slice(&0x5555_0000_1000u64.to_le_bytes());
        b[PERF_STACK_KEY_KSTACK..][..8].copy_from_slice(&0xffff_ffff_8100_0000u64.to_le_bytes());
        b[PERF_STACK_KEY_KSTACK + 8..][..8]
            .copy_from_slice(&0xffff_ffff_8100_0100u64.to_le_bytes());
        b[PERF_STACK_KEY_USTACK_SIZE..][..8].copy_from_slice(&8i64.to_le_bytes());
        b[PERF_STACK_KEY_KSTACK_SIZE..][..8].copy_from_slice(&16i64.to_le_bytes());
        b[PERF_STACK_KEY_PID..][..4].copy_from_slice(&4242u32.to_le_bytes());
        b[PERF_STACK_KEY_COMM..][..4].copy_from_slice(b"java");
        let key = PerfStackKey::from_le_bytes(&b).unwrap();
        assert_eq!(key.user_frames(), &[0x5555_0000_1000]);
        assert_eq!(
            key.kernel_frames(),
            &[0xffff_ffff_8100_0000, 0xffff_ffff_8100_0100]
        );
        assert_eq!(key.pid, 4242);
        assert_eq!(key.comm_str(), "java");
        let errored = PerfStackKey {
            ustack_size: -14,
            ..key
        };
        assert!(errored.user_frames().is_empty(), "bpf_get_stack error");
        assert!(PerfStackKey::from_le_bytes(&b[..359]).is_err());
    }
}
