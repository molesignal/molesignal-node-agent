//! `struct iotracing_schedule_delay_event` / `struct iotracing_io_data`
//! (bpf/include/abi/iotracing_types.h).

use core::mem::offset_of;
use std::borrow::Cow;

use super::{
    AbiError, IOTRACING_IO_DATA_ALIGN, IOTRACING_IO_DATA_BLKCG_GQ,
    IOTRACING_IO_DATA_BLOCK_READ_BYTES, IOTRACING_IO_DATA_BLOCK_WRITE_BYTES,
    IOTRACING_IO_DATA_COMM, IOTRACING_IO_DATA_DEV, IOTRACING_IO_DATA_FILEPATH,
    IOTRACING_IO_DATA_FLAG, IOTRACING_IO_DATA_FS_READ_BYTES, IOTRACING_IO_DATA_FS_WRITE_BYTES,
    IOTRACING_IO_DATA_INODE, IOTRACING_IO_DATA_LATENCY, IOTRACING_IO_DATA_PID,
    IOTRACING_IO_DATA_SIZE, IOTRACING_IO_DATA_TGID, IOTRACING_LATENCY_CNT,
    IOTRACING_LATENCY_MAX_D2C, IOTRACING_LATENCY_MAX_Q2C, IOTRACING_LATENCY_SIZE,
    IOTRACING_LATENCY_SUM_D2C, IOTRACING_LATENCY_SUM_Q2C, IOTRACING_SCHEDULE_DELAY_EVENT_ALIGN,
    IOTRACING_SCHEDULE_DELAY_EVENT_COMM, IOTRACING_SCHEDULE_DELAY_EVENT_COST,
    IOTRACING_SCHEDULE_DELAY_EVENT_CPU, IOTRACING_SCHEDULE_DELAY_EVENT_PID,
    IOTRACING_SCHEDULE_DELAY_EVENT_SIZE, IOTRACING_SCHEDULE_DELAY_EVENT_STACK,
    IOTRACING_SCHEDULE_DELAY_EVENT_STACK_SIZE, IOTRACING_SCHEDULE_DELAY_EVENT_TID,
    IOTRACING_SCHEDULE_DELAY_EVENT_TS, TASK_COMM_LEN, comm_str, decode_with_padding,
};

/// Stack depth of a schedule-delay sample (`PERF_MIN_STACK_DEPTH`).
pub const IOTRACING_STACK_DEPTH: usize = 16;
/// Dentry names kept per file, leaf first (`IOTRACING_FILEPATH_DEPTH`).
pub const IOTRACING_FILEPATH_DEPTH: usize = 8;
/// Bytes per dentry name (`IOTRACING_DNAME_LEN`).
pub const IOTRACING_DNAME_LEN: usize = 32;
/// Device filter capacity (`IOTRACING_FILTER_DEVS`).
pub const IOTRACING_FILTER_DEVS: usize = 16;

/// Kernel `IOCB_DIRECT` in `kiocb.ki_flags`.
const IOCB_DIRECT: u32 = 1 << 2;

/// An `io_schedule[_timeout]` sleep above the threshold.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IotracingScheduleDelayEvent {
    pub stack: [u64; IOTRACING_STACK_DEPTH],
    pub ts: u64,
    /// Sleep duration, ns.
    pub cost: u64,
    /// Bytes of `stack` filled by `bpf_get_stack` (negative: error).
    pub stack_size: i32,
    pub pid: u32,
    pub tid: u32,
    pub cpu: u32,
    pub comm: [u8; TASK_COMM_LEN],
}

const _: () = assert!(
    core::mem::size_of::<IotracingScheduleDelayEvent>() == IOTRACING_SCHEDULE_DELAY_EVENT_SIZE
);
const _: () = assert!(
    core::mem::align_of::<IotracingScheduleDelayEvent>() == IOTRACING_SCHEDULE_DELAY_EVENT_ALIGN
);
const _: () =
    assert!(offset_of!(IotracingScheduleDelayEvent, stack) == IOTRACING_SCHEDULE_DELAY_EVENT_STACK);
const _: () =
    assert!(offset_of!(IotracingScheduleDelayEvent, ts) == IOTRACING_SCHEDULE_DELAY_EVENT_TS);
const _: () =
    assert!(offset_of!(IotracingScheduleDelayEvent, cost) == IOTRACING_SCHEDULE_DELAY_EVENT_COST);
const _: () = assert!(
    offset_of!(IotracingScheduleDelayEvent, stack_size)
        == IOTRACING_SCHEDULE_DELAY_EVENT_STACK_SIZE
);
const _: () =
    assert!(offset_of!(IotracingScheduleDelayEvent, pid) == IOTRACING_SCHEDULE_DELAY_EVENT_PID);
const _: () =
    assert!(offset_of!(IotracingScheduleDelayEvent, tid) == IOTRACING_SCHEDULE_DELAY_EVENT_TID);
const _: () =
    assert!(offset_of!(IotracingScheduleDelayEvent, cpu) == IOTRACING_SCHEDULE_DELAY_EVENT_CPU);
const _: () =
    assert!(offset_of!(IotracingScheduleDelayEvent, comm) == IOTRACING_SCHEDULE_DELAY_EVENT_COMM);

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

impl IotracingScheduleDelayEvent {
    pub const SIZE: usize = IOTRACING_SCHEDULE_DELAY_EVENT_SIZE;

    /// Decode one perf-buffer sample (padding window: see `OomEvent`).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, AbiError> {
        decode_with_padding(bytes, Self::SIZE, |b| {
            let mut stack = [0u64; IOTRACING_STACK_DEPTH];
            for (i, frame) in stack.iter_mut().enumerate() {
                *frame = u64_at(b, IOTRACING_SCHEDULE_DELAY_EVENT_STACK + i * 8);
            }
            let mut comm = [0u8; TASK_COMM_LEN];
            comm.copy_from_slice(&b[IOTRACING_SCHEDULE_DELAY_EVENT_COMM..][..TASK_COMM_LEN]);
            Self {
                stack,
                ts: u64_at(b, IOTRACING_SCHEDULE_DELAY_EVENT_TS),
                cost: u64_at(b, IOTRACING_SCHEDULE_DELAY_EVENT_COST),
                stack_size: u32_at(b, IOTRACING_SCHEDULE_DELAY_EVENT_STACK_SIZE) as i32,
                pid: u32_at(b, IOTRACING_SCHEDULE_DELAY_EVENT_PID),
                tid: u32_at(b, IOTRACING_SCHEDULE_DELAY_EVENT_TID),
                cpu: u32_at(b, IOTRACING_SCHEDULE_DELAY_EVENT_CPU),
                comm,
            }
        })
    }

    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }

    /// The filled portion of the stack (raw addresses).
    pub fn stack_frames(&self) -> &[u64] {
        let n = (self.stack_size.max(0) as usize / 8).min(IOTRACING_STACK_DEPTH);
        &self.stack[..n]
    }
}

/// Block-layer latency aggregate, ns.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IotracingLatency {
    pub cnt: u64,
    pub max_d2c: u64,
    pub sum_d2c: u64,
    pub max_q2c: u64,
    pub sum_q2c: u64,
}

const _: () = assert!(core::mem::size_of::<IotracingLatency>() == IOTRACING_LATENCY_SIZE);
const _: () = assert!(offset_of!(IotracingLatency, cnt) == IOTRACING_LATENCY_CNT);
const _: () = assert!(offset_of!(IotracingLatency, max_d2c) == IOTRACING_LATENCY_MAX_D2C);
const _: () = assert!(offset_of!(IotracingLatency, sum_d2c) == IOTRACING_LATENCY_SUM_D2C);
const _: () = assert!(offset_of!(IotracingLatency, max_q2c) == IOTRACING_LATENCY_MAX_Q2C);
const _: () = assert!(offset_of!(IotracingLatency, sum_q2c) == IOTRACING_LATENCY_SUM_Q2C);

/// One `io_source_map` value: a file's (or a direct-IO process's) totals.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IotracingIoData {
    /// Thread id (historical naming).
    pub tgid: u32,
    /// Process id (tgid).
    pub pid: u32,
    /// Kernel-encoded device (`major << 20 | minor`).
    pub dev: u32,
    /// `kiocb.ki_flags` of the last file access.
    pub flag: u32,
    pub fs_write_bytes: u64,
    pub fs_read_bytes: u64,
    pub block_write_bytes: u64,
    pub block_read_bytes: u64,
    pub inode: u64,
    pub blkcg_gq: u64,
    pub latency: IotracingLatency,
    pub comm: [u8; TASK_COMM_LEN],
    /// Dentry names, leaf first.
    pub filepath: [[u8; IOTRACING_DNAME_LEN]; IOTRACING_FILEPATH_DEPTH],
}

const _: () = assert!(core::mem::size_of::<IotracingIoData>() == IOTRACING_IO_DATA_SIZE);
const _: () = assert!(core::mem::align_of::<IotracingIoData>() == IOTRACING_IO_DATA_ALIGN);
const _: () = assert!(offset_of!(IotracingIoData, tgid) == IOTRACING_IO_DATA_TGID);
const _: () = assert!(offset_of!(IotracingIoData, pid) == IOTRACING_IO_DATA_PID);
const _: () = assert!(offset_of!(IotracingIoData, dev) == IOTRACING_IO_DATA_DEV);
const _: () = assert!(offset_of!(IotracingIoData, flag) == IOTRACING_IO_DATA_FLAG);
const _: () =
    assert!(offset_of!(IotracingIoData, fs_write_bytes) == IOTRACING_IO_DATA_FS_WRITE_BYTES);
const _: () =
    assert!(offset_of!(IotracingIoData, fs_read_bytes) == IOTRACING_IO_DATA_FS_READ_BYTES);
const _: () =
    assert!(offset_of!(IotracingIoData, block_write_bytes) == IOTRACING_IO_DATA_BLOCK_WRITE_BYTES);
const _: () =
    assert!(offset_of!(IotracingIoData, block_read_bytes) == IOTRACING_IO_DATA_BLOCK_READ_BYTES);
const _: () = assert!(offset_of!(IotracingIoData, inode) == IOTRACING_IO_DATA_INODE);
const _: () = assert!(offset_of!(IotracingIoData, blkcg_gq) == IOTRACING_IO_DATA_BLKCG_GQ);
const _: () = assert!(offset_of!(IotracingIoData, latency) == IOTRACING_IO_DATA_LATENCY);
const _: () = assert!(offset_of!(IotracingIoData, comm) == IOTRACING_IO_DATA_COMM);
const _: () = assert!(offset_of!(IotracingIoData, filepath) == IOTRACING_IO_DATA_FILEPATH);

impl IotracingIoData {
    pub const SIZE: usize = IOTRACING_IO_DATA_SIZE;

    /// An empty record (tests and fixtures).
    pub fn zeroed() -> Self {
        Self {
            tgid: 0,
            pid: 0,
            dev: 0,
            flag: 0,
            fs_write_bytes: 0,
            fs_read_bytes: 0,
            block_write_bytes: 0,
            block_read_bytes: 0,
            inode: 0,
            blkcg_gq: 0,
            latency: IotracingLatency::default(),
            comm: [0; TASK_COMM_LEN],
            filepath: [[0; IOTRACING_DNAME_LEN]; IOTRACING_FILEPATH_DEPTH],
        }
    }

    /// Decode one map value (exact length: map values are not padded).
    pub fn from_le_bytes(b: &[u8]) -> Result<Self, AbiError> {
        if b.len() != Self::SIZE {
            return Err(AbiError::BadSampleLength {
                expected: Self::SIZE,
                got: b.len(),
            });
        }
        let lat = IOTRACING_IO_DATA_LATENCY;
        let mut out = Self {
            tgid: u32_at(b, IOTRACING_IO_DATA_TGID),
            pid: u32_at(b, IOTRACING_IO_DATA_PID),
            dev: u32_at(b, IOTRACING_IO_DATA_DEV),
            flag: u32_at(b, IOTRACING_IO_DATA_FLAG),
            fs_write_bytes: u64_at(b, IOTRACING_IO_DATA_FS_WRITE_BYTES),
            fs_read_bytes: u64_at(b, IOTRACING_IO_DATA_FS_READ_BYTES),
            block_write_bytes: u64_at(b, IOTRACING_IO_DATA_BLOCK_WRITE_BYTES),
            block_read_bytes: u64_at(b, IOTRACING_IO_DATA_BLOCK_READ_BYTES),
            inode: u64_at(b, IOTRACING_IO_DATA_INODE),
            blkcg_gq: u64_at(b, IOTRACING_IO_DATA_BLKCG_GQ),
            latency: IotracingLatency {
                cnt: u64_at(b, lat + IOTRACING_LATENCY_CNT),
                max_d2c: u64_at(b, lat + IOTRACING_LATENCY_MAX_D2C),
                sum_d2c: u64_at(b, lat + IOTRACING_LATENCY_SUM_D2C),
                max_q2c: u64_at(b, lat + IOTRACING_LATENCY_MAX_Q2C),
                sum_q2c: u64_at(b, lat + IOTRACING_LATENCY_SUM_Q2C),
            },
            ..Self::zeroed()
        };
        out.comm
            .copy_from_slice(&b[IOTRACING_IO_DATA_COMM..][..TASK_COMM_LEN]);
        for (i, seg) in out.filepath.iter_mut().enumerate() {
            seg.copy_from_slice(
                &b[IOTRACING_IO_DATA_FILEPATH + i * IOTRACING_DNAME_LEN..][..IOTRACING_DNAME_LEN],
            );
        }
        Ok(out)
    }

    pub fn comm_str(&self) -> Cow<'_, str> {
        comm_str(&self.comm)
    }

    /// Device major / minor (kernel encoding `major << 20 | minor`).
    pub fn major_minor(&self) -> (u32, u32) {
        (self.dev >> 20 & 0xfff, self.dev & 0xfffff)
    }

    /// The IO bypassed the page cache.
    pub fn is_direct(&self) -> bool {
        self.inode == 0 || self.flag & IOCB_DIRECT != 0
    }

    /// Absolute path rebuilt from the dentry walk; empty without an inode
    /// or without a walked dentry (an inode first seen at the block layer,
    /// e.g. writeback), rather than a misleading "/".
    pub fn path_name(&self) -> String {
        if self.inode == 0 {
            return String::new();
        }
        let names: Vec<String> = self
            .filepath
            .iter()
            .rev()
            .map(|seg| {
                let end = seg.iter().position(|&c| c == 0).unwrap_or(seg.len());
                String::from_utf8_lossy(&seg[..end]).trim().to_string()
            })
            .filter(|s| !s.is_empty() && s != "/")
            .collect();
        if names.is_empty() {
            return String::new();
        }
        format!("/{}", names.join("/"))
    }
}

/// Self-monitoring counters for the iotracing probe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IotracingProbeStats {
    pub lost_samples: u64,
    pub malformed_samples: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_schedule_delay_event() {
        let mut b = vec![0u8; IotracingScheduleDelayEvent::SIZE];
        b[..8].copy_from_slice(&0xffff_ffff_8100_0010u64.to_le_bytes());
        b[8..16].copy_from_slice(&0xffff_ffff_8100_0020u64.to_le_bytes());
        b[IOTRACING_SCHEDULE_DELAY_EVENT_COST..][..8]
            .copy_from_slice(&250_000_000u64.to_le_bytes());
        b[IOTRACING_SCHEDULE_DELAY_EVENT_STACK_SIZE..][..4].copy_from_slice(&16i32.to_le_bytes());
        b[IOTRACING_SCHEDULE_DELAY_EVENT_PID..][..4].copy_from_slice(&4242u32.to_le_bytes());
        b[IOTRACING_SCHEDULE_DELAY_EVENT_COMM..][..3].copy_from_slice(b"dd\0");
        let ev = IotracingScheduleDelayEvent::from_le_bytes(&b).unwrap();
        assert_eq!(ev.cost, 250_000_000);
        assert_eq!(ev.pid, 4242);
        assert_eq!(ev.comm_str(), "dd");
        assert_eq!(
            ev.stack_frames(),
            &[0xffff_ffff_8100_0010, 0xffff_ffff_8100_0020]
        );
        assert!(IotracingScheduleDelayEvent::from_le_bytes(&b[..100]).is_err());
    }

    #[test]
    fn decodes_io_data_and_rebuilds_the_path() {
        let mut b = vec![0u8; IotracingIoData::SIZE];
        b[IOTRACING_IO_DATA_PID..][..4].copy_from_slice(&77u32.to_le_bytes());
        b[IOTRACING_IO_DATA_DEV..][..4].copy_from_slice(&((8u32 << 20) | 1).to_le_bytes());
        b[IOTRACING_IO_DATA_INODE..][..8].copy_from_slice(&1234u64.to_le_bytes());
        b[IOTRACING_IO_DATA_BLOCK_WRITE_BYTES..][..8].copy_from_slice(&4096u64.to_le_bytes());
        b[IOTRACING_IO_DATA_LATENCY + IOTRACING_LATENCY_CNT..][..8]
            .copy_from_slice(&2u64.to_le_bytes());
        for (i, name) in [&b"data.log"[..], b"mysql", b"var", b"/"]
            .iter()
            .enumerate()
        {
            b[IOTRACING_IO_DATA_FILEPATH + i * IOTRACING_DNAME_LEN..][..name.len()]
                .copy_from_slice(name);
        }
        let io = IotracingIoData::from_le_bytes(&b).unwrap();
        assert_eq!(io.pid, 77);
        assert_eq!(io.major_minor(), (8, 1));
        assert_eq!(io.block_write_bytes, 4096);
        assert_eq!(io.latency.cnt, 2);
        assert_eq!(io.path_name(), "/var/mysql/data.log");
        assert!(!io.is_direct());
        assert!(IotracingIoData::from_le_bytes(&b[..375]).is_err());

        let direct = IotracingIoData {
            flag: IOCB_DIRECT,
            ..io
        };
        assert!(direct.is_direct());
        assert_eq!(IotracingIoData { inode: 0, ..io }.path_name(), "");
        let unwalked = IotracingIoData {
            filepath: [[0; IOTRACING_DNAME_LEN]; IOTRACING_FILEPATH_DEPTH],
            ..io
        };
        assert_eq!(unwalked.path_name(), "", "inode without a dentry walk");
    }
}
