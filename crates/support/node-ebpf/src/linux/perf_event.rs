//! `perf_event_open` for CPU sampling events (shared by the feasibility
//! probe and the on-CPU sampler).

use std::os::raw::{c_int, c_ulong};

use crate::BpfError;

/// Minimal `struct perf_event_attr` (uapi `linux/perf_event.h`); libc
/// ≥ 0.2.170 no longer exports it. Field offsets match the kernel ABI; the
/// trailing reserved words pad to the full 128 bytes so the kernel's size
/// check (`>= PERF_ATTR_SIZE_VER0`) passes on every supported kernel.
#[repr(C)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    /// `sample_period` or, with the `freq` flag, `sample_freq`.
    sample_period_or_freq: u64,
    sample_type: u64,
    read_format: u64,
    /// `disabled..sigtrap` bitfield word.
    flags: u64,
    wakeup: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    reserved: [u64; 6],
}

const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
const PERF_TYPE_SOFTWARE: u32 = 1;
const PERF_COUNT_SW_CPU_CLOCK: u64 = 0;
const PERF_FLAG_FD_CLOEXEC: c_ulong = 1 << 3;
/// `attr.freq` bit in the flags word.
const ATTR_FLAG_FREQ: u64 = 1 << 10;
#[cfg(target_arch = "x86_64")]
const SYS_PERF_EVENT_OPEN: libc::c_long = 298;
#[cfg(target_arch = "aarch64")]
const SYS_PERF_EVENT_OPEN: libc::c_long = 241;

/// How often a CPU-clock event fires.
#[derive(Debug, Clone, Copy)]
pub enum Sampling {
    /// Every `n` events (`n` = 1: every tick).
    Period(u64),
    /// `hz` samples per second.
    Frequency(u64),
}

/// The event a CPU sampler counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuEvent {
    /// `PERF_COUNT_HW_CPU_CYCLES` (PMU; absent in many VMs).
    HardwareCycles,
    /// `PERF_COUNT_SW_CPU_CLOCK` (hrtimer; always available).
    SoftwareCpuClock,
}

impl CpuEvent {
    /// Stable name (`cpu_cycles` / `cpu_clock`, perf's event names).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HardwareCycles => "cpu_cycles",
            Self::SoftwareCpuClock => "cpu_clock",
        }
    }

    fn type_config(self) -> (u32, u64) {
        match self {
            Self::HardwareCycles => (PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES),
            Self::SoftwareCpuClock => (PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK),
        }
    }
}

/// Open a software `cpu_clock` event for `pid` (-1: all) on `cpu` (-1:
/// any). The returned fd is owned by the caller (libbpf perf-event links
/// close it on detach).
pub fn open_software_cpu_clock(
    pid: libc::pid_t,
    cpu: c_int,
    sampling: Sampling,
) -> Result<c_int, BpfError> {
    open_cpu_event(CpuEvent::SoftwareCpuClock, pid, cpu, sampling)
}

/// Open `event` for `pid` (-1: all) on `cpu` (-1: any); the fd is owned by
/// the caller.
pub fn open_cpu_event(
    event: CpuEvent,
    pid: libc::pid_t,
    cpu: c_int,
    sampling: Sampling,
) -> Result<c_int, BpfError> {
    // SAFETY: attr is zero-initialized and fully written before the
    // syscall; perf_event_open has no libc wrapper on every arch.
    let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
    (attr.type_, attr.config) = event.type_config();
    attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
    match sampling {
        Sampling::Period(n) => attr.sample_period_or_freq = n,
        Sampling::Frequency(hz) => {
            attr.sample_period_or_freq = hz;
            attr.flags |= ATTR_FLAG_FREQ;
        }
    }
    let fd = unsafe {
        libc::syscall(
            SYS_PERF_EVENT_OPEN,
            &mut attr,
            pid,
            cpu,
            -1 as c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    } as c_int;
    if fd < 0 {
        return Err(BpfError::KernelFeatureMissing {
            detail: format!(
                "perf_event_open({}) failed: {}",
                event.as_str(),
                std::io::Error::last_os_error()
            ),
        });
    }
    Ok(fd)
}

/// Online CPU ids (`/sys/devices/system/cpu/online`).
pub fn online_cpus() -> Vec<c_int> {
    let list = std::fs::read_to_string("/sys/devices/system/cpu/online").unwrap_or_default();
    let mut out = Vec::new();
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.parse::<c_int>(), b.parse::<c_int>()) {
                    out.extend(a..=b);
                }
            }
            None => out.extend(part.parse::<c_int>().ok()),
        }
    }
    out
}
