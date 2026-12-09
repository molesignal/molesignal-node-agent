//! iotracing: per-process / per-file IO attribution over a trace window,
//! used by the on-demand tool and the AutoTracing rule ([`rule`]).
//!
//! A session attaches the iotracing BPF programs for a fixed window,
//! keeps the most recent `io_schedule` sleeps above the threshold (with
//! symbolized stacks), then detaches and reduces `io_source_map` into a
//! snapshot: the top processes by block IO, each with its top
//! files (`process_file_io_stats`), plus `io_schedule_timeout_stacks`.
//! The on-demand tool (`crate::tools`) and the rule share the session,
//! the aggregation and the body.
//!
//! The process name is the kernel comm, not `/proc/<pid>/cmdline` (which
//! can carry secrets); ties in the top-N ordering break by pid / inode so
//! output is deterministic.

pub mod rule;

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use node_ebpf::abi::{IOTRACING_FILTER_DEVS, IotracingIoData, IotracingScheduleDelayEvent};
use serde_json::{Value, json};

use crate::softirq_tracing::StackSymbolizer;

/// Stack depth kept per stall.
const STALL_STACK_DEPTH: usize = 16;

/// Session knobs (tool flags).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IotracingOptions {
    /// Trace window (`--duration`, default 8 s).
    pub duration: Duration,
    /// Devices to trace, `(major, minor)`; empty: all.
    pub devices: Vec<(u32, u32)>,
    /// Most recent stalls kept (`--max-stack`).
    pub max_stack: usize,
    /// Top processes reported (`--max-process`).
    pub max_process: usize,
    /// Top files per process reported (`--max-files-per-process`).
    pub max_files_per_process: usize,
    /// `io_schedule` sleeps above this are stalls (`--schedule-threshold`).
    pub schedule_threshold: Duration,
}

impl Default for IotracingOptions {
    fn default() -> Self {
        Self {
            duration: Duration::from_secs(8),
            devices: Vec::new(),
            max_stack: 10,
            max_process: 10,
            max_files_per_process: 5,
            schedule_threshold: Duration::from_millis(100),
        }
    }
}

impl IotracingOptions {
    pub fn validate(&self) -> Result<(), String> {
        if self.duration.as_secs() == 0 {
            return Err("iotracing needs a duration of at least 1 s".into());
        }
        if self.schedule_threshold.is_zero() {
            return Err("schedule threshold must be greater than zero".into());
        }
        if self.devices.len() > IOTRACING_FILTER_DEVS {
            return Err(format!("at most {IOTRACING_FILTER_DEVS} devices"));
        }
        for &(major, minor) in &self.devices {
            if major > 0xfff || minor > 0xfffff {
                return Err(format!("device {major}:{minor} out of range"));
            }
        }
        Ok(())
    }

    /// Kernel encoding `major << 20 | minor` of the device filter.
    pub fn encoded_devices(&self) -> Vec<u32> {
        self.devices
            .iter()
            .map(|&(major, minor)| (major & 0xfff) << 20 | minor)
            .collect()
    }
}

/// `major:minor[,major:minor...]` (`--device`).
pub fn parse_devices(list: &str) -> Result<Vec<(u32, u32)>, String> {
    let mut out = Vec::new();
    for spec in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (major, minor) = spec
            .split_once(':')
            .ok_or_else(|| format!("invalid device format: {spec}"))?;
        let major: u32 = major
            .trim()
            .parse()
            .map_err(|_| format!("invalid major number {major:?}"))?;
        let minor: u32 = minor
            .trim()
            .parse()
            .map_err(|_| format!("invalid minor number {minor:?}"))?;
        if major > 0xfff {
            return Err(format!("major number {major} exceeds max {}", 0xfff));
        }
        if minor > 0xfffff {
            return Err(format!("minor number {minor} exceeds max {}", 0xfffff));
        }
        out.push((major, minor));
    }
    if out.len() > IOTRACING_FILTER_DEVS {
        return Err(format!(
            "too many devices specified (max {IOTRACING_FILTER_DEVS}), got {}",
            out.len()
        ));
    }
    Ok(out)
}

/// The BPF side of a session (narrow port; [`IotracingProbe`] on Linux).
///
/// [`IotracingProbe`]: node_ebpf::linux::IotracingProbe
pub trait IotracingSource: Send {
    /// Read pending stall samples.
    fn poll(&mut self) -> Result<(), String>;
    fn take_stalls(&mut self) -> Vec<IotracingScheduleDelayEvent>;
    /// Detach and dump the per-file records.
    fn finish(&mut self) -> Result<Vec<IotracingIoData>, String>;
    fn lost_samples(&self) -> u64;
}

#[cfg(target_os = "linux")]
impl IotracingSource for node_ebpf::linux::IotracingProbe {
    fn poll(&mut self) -> Result<(), String> {
        node_ebpf::linux::IotracingProbe::poll(self, 0).map_err(|e| e.to_string())
    }
    fn take_stalls(&mut self) -> Vec<IotracingScheduleDelayEvent> {
        node_ebpf::linux::IotracingProbe::take_stalls(self)
    }
    fn finish(&mut self) -> Result<Vec<IotracingIoData>, String> {
        self.detach();
        self.dump().map_err(|e| e.to_string())
    }
    fn lost_samples(&self) -> u64 {
        self.stats().lost_samples
    }
}

/// Attach the real probe for `options` (Linux only).
pub fn attach_probe(options: &IotracingOptions) -> Result<Box<dyn IotracingSource>, String> {
    #[cfg(target_os = "linux")]
    {
        let probe = node_ebpf::linux::IotracingProbe::attach(&node_ebpf::linux::IotracingConfig {
            devices: options.encoded_devices(),
            schedule_threshold_ns: options.schedule_threshold.as_nanos() as u64,
        })
        .map_err(|e| format!("attach iotracing: {e}"))?;
        Ok(Box::new(probe))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = options;
        Err("iotracing needs Linux (eBPF)".into())
    }
}

/// Process / device names for the snapshot.
pub trait IoResolver: Send + Sync {
    fn process_comm(&self, pid: u32) -> Option<String>;
    /// Hostname of the process's UTS namespace (container hostname).
    fn hostname(&self, pid: u32) -> Option<String>;
    fn block_device_name(&self, major: u32, minor: u32) -> Option<String>;
}

/// [`IoResolver`] over the platform.
pub struct PlatformResolver(pub Arc<dyn node_platform::Platform>);

impl IoResolver for PlatformResolver {
    fn process_comm(&self, pid: u32) -> Option<String> {
        self.0.process_comm(pid)
    }
    fn hostname(&self, pid: u32) -> Option<String> {
        self.0.process_hostname(pid)
    }
    fn block_device_name(&self, major: u32, minor: u32) -> Option<String> {
        self.0.block_device_name(major, minor)
    }
}

/// One stall as json.
pub fn stall_json(
    ev: &IotracingScheduleDelayEvent,
    resolver: &dyn IoResolver,
    symbolizer: &dyn StackSymbolizer,
) -> Value {
    json!({
        "pid": ev.pid,
        "comm": ev.comm_str(),
        "container_hostname": resolver.hostname(ev.pid).unwrap_or_default(),
        "schedule_latency_us": ev.cost / 1000,
        "stack": symbolizer.resolve(ev.stack_frames(), STALL_STACK_DEPTH),
    })
}

/// Top-N reduction of `io_source_map` into `process_file_io_stats`
/// (rates are bytes per second over `window_secs`).
pub fn aggregate(
    records: &[IotracingIoData],
    options: &IotracingOptions,
    window_secs: u64,
    resolver: &dyn IoResolver,
) -> Vec<Value> {
    let window = window_secs.max(1);
    let block = |r: &IotracingIoData| r.block_write_bytes + r.block_read_bytes;
    let mut groups: BTreeMap<u32, Vec<&IotracingIoData>> = BTreeMap::new();
    for record in records {
        groups.entry(record.pid).or_default().push(record);
    }
    let mut groups: Vec<(u32, u64, Vec<&IotracingIoData>)> = groups
        .into_iter()
        .map(|(pid, files)| (pid, files.iter().map(|r| block(r)).sum(), files))
        .collect();
    groups.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    groups.truncate(options.max_process);

    groups
        .into_iter()
        .map(|(pid, _, mut files)| {
            files.sort_by(|a, b| block(b).cmp(&block(a)).then(a.inode.cmp(&b.inode)).then(a.dev.cmp(&b.dev)));
            let (mut read, mut write, mut dread, mut dwrite) = (0u64, 0u64, 0u64, 0u64);
            let mut file_stats = Vec::new();
            for (i, r) in files.iter().enumerate() {
                let (rbps, wbps) = (r.fs_read_bytes / window, r.fs_write_bytes / window);
                let (drbps, dwbps) = (r.block_read_bytes / window, r.block_write_bytes / window);
                read += rbps;
                write += wbps;
                dread += drbps;
                dwrite += dwbps;
                if i >= options.max_files_per_process {
                    continue;
                }
                let lat = &r.latency;
                let (q2c, d2c, max_q2c, max_d2c) = if lat.cnt > 0 {
                    (lat.sum_q2c / (lat.cnt * 1000), lat.sum_d2c / (lat.cnt * 1000), lat.max_q2c / 1000, lat.max_d2c / 1000)
                } else {
                    (0, 0, 0, 0)
                };
                let (major, minor) = r.major_minor();
                file_stats.push(json!({
                    "major": major,
                    "minor": minor,
                    "dev_name": resolver.block_device_name(major, minor).unwrap_or_else(|| "n/a".into()),
                    "inode": r.inode,
                    "path": r.path_name(),
                    "is_direct": r.is_direct(),
                    "fs_read_bps": rbps,
                    "fs_write_bps": wbps,
                    "disk_read_bps": drbps,
                    "disk_write_bps": dwbps,
                    "q2c_us": q2c,
                    "d2c_us": d2c,
                    "max_q2c_us": max_q2c,
                    "max_d2c_us": max_d2c,
                }));
            }
            let comm = resolver
                .process_comm(pid)
                .unwrap_or_else(|| files.first().map(|r| r.comm_str().into_owned()).unwrap_or_default());
            json!({
                "pid": pid,
                "comm": comm,
                "container_hostname": resolver.hostname(pid).unwrap_or_default(),
                "total_fs_read_bps": read,
                "total_fs_write_bps": write,
                "total_disk_read_bps": dread,
                "total_disk_write_bps": dwrite,
                "total_files": file_stats,
                "total_file_count": files.len(),
            })
        })
        .collect()
}

/// The snapshot body.
pub fn snapshot_body(processes: Vec<Value>, stalls: Vec<Value>) -> Value {
    json!({
        "process_file_io_stats": processes,
        "io_schedule_timeout_stacks": stalls,
    })
}

/// A running trace window.
pub struct IotracingSession {
    source: Box<dyn IotracingSource>,
    options: IotracingOptions,
    stalls: VecDeque<Value>,
    started: Instant,
}

impl IotracingSession {
    pub fn new(source: Box<dyn IotracingSource>, options: IotracingOptions) -> Self {
        Self {
            source,
            options,
            stalls: VecDeque::new(),
            started: Instant::now(),
        }
    }

    pub fn options(&self) -> &IotracingOptions {
        &self.options
    }

    /// The window is over.
    pub fn due(&self) -> bool {
        self.started.elapsed() >= self.options.duration
    }

    /// Read stalls, keeping the most recent `max_stack`.
    pub fn poll(
        &mut self,
        resolver: &dyn IoResolver,
        symbolizer: &dyn StackSymbolizer,
    ) -> Result<(), String> {
        self.source.poll()?;
        for ev in self.source.take_stalls() {
            if self.options.max_stack == 0 {
                continue;
            }
            if self.stalls.len() == self.options.max_stack {
                self.stalls.pop_front();
            }
            self.stalls.push_back(stall_json(&ev, resolver, symbolizer));
        }
        Ok(())
    }

    /// Detach, dump and reduce into the snapshot body; also returns the
    /// lost stall samples.
    pub fn finish(
        mut self,
        resolver: &dyn IoResolver,
        symbolizer: &dyn StackSymbolizer,
    ) -> Result<(Value, u64), String> {
        self.poll(resolver, symbolizer)?;
        let records = self.source.finish()?;
        self.poll(resolver, symbolizer)?;
        let processes = aggregate(
            &records,
            &self.options,
            self.options.duration.as_secs(),
            resolver,
        );
        let lost = self.source.lost_samples();
        Ok((
            snapshot_body(processes, self.stalls.into_iter().collect()),
            lost,
        ))
    }
}

/// Human-readable byte count (`0B`, `1.5KB`, `12MB`, ...).
pub fn format_bytes(n: u64) -> String {
    if n == 0 {
        return "0B".into();
    }
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut value = n as f64;
    let mut i = 0;
    while value >= 1024.0 && i < UNITS.len() - 1 {
        value /= 1024.0;
        i += 1;
    }
    if value < 10.0 && i > 0 {
        format!("{value:.1}{}", UNITS[i])
    } else {
        format!("{value:.0}{}", UNITS[i])
    }
}

/// Text rendering of a snapshot: a per-process summary table, then a
/// per-file block for each process.
pub fn snapshot_text(body: &Value) -> String {
    let u = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let empty = Vec::new();
    let processes = body
        .get("process_file_io_stats")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let mut out = String::new();
    out += "PID      COMMAND              FS_READ FS_WRITE DISK_READ DISK_WRITE FILES\n";
    out += "=======  ==================== ======= ======== ========= ========== =====\n";
    for p in processes {
        let comm = s(p, "comm");
        let comm = if comm.len() > 20 {
            format!(
                "{}...",
                &comm[..comm.char_indices().nth(17).map_or(comm.len(), |(i, _)| i)]
            )
        } else {
            format!("{comm:<20}")
        };
        out += &format!(
            "{:<7}  {} {:>7} {:>8} {:>9} {:>10} {:>5}\n",
            u(p, "pid"),
            comm,
            format_bytes(u(p, "total_fs_read_bps")),
            format_bytes(u(p, "total_fs_write_bps")),
            format_bytes(u(p, "total_disk_read_bps")),
            format_bytes(u(p, "total_disk_write_bps")),
            u(p, "total_file_count")
        );
    }
    out.push('\n');
    for p in processes {
        out += "===========================================================================\n";
        out += &format!(
            "PID: {:<7} TOTAL_IO: R={} W={}  FILES: {}\n",
            u(p, "pid"),
            format_bytes(u(p, "total_fs_read_bps")),
            format_bytes(u(p, "total_fs_write_bps")),
            u(p, "total_file_count")
        );
        out += &format!("COMMAND: {:<20}\n", s(p, "comm"));
        out += "-----------------------------------\n";
        out += "DEVICE  FS_READ FS_WRITE DISK_READ DISK_WRITE   LATENCY(us)                         FILE/INODE\n";
        for f in p
            .get("total_files")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
        {
            let mut path = s(f, "path");
            if f.get("is_direct").and_then(Value::as_bool).unwrap_or(false) {
                path = if path.is_empty() {
                    "[direct IO]".into()
                } else {
                    format!("{path} [direct IO]")
                };
            }
            let line = format!(
                "{:<7} {:>7} {:>8} {:>9} {:>9}   q2c={:<4} max_q2c={:<4} d2c={:<4} max_d2c={:<4} {}",
                format!("[{}:{}]", u(f, "major"), u(f, "minor")),
                format!("{}B", u(f, "fs_read_bps")),
                format!("{}B", u(f, "fs_write_bps")),
                format!("{}B", u(f, "disk_read_bps")),
                format!("{}B", u(f, "disk_write_bps")),
                u(f, "q2c_us"),
                u(f, "max_q2c_us"),
                u(f, "d2c_us"),
                u(f, "max_d2c_us"),
                path
            );
            let inode = u(f, "inode");
            out += &if inode == 0 {
                format!("{line}\n")
            } else {
                format!("{line} ({inode})\n")
            };
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
pub(crate) mod tests;
