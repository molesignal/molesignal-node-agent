//! RAII-owned iotracing probe: per-file / per-process IO attribution over
//! a trace window (dumped from `io_source_map` after [`IotracingProbe::detach`])
//! and `io_schedule` sleeps above a threshold (perf buffer, while attached).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, PerfBuffer, PerfBufferBuilder, ProgramMut};

use super::{iotracing_skel, map_attach_err, map_load_err, skeleton_storage};
use crate::BpfError;
use crate::abi::{
    IOTRACING_FILTER_DEVS, IotracingIoData, IotracingProbeStats, IotracingScheduleDelayEvent,
};

/// What to trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IotracingConfig {
    /// Kernel-encoded devices (`major << 20 | minor`); empty: all.
    pub devices: Vec<u32>,
    /// Report `io_schedule` sleeps longer than this.
    pub schedule_threshold_ns: u64,
}

/// Filesystem hooks per filesystem: (fs, read_iter, write_iter, page_mkwrite).
const FS_HOOKS: [(&str, &str, &str, &str); 2] = [
    (
        "ext4",
        "ext4_file_read_iter",
        "ext4_file_write_iter",
        "ext4_page_mkwrite",
    ),
    (
        "xfs",
        "xfs_file_read_iter",
        "xfs_file_write_iter",
        "xfs_filemap_page_mkwrite",
    ),
];

/// Block-layer attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockHooks {
    /// `block_rq_issue` / `block_rq_complete` raw tracepoints (5.11+).
    Tracepoints,
    /// `rq_qos_issue` / `rq_qos_done` kprobes on older kernels (only queues with an
    /// rq_qos policy, e.g. wbt).
    RqQos,
}

/// Running kernel release at least `major.minor`.
fn kernel_at_least(major: u32, minor: u32) -> bool {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut parts = release
        .trim()
        .split(['.', '-'])
        .map(|p| p.parse::<u32>().unwrap_or(0));
    let version = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    version >= (major, minor)
}

/// Which of `names` are functions in `/proc/kallsyms` (avoids libbpf
/// attach noise for symbols that do not exist).
fn kallsyms_functions(names: &[&'static str]) -> Vec<&'static str> {
    let content = std::fs::read_to_string("/proc/kallsyms").unwrap_or_default();
    names
        .iter()
        .copied()
        .filter(|name| {
            content.lines().any(|l| {
                let mut f = l.split_whitespace();
                let (_, kind, sym) = (f.next(), f.next(), f.next());
                matches!(kind, Some("T" | "t")) && sym == Some(*name)
            })
        })
        .collect()
}

/// Filesystems registered with the kernel (`/proc/filesystems`).
fn registered_filesystems() -> Vec<String> {
    std::fs::read_to_string("/proc/filesystems")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().last().map(str::to_string))
        .collect()
}

fn attach_first(prog: &ProgramMut<'_>, name: &str, symbols: &[&str]) -> Result<Link, BpfError> {
    let mut last = None;
    for symbol in symbols {
        match prog.attach_kprobe(false, *symbol) {
            Ok(link) => return Ok(link),
            Err(e) => last = Some((symbol, e)),
        }
    }
    let (symbol, e) = last.expect("at least one symbol");
    Err(map_attach_err(name, &format!("kprobe/{symbol}"), e))
}

/// Loaded and attached iotracing programs (perf buffer stops first, then
/// links, then the skeleton).
pub struct IotracingProbe {
    perf: Option<PerfBuffer<'static>>,
    links: Vec<Link>,
    skel: iotracing_skel::IotracingSkel<'static>,
    stalls: Arc<Mutex<Vec<IotracingScheduleDelayEvent>>>,
    stats: Arc<Mutex<IotracingProbeStats>>,
    filesystems: Vec<String>,
    block_hooks: BlockHooks,
    malformed_entries: u64,
}

impl IotracingProbe {
    /// Load `bpf/iotracing.bpf.o` with the device filter and threshold
    /// patched in, attach the block-layer, page-cache, filesystem (ext4 /
    /// xfs, when registered) and io_schedule hooks.
    pub fn attach(config: &IotracingConfig) -> Result<Self, BpfError> {
        if config.devices.len() > IOTRACING_FILTER_DEVS {
            return Err(BpfError::KernelFeatureMissing {
                detail: format!("iotracing: at most {IOTRACING_FILTER_DEVS} devices"),
            });
        }
        let mut builder = iotracing_skel::IotracingSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("iotracing.bpf.o", e))?;
        {
            let rodata = open.maps.rodata_data.as_deref_mut().ok_or_else(|| {
                BpfError::KernelFeatureMissing {
                    detail: "iotracing: .rodata is not mmapped".into(),
                }
            })?;
            for (slot, dev) in rodata.filter_dev_ids.iter_mut().zip(&config.devices) {
                *slot = *dev;
            }
            rodata.filter_dev_count = config.devices.len() as u32;
            rodata.filter_event_timeout = config.schedule_threshold_ns;
        }
        let skel = open
            .load()
            .map_err(|e| map_load_err("iotracing.bpf.o", e))?;

        let progs = &skel.progs;
        let mut links = Vec::new();
        // kretprobes before their kprobes: an entry recorded without a
        // return probe would linger in io_schedule_stack.
        for (prog, name, symbol) in [
            (
                &progs.iotracing_io_schedule_ret,
                "iotracing_io_schedule_ret",
                "io_schedule",
            ),
            (
                &progs.iotracing_io_schedule_timeout_ret,
                "iotracing_io_schedule_timeout_ret",
                "io_schedule_timeout",
            ),
        ] {
            links.push(
                prog.attach_kprobe(true, symbol)
                    .map_err(|e| map_attach_err(name, &format!("kretprobe/{symbol}"), e))?,
            );
        }
        for (prog, name, symbol) in [
            (
                &progs.iotracing_io_schedule,
                "iotracing_io_schedule",
                "io_schedule",
            ),
            (
                &progs.iotracing_io_schedule_timeout,
                "iotracing_io_schedule_timeout",
                "io_schedule_timeout",
            ),
            (
                &progs.iotracing_filemap_fault,
                "iotracing_filemap_fault",
                "filemap_fault",
            ),
        ] {
            links.push(
                prog.attach_kprobe(false, symbol)
                    .map_err(|e| map_attach_err(name, &format!("kprobe/{symbol}"), e))?,
            );
        }
        // Block layer: the request tracepoints on 5.11+ (request as the
        // first argument, every blk-mq request); older kernels fall back to
        // the rq_qos hooks (static inline wrappers around the
        // __-prefixed functions on newer kernels).
        let block_hooks = if kernel_at_least(5, 11) {
            for (prog, name, tp) in [
                (
                    &progs.iotracing_block_rq_issue,
                    "iotracing_block_rq_issue",
                    "block_rq_issue",
                ),
                (
                    &progs.iotracing_block_rq_complete,
                    "iotracing_block_rq_complete",
                    "block_rq_complete",
                ),
            ] {
                links.push(
                    prog.attach_raw_tracepoint(tp)
                        .map_err(|e| map_attach_err(name, &format!("raw_tp/{tp}"), e))?,
                );
            }
            BlockHooks::Tracepoints
        } else {
            let syms = kallsyms_functions(&[
                "rq_qos_issue",
                "__rq_qos_issue",
                "rq_qos_done",
                "__rq_qos_done",
            ]);
            let pick = |plain: &'static str, under: &'static str| {
                if syms.contains(&plain) { plain } else { under }
            };
            links.push(attach_first(
                &progs.iotracing_rq_qos_issue,
                "iotracing_rq_qos_issue",
                &[pick("rq_qos_issue", "__rq_qos_issue")],
            )?);
            links.push(attach_first(
                &progs.iotracing_rq_qos_done,
                "iotracing_rq_qos_done",
                &[pick("rq_qos_done", "__rq_qos_done")],
            )?);
            BlockHooks::RqQos
        };

        let registered = registered_filesystems();
        let mut filesystems = Vec::new();
        for (fs, read_iter, write_iter, mkwrite) in FS_HOOKS {
            if !registered.iter().any(|r| r == fs) {
                continue;
            }
            let attached: Vec<Link> = [
                (&progs.iotracing_file_read_iter, read_iter),
                (&progs.iotracing_file_write_iter, write_iter),
                (&progs.iotracing_page_mkwrite, mkwrite),
            ]
            .into_iter()
            .filter_map(|(prog, symbol)| prog.attach_kprobe(false, symbol).ok())
            .collect();
            if !attached.is_empty() {
                filesystems.push(fs.to_string());
                links.extend(attached);
            }
        }

        let stalls = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(IotracingProbeStats::default()));
        let sample_stalls = Arc::clone(&stalls);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);
        let perf = PerfBufferBuilder::new(&skel.maps.iodelay_perf_events)
            .sample_cb(
                move |_cpu, data| match IotracingScheduleDelayEvent::from_le_bytes(data) {
                    Ok(ev) => sample_stalls.lock().unwrap().push(ev),
                    Err(_) => sample_stats.lock().unwrap().malformed_samples += 1,
                },
            )
            .lost_cb(move |_cpu, count| lost_stats.lock().unwrap().lost_samples += count)
            .build()
            .map_err(|e| map_load_err("iotracing perf buffer", e))?;

        Ok(Self {
            perf: Some(perf),
            links,
            skel,
            stalls,
            stats,
            filesystems,
            block_hooks,
            malformed_entries: 0,
        })
    }

    /// Filesystems whose page-cache hooks are attached.
    pub fn filesystems(&self) -> &[String] {
        &self.filesystems
    }

    /// Which block-layer hooks are attached.
    pub fn block_hooks(&self) -> BlockHooks {
        self.block_hooks
    }

    /// Read the perf buffer for up to `timeout_ms`.
    pub fn poll(&mut self, timeout_ms: u64) -> Result<(), BpfError> {
        match &self.perf {
            Some(perf) => perf
                .poll(Duration::from_millis(timeout_ms))
                .map_err(|e| map_load_err("poll", e)),
            None => Ok(()),
        }
    }

    /// Schedule-delay samples read so far.
    pub fn take_stalls(&mut self) -> Vec<IotracingScheduleDelayEvent> {
        std::mem::take(&mut *self.stalls.lock().unwrap())
    }

    pub fn stats(&self) -> IotracingProbeStats {
        self.stats.lock().unwrap().clone()
    }

    /// Stop tracing: drain the perf buffer once, then drop every link so
    /// `io_source_map` stops changing before [`dump`](Self::dump).
    pub fn detach(&mut self) {
        let _ = self.poll(0);
        self.links.clear();
    }

    /// Dump `io_source_map` (call after [`detach`](Self::detach)).
    pub fn dump(&mut self) -> Result<Vec<IotracingIoData>, BpfError> {
        let map = &self.skel.maps.io_source_map;
        let mut out = Vec::new();
        for key in map.keys() {
            let Some(value) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("io_source_map", e))?
            else {
                continue;
            };
            match IotracingIoData::from_le_bytes(&value) {
                Ok(io) => out.push(io),
                Err(_) => self.malformed_entries += 1,
            }
        }
        Ok(out)
    }

    /// Map values whose length broke the locked ABI.
    pub fn malformed_entries(&self) -> u64 {
        self.malformed_entries
    }
}

impl Drop for IotracingProbe {
    fn drop(&mut self) {
        self.perf.take();
        self.links.clear();
    }
}
