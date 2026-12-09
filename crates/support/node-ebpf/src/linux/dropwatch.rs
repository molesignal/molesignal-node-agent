//! RAII-owned `dropwatch` probe: packet-drop reporting from the software
//! path (`tracepoint skb/kfree_skb`, kernel drop reason when v5.17+
//! exposes it) and the hardware path (raw tracepoint `devlink_trap_report`,
//! trap-type DROP only). Malformed samples (ABI skew) and lost perf-buffer
//! samples are counted and reported.
//!
//! The hardware hook is optional: hosts without devlink trap support
//! simply do not have the raw tracepoint, and `attach` skips it (see
//! [`DropwatchProbe::hardware_drop_supported`]).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{
    Link, MapCore, MapFlags, OpenObject, PerfBuffer, PerfBufferBuilder, TracepointCategory,
};

use super::{dropwatch_skel, map_attach_err, map_load_err, skeleton_storage};
use crate::BpfError;
use crate::abi::{DropwatchPacketEvent, DropwatchProbeStats};

/// Loaded and attached `dropwatch` probe (see `OomProbe` for the
/// ownership and drop-order contract).
/// BPF-side admission control for dropwatch reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DropwatchAdmission {
    /// IP protocol every report must carry (0: any). Must be a necessary
    /// condition of the userspace filter, never stricter.
    pub l4_proto: u8,
    /// Reports admitted per second across CPUs (0: unlimited).
    pub max_events_per_second: u64,
}

pub struct DropwatchProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Vec<Link>,
    #[allow(dead_code)]
    skel: dropwatch_skel::DropwatchSkel<'static>,
    events: Arc<Mutex<Vec<DropwatchPacketEvent>>>,
    stats: Arc<Mutex<DropwatchProbeStats>>,
}

impl DropwatchProbe {
    /// True when the kernel exposes the `devlink_trap_report` raw
    /// tracepoint (hardware-drop support).
    pub fn hardware_drop_supported() -> bool {
        std::path::Path::new("/sys/kernel/tracing/events/devlink/devlink_trap_report").exists()
            || std::path::Path::new("/sys/kernel/debug/tracing/events/devlink/devlink_trap_report")
                .exists()
    }

    /// Load `bpf/dropwatch.bpf.o` and attach the hooks. The software hook
    /// (`skb/kfree_skb`) is mandatory; the hardware hook
    /// (`devlink_trap_report`) attaches only when the kernel exposes it.
    pub fn attach() -> Result<Self, BpfError> {
        Self::attach_with(DropwatchAdmission::default())
    }

    /// Like [`Self::attach`], with BPF-side admission control ahead of the
    /// perf buffer (in-kernel prefilter + rate limit).
    pub fn attach_with(admission: DropwatchAdmission) -> Result<Self, BpfError> {
        let mut builder = dropwatch_skel::DropwatchSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("dropwatch.bpf.o", e))?;
        {
            let rodata = open.maps.rodata_data.as_deref_mut().ok_or_else(|| {
                BpfError::KernelFeatureMissing {
                    detail: "dropwatch: .rodata is not mmapped".into(),
                }
            })?;
            rodata.filter_l4_proto = u32::from(admission.l4_proto);
            rodata.rlimit_per_sec = admission.max_events_per_second;
        }
        let skel = open
            .load()
            .map_err(|e| map_load_err("dropwatch.bpf.o", e))?;

        let mut links = Vec::new();
        let kfree = skel
            .progs
            .bpf_kfree_skb_prog
            .attach_tracepoint(TracepointCategory::Skb, "kfree_skb")
            .map_err(|e| map_attach_err("bpf_kfree_skb_prog", "tracepoint/skb/kfree_skb", e))?;
        links.push(kfree);

        if Self::hardware_drop_supported() {
            // Section-based auto-attach for the raw tracepoint: libbpf
            // resolves raw_tp/devlink_trap_report from the SEC() name.
            match skel.progs.bpf_devlink_trap_report_prog.attach() {
                Ok(link) => links.push(link),
                Err(e) => {
                    // Optional hook: a failed attach degrades to the
                    // software path only (counted, never fatal).
                    let name = skel
                        .progs
                        .bpf_devlink_trap_report_prog
                        .name()
                        .to_string_lossy()
                        .to_string();
                    let _ = map_attach_err(
                        "bpf_devlink_trap_report_prog",
                        &format!("raw_tracepoint/{name}"),
                        e,
                    );
                }
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(DropwatchProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.perf_events)
            .sample_cb(
                move |_cpu, data| match DropwatchPacketEvent::from_le_bytes(data) {
                    Ok(ev) => perf_events.lock().unwrap().push(ev),
                    Err(crate::abi::AbiError::BadSampleLength { .. }) => {
                        sample_stats.lock().unwrap().malformed_samples += 1;
                    }
                },
            )
            .lost_cb(move |_cpu, count| {
                lost_stats.lock().unwrap().lost_samples += count;
            })
            .build()
            .map_err(|e| map_load_err("dropwatch perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links,
            skel,
            events,
            stats,
        })
    }

    /// Read the perf buffer for up to `timeout_ms`.
    pub fn poll(&mut self, timeout_ms: u64) -> Result<(), BpfError> {
        let perf = self.perf.lock().unwrap();
        match perf.as_ref() {
            Some(perf) => perf
                .poll(Duration::from_millis(timeout_ms))
                .map_err(|e| map_load_err("poll", e)),
            None => Ok(()),
        }
    }

    /// Drain the records collected since the last call.
    pub fn take_events(&self) -> Vec<DropwatchPacketEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed/rate-limited counters.
    pub fn stats(&self) -> DropwatchProbeStats {
        let mut stats = self.stats.lock().unwrap().clone();
        stats.bpf_rate_limited = self
            .skel
            .maps
            .dropwatch_rlimit_missed
            .lookup_percpu(&0u32.to_ne_bytes(), MapFlags::ANY)
            .ok()
            .flatten()
            .map(|per_cpu| {
                per_cpu
                    .iter()
                    .filter_map(|v| v.get(..8).and_then(|b| b.try_into().ok()))
                    .map(u64::from_ne_bytes)
                    .sum()
            })
            .unwrap_or(0);
        stats
    }
}

impl crate::BpfProbe for DropwatchProbe {
    fn name(&self) -> &str {
        "dropwatch"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        self.poll(10)
    }

    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.clear();
    }
}
