//! RAII-owned `hungtask` and `softlockup` probes: the hung-task
//! detector tracepoint and the `add_taint` kprobe. Both read a perf buffer
//! and decode typed records; malformed samples (ABI skew) and lost samples
//! are counted and reported, never silently dropped.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder, TracepointCategory};

use super::{hungtask_skel, map_attach_err, map_load_err, skeleton_storage, softlockup_skel};
use crate::BpfError;
use crate::abi::{HungtaskEvent, SchedProbeStats, SoftlockupEvent};

/// Loaded and attached `hungtask` probe (see `OomProbe` for the
/// ownership/drop-order contract).
pub struct HungtaskProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Option<Link>,
    #[allow(dead_code)]
    skel: hungtask_skel::HungtaskSkel<'static>,
    events: Arc<Mutex<Vec<HungtaskEvent>>>,
    stats: Arc<Mutex<SchedProbeStats>>,
}

impl HungtaskProbe {
    /// Load `bpf/hungtask.bpf.o` and attach the
    /// `sched/sched_process_hang` tracepoint. On kernels with
    /// `CONFIG_DETECT_HUNG_TASK=n` the tracepoint is absent and the caller
    /// reports the collector as Degraded.
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = hungtask_skel::HungtaskSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("hungtask.bpf.o", e))?;
        // The program reads the timeout at the event from this address;
        // unresolved (0) leaves `timeout_secs = -1` and userspace falls
        // back to the sysctl.
        let timeout_addr =
            crate::kallsyms::symbol_addr("sysctl_hung_task_timeout_secs").unwrap_or(0);
        open.maps
            .rodata_data
            .as_deref_mut()
            .ok_or_else(|| BpfError::KernelFeatureMissing {
                detail: "hungtask: .rodata is not mmapped".into(),
            })?
            .timeout_secs_addr = timeout_addr;
        let skel = open.load().map_err(|e| map_load_err("hungtask.bpf.o", e))?;
        let link = skel
            .progs
            .sched_process_hang
            .attach_tracepoint(TracepointCategory::Sched, "sched_process_hang")
            .map_err(|e| {
                map_attach_err(
                    "sched_process_hang",
                    "tracepoint/sched/sched_process_hang",
                    e,
                )
            })?;

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(SchedProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.hungtask_perf_events)
            .sample_cb(move |_cpu, data| match HungtaskEvent::from_le_bytes(data) {
                Ok(ev) => perf_events.lock().unwrap().push(ev),
                Err(crate::abi::AbiError::BadSampleLength { .. }) => {
                    sample_stats.lock().unwrap().malformed_samples += 1;
                }
            })
            .lost_cb(move |_cpu, count| {
                lost_stats.lock().unwrap().lost_samples += count;
            })
            .build()
            .map_err(|e| map_load_err("hungtask perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links: Some(link),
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
    pub fn take_events(&self) -> Vec<HungtaskEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> SchedProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for HungtaskProbe {
    fn name(&self) -> &str {
        "hungtask"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        self.poll(10)
    }

    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.take();
    }
}

/// Loaded and attached `softlockup` probe.
pub struct SoftlockupProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Option<Link>,
    #[allow(dead_code)]
    skel: softlockup_skel::SoftlockupSkel<'static>,
    events: Arc<Mutex<Vec<SoftlockupEvent>>>,
    stats: Arc<Mutex<SchedProbeStats>>,
}

impl SoftlockupProbe {
    /// Load `bpf/softlockup.bpf.o` and attach the `add_taint` kprobe.
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = softlockup_skel::SoftlockupSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("softlockup.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("softlockup.bpf.o", e))?;
        let link = skel
            .progs
            .kprobe_softlockup
            .attach_kprobe(false, "add_taint")
            .map_err(|e| map_attach_err("kprobe_softlockup", "kprobe/add_taint", e))?;

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(SchedProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.softlockup_perf_events)
            .sample_cb(
                move |_cpu, data| match SoftlockupEvent::from_le_bytes(data) {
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
            .map_err(|e| map_load_err("softlockup perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links: Some(link),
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
    pub fn take_events(&self) -> Vec<SoftlockupEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> SchedProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for SoftlockupProbe {
    fn name(&self) -> &str {
        "softlockup"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        self.poll(10)
    }

    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.take();
    }
}
