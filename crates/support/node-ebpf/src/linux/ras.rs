//! RAII-owned `ras` probe: deliver RAS hardware-error tracepoints to user
//! space (MCE record, EDAC mc_event, ACPI non-standard, PCIe AER, MCE
//! threshold on x86, ARM GHES on arm64). Malformed samples (ABI skew) and
//! lost perf-buffer samples are counted and reported.
//!
//! Kernels without the `ras` tracepoint subsystem (stripped VM kernels)
//! fail the first attach with `AttachTargetMissing` — the caller reports
//! the collector as Unsupported (see [`RasProbe::kernel_supports_ras`]).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder};

use super::{map_attach_err, map_load_err, ras_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{RasEvent, RasProbeStats};

/// Loaded and attached `ras` probe (see `OomProbe` for the ownership and
/// drop-order contract). Attach links are per-program; all six are held.
pub struct RasProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Mutex<Vec<Link>>,
    #[allow(dead_code)]
    skel: ras_skel::RasSkel<'static>,
    events: Arc<Mutex<Vec<RasEvent>>>,
    stats: Arc<Mutex<RasProbeStats>>,
}

impl RasProbe {
    /// True when the kernel exposes the `ras` tracepoint subsystem (without
    /// it, CO-RE relocations against the trace-event structs poison the
    /// load).
    pub fn kernel_supports_ras() -> bool {
        [
            "/sys/kernel/tracing/events/ras",
            "/sys/kernel/debug/tracing/events/ras",
        ]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
    }

    /// Load `bpf/ras.bpf.o` and attach every probe section the running
    /// kernel supports (x86: mce_record + threshold_apic_entry; arm64:
    /// arm_event; both: mc_event + non_standard_event + aer_event).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = ras_skel::RasSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("ras.bpf.o", e))?;
        let skel = open.load().map_err(|e| map_load_err("ras.bpf.o", e))?;

        // Section-based auto-attach: libbpf resolves the category/name
        // from each SEC("tracepoint/<cat>/<name>") declaration, which
        // covers categories the TracepointCategory enum lacks (ras,
        // irq_vectors). Programs for the other arch are absent from the
        // loaded object (compiled under __TARGET_ARCH guards), so the
        // same loop works on both.
        // Section-based auto-attach: libbpf resolves the category/name
        // from each SEC("tracepoint/<cat>/<name>") declaration, which
        // covers categories the TracepointCategory enum lacks (ras,
        // irq_vectors). The per-arch programs (mce_record/thr_apic on
        // x86_64, arm_event on aarch64) are guarded by cfg at compile
        // time, matching the __TARGET_ARCH guards in the C source.
        let mut links = Vec::new();
        macro_rules! attach_section {
            ($prog:expr) => {
                match $prog.attach() {
                    Ok(link) => links.push(link),
                    Err(e) => {
                        return Err(map_attach_err(
                            "ras",
                            &format!("tracepoint section of {}", $prog.name().to_string_lossy()),
                            e,
                        ))
                    }
                }
            };
        }
        attach_section!(skel.progs.probe_ras_mc_event);
        attach_section!(skel.progs.probe_ras_non_standard);
        attach_section!(skel.progs.probe_ras_aer_event);
        #[cfg(target_arch = "x86_64")]
        {
            attach_section!(skel.progs.probe_mce_record);
            attach_section!(skel.progs.probe_thr_apic);
        }
        #[cfg(target_arch = "aarch64")]
        {
            attach_section!(skel.progs.probe_arm_event);
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(RasProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.ras_event_map)
            .sample_cb(move |_cpu, data| match RasEvent::from_le_bytes(data) {
                Ok(ev) => perf_events.lock().unwrap().push(ev),
                Err(crate::abi::AbiError::BadSampleLength { .. }) => {
                    sample_stats.lock().unwrap().malformed_samples += 1;
                }
            })
            .lost_cb(move |_cpu, count| {
                lost_stats.lock().unwrap().lost_samples += count;
            })
            .build()
            .map_err(|e| map_load_err("ras perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links: Mutex::new(links),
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
    pub fn take_events(&self) -> Vec<RasEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> RasProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for RasProbe {
    fn name(&self) -> &str {
        "ras"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        self.poll(10)
    }

    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.lock().unwrap().clear();
    }
}
