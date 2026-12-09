//! RAII-owned `softirq_tracing` probe: scheduler-tick gap measurement via
//! `account_process_tick` (kprobe), `tick_stop` (tracepoint) and
//! `tick_nohz_restart_sched_tick` (kprobe). Malformed samples (ABI skew)
//! and lost perf-buffer samples are counted and reported.
//!
//! Attach order is load-bearing: tick_stop
//! before account_process_tick before tick_nohz_restart_sched_tick — a
//! gap between attaches could otherwise report one false stall. Detach
//! order cannot be controlled, so a rare false positive on shutdown is
//! accepted.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder, TracepointCategory};

use super::{map_attach_err, map_load_err, skeleton_storage, softirq_tracing_skel};
use crate::BpfError;
use crate::abi::{SoftirqTracingEvent, SoftirqTracingProbeStats};

/// Loaded and attached `softirq_tracing` probe (see `OomProbe` for the
/// ownership and drop-order contract).
pub struct SoftirqTracingProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Vec<Link>,
    #[allow(dead_code)]
    skel: softirq_tracing_skel::SoftirqTracingSkel<'static>,
    events: Arc<Mutex<Vec<SoftirqTracingEvent>>>,
    stats: Arc<Mutex<SoftirqTracingProbeStats>>,
}

impl SoftirqTracingProbe {
    /// Load `bpf/softirq_tracing.bpf.o` and attach the three hooks in the
    /// required order (tick_stop -> account_process_tick ->
    /// tick_nohz_restart_sched_tick).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = softirq_tracing_skel::SoftirqTracingSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("softirq_tracing.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("softirq_tracing.bpf.o", e))?;

        let mut links = Vec::new();
        // 1. tick_stop first: stops tracing before the tick probe can see
        //    an idle gap.
        let tick_stop = skel
            .progs
            .probe_tick_stop
            .attach_tracepoint(TracepointCategory::Timer, "tick_stop")
            .map_err(|e| map_attach_err("probe_tick_stop", "tracepoint/timer/tick_stop", e))?;
        links.push(tick_stop);
        // 2. account_process_tick: the measurement itself.
        let tick = skel
            .progs
            .probe_account_process_tick
            .attach_kprobe(false, "account_process_tick")
            .map_err(|e| {
                map_attach_err(
                    "probe_account_process_tick",
                    "kprobe/account_process_tick",
                    e,
                )
            })?;
        links.push(tick);
        // 3. tick_nohz_restart_sched_tick last: restarts tracing with a
        //    fresh baseline.
        let restart = skel
            .progs
            .probe_tick_nohz_restart_sched_tick
            .attach_kprobe(false, "tick_nohz_restart_sched_tick")
            .map_err(|e| {
                map_attach_err(
                    "probe_tick_nohz_restart_sched_tick",
                    "kprobe/tick_nohz_restart_sched_tick",
                    e,
                )
            })?;
        links.push(restart);

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(SoftirqTracingProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.irqoff_event_map)
            .sample_cb(
                move |_cpu, data| match SoftirqTracingEvent::from_le_bytes(data) {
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
            .map_err(|e| map_load_err("softirq_tracing perf buffer", e))?;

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
    pub fn take_events(&self) -> Vec<SoftirqTracingEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> SoftirqTracingProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for SoftirqTracingProbe {
    fn name(&self) -> &str {
        "softirq_tracing"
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
