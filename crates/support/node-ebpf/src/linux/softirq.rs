//! RAII-owned `softirq` probe: attach the `irq/softirq_raise` and
//! `irq/softirq_entry` tracepoints, and dump the per-cpu latency histogram
//! map on each collection pass. Unlike `oom` (a perf-buffer event source),
//! the softirq probes accumulate cumulative counters into a `PERCPU_ARRAY`,
//! so the read path is a full-map dump rather than an event queue. Malformed
//! values (ABI skew) are counted and reported, never silently zeroed.

use std::sync::{Arc, Mutex};

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, TracepointCategory};

use super::{map_attach_err, map_load_err, skeleton_storage, softirq_skel};
use crate::BpfError;
use crate::abi::{SoftirqLat, SoftirqProbeStats, SoftirqSample};

/// Loaded and attached `softirq` probe.
///
/// Drop order (fields drop in declaration order): the two tracepoint links
/// detach first, then the skeleton closes its maps/FDs — the same RAII order
/// as [`super::OomProbe`]. There is no perf buffer, so no explicit stop-read
/// step precedes detach.
pub struct SoftirqProbe {
    // RAII-owned only: never read, but dropping the links detaches the probes
    // before the skeleton closes its maps/FDs.
    #[allow(dead_code)]
    links: Vec<Link>,
    // RAII-owned only: never read, but dropping it last closes the map/FDs
    // after the links detach.
    #[allow(dead_code)]
    skel: softirq_skel::SoftirqSkel<'static>,
    stats: Arc<Mutex<SoftirqProbeStats>>,
}

impl SoftirqProbe {
    /// Load `bpf/softirq.bpf.o` and attach both tracepoints.
    ///
    /// Failures: `BpfError::VerifierRejected` (with libbpf log),
    /// `BpfError::AttachTargetMissing` (tracepoint absent),
    /// `BpfError::KernelFeatureMissing` (BTF/tracefs/permissions).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = softirq_skel::SoftirqSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("softirq.bpf.o", e))?;
        let skel = open.load().map_err(|e| map_load_err("softirq.bpf.o", e))?;
        let raise = skel
            .progs
            .probe_softirq_raise
            .attach_tracepoint(TracepointCategory::Irq, "softirq_raise")
            .map_err(|e| {
                map_attach_err("probe_softirq_raise", "tracepoint/irq/softirq_raise", e)
            })?;
        let entry = skel
            .progs
            .probe_softirq_entry
            .attach_tracepoint(TracepointCategory::Irq, "softirq_entry")
            .map_err(|e| {
                map_attach_err("probe_softirq_entry", "tracepoint/irq/softirq_entry", e)
            })?;

        Ok(Self {
            links: vec![raise, entry],
            skel,
            stats: Arc::new(Mutex::new(SoftirqProbeStats::default())),
        })
    }

    /// Dump the whole `softirq_percpu_lats` map into decoded samples: one per
    /// `(softirq vector, cpu)` pair that is present in the map.
    pub fn dump(&self) -> Result<Vec<SoftirqSample>, BpfError> {
        let map = &self.skel.maps.softirq_percpu_lats;

        // Collect raw (vector, per-cpu bytes) first so the map borrow ends
        // before the decode loop touches `self.stats`.
        let mut raw: Vec<(u32, Vec<Vec<u8>>)> = Vec::new();
        for key in map.keys() {
            if key.len() < 4 {
                continue;
            }
            let irq = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
            if let Some(per_cpu) = map
                .lookup_percpu(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("softirq_percpu_lats", e))?
            {
                raw.push((irq, per_cpu));
            }
        }

        let mut out = Vec::with_capacity(raw.len().saturating_mul(2));
        let mut malformed = 0u64;
        for (irq, per_cpu) in raw {
            for (cpu, bytes) in per_cpu.iter().enumerate() {
                match SoftirqLat::from_le_bytes(bytes) {
                    Ok(lat) => out.push(SoftirqSample {
                        irq,
                        cpu: cpu as u32,
                        zones: lat.total_latency,
                    }),
                    Err(_) => malformed += 1,
                }
            }
        }
        if malformed > 0 {
            self.stats.lock().unwrap().malformed_samples += malformed;
        }
        Ok(out)
    }

    /// Current malformed-sample counter for self-monitoring.
    pub fn stats(&self) -> SoftirqProbeStats {
        self.stats.lock().unwrap().clone()
    }
}
