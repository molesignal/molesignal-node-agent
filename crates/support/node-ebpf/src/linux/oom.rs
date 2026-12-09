//! RAII-owned `oom` probe: attach the kprobe, read the perf buffer, decode
//! typed records. Load/attach failures are diagnosable via [`crate::BpfError`];
//! malformed samples (ABI skew) and lost perf-buffer samples are counted and
//! reported, never silently dropped into a partial record.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder};

use super::{map_attach_err, map_load_err, oom_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{OomEvent, OomProbeStats};

/// Loaded and attached `oom` probe.
///
/// Drop order (fields are dropped in declaration order): the perf buffer is
/// closed first (stops reading), then the attach link detaches, then the
/// skeleton closes maps/FDs. `detach()` makes that order explicit by taking
/// the first two fields; it is idempotent.
///
/// `perf` is behind a `Mutex` because `libbpf_rs::PerfBuffer` is `Send` but
/// not `Sync`, and the [`crate::BpfProbe`] contract requires `Send + Sync`.
pub struct OomProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Option<Link>,
    // RAII-owned only: never read, but dropping it last closes the object's
    // maps/FDs after the links detach.
    #[allow(dead_code)]
    skel: oom_skel::OomSkel<'static>,
    events: Arc<Mutex<Vec<OomEvent>>>,
    stats: Arc<Mutex<OomProbeStats>>,
}

impl OomProbe {
    /// Load `bpf/oom.bpf.o`, attach the `oom_kill_process` kprobe and start
    /// reading the perf buffer.
    ///
    /// Failures: `BpfError::VerifierRejected` (with libbpf log),
    /// `BpfError::AttachTargetMissing` (kprobe symbol absent),
    /// `BpfError::KernelFeatureMissing` (BTF/tracefs/permissions).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = oom_skel::OomSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            // Prints the libbpf debug stream (verifier log, relocation and
            // BTF diagnostics) to stdout for troubleshooting load failures.
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("oom.bpf.o", e))?;
        let skel = open.load().map_err(|e| map_load_err("oom.bpf.o", e))?;
        let link = skel
            .progs
            .oom_kill_process
            .attach_kprobe(false, "oom_kill_process")
            .map_err(|e| map_attach_err("oom_kill_process", "kprobe/oom_kill_process", e))?;

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(OomProbeStats::default()));
        let perf_events = Arc::clone(&events);
        // Both callbacks move their own handle: Arc is not Copy.
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.oom_perf_events)
            .sample_cb(move |_cpu, data| match OomEvent::from_le_bytes(data) {
                Ok(ev) => perf_events.lock().unwrap().push(ev),
                Err(crate::abi::AbiError::BadSampleLength { got, .. }) => {
                    let mut s = sample_stats.lock().unwrap();
                    s.malformed_samples += 1;
                    s.last_malformed_len = Some(got);
                    let head: String = data
                        .iter()
                        .take(16)
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    s.last_malformed_head = Some(head);
                }
            })
            .lost_cb(move |_cpu, count| {
                lost_stats.lock().unwrap().lost_samples += count;
            })
            .build()
            .map_err(|e| map_load_err("oom perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links: Some(link),
            skel,
            events,
            stats,
        })
    }

    /// Read the perf buffer for up to `timeout_ms`, collecting decoded
    /// records into the internal queue.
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
    pub fn take_events(&self) -> Vec<OomEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> OomProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for OomProbe {
    fn name(&self) -> &str {
        "oom"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        // Self::attach() already attached; re-attach is a no-op.
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        self.poll(10)
    }

    /// Stop reading first, then detach (perf buffer drops before links);
    /// idempotent. Maps/FDs close when the skeleton drops.
    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.take();
    }
}
