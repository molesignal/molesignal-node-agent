//! RAII-owned cgroup css probe (the css-address -> container
//! infrastructure): container cgroup lifecycle through the
//! `cgroup_mkdir`/`cgroup_rmdir` raw tracepoints, plus a kprobe on a
//! cgroup file read handler so userspace can sync existing cgroups by
//! reading that file (`memory.current` on cgroup v2,
//! `cgroup.clone_children` on cgroup v1).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder};

use super::{cgroup_css_skel, map_attach_err, map_load_err, skeleton_storage};
use crate::BpfError;
use crate::abi::{CgroupCssEvent, CgroupCssProbeStats};

/// Read handlers whose first argument is the file's css; reading the
/// matching file of a cgroup reports that cgroup's css set.
const SYNC_SYMBOLS: [&str; 2] = ["memory_current_read", "cgroup_clone_children_read"];

/// Loaded and attached cgroup css probe (see `OomProbe` for the ownership
/// and drop-order contract).
pub struct CgroupCssProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Vec<Link>,
    sync_symbols: Vec<&'static str>,
    #[allow(dead_code)]
    skel: cgroup_css_skel::CgroupCssSkel<'static>,
    events: Arc<Mutex<Vec<CgroupCssEvent>>>,
    stats: Arc<Mutex<CgroupCssProbeStats>>,
}

impl CgroupCssProbe {
    /// Load `bpf/cgroup_css.bpf.o`, attach the lifecycle raw tracepoints
    /// (mandatory) and the sync kprobe on every available read handler
    /// (optional: without one, only cgroups created after attach are
    /// learned).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = cgroup_css_skel::CgroupCssSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("cgroup_css.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("cgroup_css.bpf.o", e))?;

        let mut links = Vec::new();
        for (prog, tp) in [
            (&skel.progs.cgroup_mkdir_prog, "cgroup_mkdir"),
            (&skel.progs.cgroup_rmdir_prog, "cgroup_rmdir"),
        ] {
            let link = prog
                .attach_raw_tracepoint(tp)
                .map_err(|e| map_attach_err(prog.name().to_string_lossy().as_ref(), tp, e))?;
            links.push(link);
        }

        let mut sync_symbols = Vec::new();
        for symbol in SYNC_SYMBOLS {
            if let Ok(link) = skel.progs.cgroup_css_sync_prog.attach_kprobe(false, symbol) {
                links.push(link);
                sync_symbols.push(symbol);
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(CgroupCssProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);
        let perf = PerfBufferBuilder::new(&skel.maps.cgroup_css_events)
            .sample_cb(
                move |_cpu, data| match CgroupCssEvent::from_le_bytes(data) {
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
            .map_err(|e| map_load_err("cgroup_css perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links,
            sync_symbols,
            skel,
            events,
            stats,
        })
    }

    /// Kernel read handlers the sync kprobe attached to (empty: existing
    /// cgroups cannot be synced, only lifecycle events are seen).
    pub fn sync_symbols(&self) -> &[&'static str] {
        &self.sync_symbols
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
    pub fn take_events(&self) -> Vec<CgroupCssEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> CgroupCssProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for CgroupCssProbe {
    fn name(&self) -> &str {
        "cgroup_css"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        // Non-blocking: the reader is driven from collector ticks.
        self.poll(0)
    }

    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.clear();
    }
}
