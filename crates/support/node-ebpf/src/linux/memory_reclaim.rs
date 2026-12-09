//! RAII-owned memory reclaim probes:
//! - [`MemoryReclaimProbe`] (metric): per-memcg direct-stall counters in a
//!   hash map keyed by the memory cgroup css address, dumped on each
//!   collection pass;
//! - [`MemoryReclaimEventsProbe`] (events): slow `try_to_free_pages` runs
//!   above a patched threshold, read from a perf buffer.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, PerfBuffer, PerfBufferBuilder};

use super::{
    map_attach_err, map_load_err, memory_reclaim_events_skel, memory_reclaim_skel, skeleton_storage,
};
use crate::BpfError;
use crate::abi::{MemoryReclaimEvent, MemoryReclaimEventsProbeStats, MemoryReclaimStat};

/// Loaded and attached direct-stall counter probe (links drop before the
/// skeleton, see [`super::OomProbe`]).
pub struct MemoryReclaimProbe {
    #[allow(dead_code)]
    links: Vec<Link>,
    css_release_tracked: bool,
    skel: memory_reclaim_skel::MemoryReclaimSkel<'static>,
    malformed: Mutex<u64>,
}

impl MemoryReclaimProbe {
    /// Load `bpf/memory_reclaim.bpf.o`; the memcg reclaim tracepoint is
    /// mandatory, the css-release cleanup kprobe optional (without it,
    /// released css entries linger until the map's capacity bound and are
    /// filtered out by attribution).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = memory_reclaim_skel::MemoryReclaimSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("memory_reclaim.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("memory_reclaim.bpf.o", e))?;

        let mut links = vec![skel.progs.memcg_reclaim_begin_prog.attach().map_err(|e| {
            map_attach_err(
                "memcg_reclaim_begin_prog",
                "tracepoint/vmscan/mm_vmscan_memcg_reclaim_begin",
                e,
            )
        })?];
        let css_release_tracked = match skel.progs.mem_cgroup_css_released_prog.attach() {
            Ok(link) => {
                links.push(link);
                true
            }
            Err(_) => false,
        };

        Ok(Self {
            links,
            css_release_tracked,
            skel,
            malformed: Mutex::new(0),
        })
    }

    /// Whether released memcg css entries are removed from the map.
    pub fn css_release_tracked(&self) -> bool {
        self.css_release_tracked
    }

    /// Dump `(memory css address, counter)` pairs.
    pub fn dump(&self) -> Result<Vec<(u64, MemoryReclaimStat)>, BpfError> {
        let map = &self.skel.maps.memory_cgroup_allocpages_stall;
        let mut out = Vec::new();
        for key in map.keys() {
            let Ok(key_bytes) = <[u8; 8]>::try_from(key.as_slice()) else {
                *self.malformed.lock().unwrap() += 1;
                continue;
            };
            let Some(value) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("memory_cgroup_allocpages_stall", e))?
            else {
                // Removed between iteration and lookup (css released).
                continue;
            };
            match MemoryReclaimStat::from_le_bytes(&value) {
                Ok(stat) => out.push((u64::from_le_bytes(key_bytes), stat)),
                Err(_) => *self.malformed.lock().unwrap() += 1,
            }
        }
        Ok(out)
    }

    /// Map entries whose key/value length broke the locked ABI.
    pub fn malformed_entries(&self) -> u64 {
        *self.malformed.lock().unwrap()
    }
}

/// Default slow-reclaim threshold: 900 ms.
pub const MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS: u64 = 900_000_000;

/// Loaded and attached slow-reclaim event probe (perf buffer stops first,
/// then links, then the skeleton).
pub struct MemoryReclaimEventsProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Vec<Link>,
    #[allow(dead_code)]
    skel: memory_reclaim_events_skel::MemoryReclaimEventsSkel<'static>,
    events: Arc<Mutex<Vec<MemoryReclaimEvent>>>,
    stats: Arc<Mutex<MemoryReclaimEventsProbeStats>>,
}

impl MemoryReclaimEventsProbe {
    /// Load `bpf/memory_reclaim_events.bpf.o` with `threshold_ns` patched
    /// into the object and attach the `try_to_free_pages` kprobe pair.
    pub fn attach(threshold_ns: u64) -> Result<Self, BpfError> {
        let mut builder = memory_reclaim_events_skel::MemoryReclaimEventsSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("memory_reclaim_events.bpf.o", e))?;
        // Typed view of the mmapped .rodata (the section layout is
        // compiler-chosen; never patch raw offsets).
        open.maps
            .rodata_data
            .as_deref_mut()
            .ok_or_else(|| BpfError::KernelFeatureMissing {
                detail: "memory_reclaim_events: .rodata is not mmapped".into(),
            })?
            .deltath = threshold_ns;
        let skel = open
            .load()
            .map_err(|e| map_load_err("memory_reclaim_events.bpf.o", e))?;

        let mut links = Vec::new();
        for (prog, name, section) in [
            (
                &skel.progs.try_to_free_pages_entry_prog,
                "try_to_free_pages_entry_prog",
                "kprobe/try_to_free_pages",
            ),
            (
                &skel.progs.try_to_free_pages_exit_prog,
                "try_to_free_pages_exit_prog",
                "kretprobe/try_to_free_pages",
            ),
        ] {
            links.push(
                prog.attach()
                    .map_err(|e| map_attach_err(name, section, e))?,
            );
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(MemoryReclaimEventsProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);
        let perf = PerfBufferBuilder::new(&skel.maps.reclaim_perf_events)
            .sample_cb(
                move |_cpu, data| match MemoryReclaimEvent::from_le_bytes(data) {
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
            .map_err(|e| map_load_err("memory_reclaim_events perf buffer", e))?;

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
    pub fn take_events(&self) -> Vec<MemoryReclaimEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> MemoryReclaimEventsProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for MemoryReclaimEventsProbe {
    fn name(&self) -> &str {
        "memory_reclaim_events"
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
