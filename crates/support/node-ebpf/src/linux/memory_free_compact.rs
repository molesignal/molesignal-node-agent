//! RAII-owned `memory_free` probe: attach the direct-reclaim tracepoints and
//! the `try_to_compact_pages` kprobe/kretprobe, and dump the single-host-key
//! latency map on each collection pass. The counters accumulate into a HASH
//! map keyed by `int 0` (host-level), so the read path is a single lookup.

use std::sync::{Arc, Mutex};

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, TracepointCategory};

use super::{map_attach_err, map_load_err, memory_free_compact_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{MmFreeCompactEntry, MmFreeCompactProbeStats};

/// Loaded and attached `memory_free` probe.
///
/// Drop order (fields drop in declaration order): the links detach first,
/// then the skeleton closes its maps/FDs — the same RAII order as
/// [`super::OomProbe`]. There is no perf buffer, so no explicit stop-read
/// step precedes detach.
pub struct MemoryFreeCompactProbe {
    #[allow(dead_code)]
    links: Vec<Link>,
    #[allow(dead_code)]
    skel: memory_free_compact_skel::MemoryFreeCompactSkel<'static>,
    stats: Arc<Mutex<MmFreeCompactProbeStats>>,
}

impl MemoryFreeCompactProbe {
    /// Load `bpf/memory_free_compact.bpf.o` and attach its probes.
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = memory_free_compact_skel::MemoryFreeCompactSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("memory_free_compact.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("memory_free_compact.bpf.o", e))?;

        let begin = skel
            .progs
            .tracepoint_direct_reclaim_begin
            .attach_tracepoint(TracepointCategory::Vmscan, "mm_vmscan_direct_reclaim_begin")
            .map_err(|e| {
                map_attach_err(
                    "tracepoint_direct_reclaim_begin",
                    "tracepoint/vmscan/mm_vmscan_direct_reclaim_begin",
                    e,
                )
            })?;
        let end = skel
            .progs
            .tracepoint_direct_reclaim_end
            .attach_tracepoint(TracepointCategory::Vmscan, "mm_vmscan_direct_reclaim_end")
            .map_err(|e| {
                map_attach_err(
                    "tracepoint_direct_reclaim_end",
                    "tracepoint/vmscan/mm_vmscan_direct_reclaim_end",
                    e,
                )
            })?;
        let kprobe = skel
            .progs
            .kprobe_try_to_compact_pages
            .attach_kprobe(false, "try_to_compact_pages")
            .map_err(|e| {
                map_attach_err(
                    "kprobe_try_to_compact_pages",
                    "kprobe/try_to_compact_pages",
                    e,
                )
            })?;
        let kretprobe = skel
            .progs
            .kretprobe_try_to_compact_pages
            .attach_kprobe(true, "try_to_compact_pages")
            .map_err(|e| {
                map_attach_err(
                    "kretprobe_try_to_compact_pages",
                    "kretprobe/try_to_compact_pages",
                    e,
                )
            })?;

        Ok(Self {
            links: vec![begin, end, kprobe, kretprobe],
            skel,
            stats: Arc::new(Mutex::new(MmFreeCompactProbeStats::default())),
        })
    }

    /// Read the accumulated compaction/reclaim stall latencies, or `None`
    /// when no events have been observed yet.
    pub fn dump(&self) -> Result<Option<MmFreeCompactEntry>, BpfError> {
        let map = &self.skel.maps.mm_free_compact_map;
        for key in map.keys() {
            let bytes = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("mm_free_compact_map", e))?;
            if let Some(bytes) = bytes {
                match MmFreeCompactEntry::from_le_bytes(&bytes) {
                    Ok(entry) => return Ok(Some(entry)),
                    Err(_) => {
                        self.stats.lock().unwrap().malformed_samples += 1;
                    }
                }
            }
        }
        Ok(None)
    }

    /// Current malformed-sample counter for self-monitoring.
    pub fn stats(&self) -> MmFreeCompactProbeStats {
        self.stats.lock().unwrap().clone()
    }
}
