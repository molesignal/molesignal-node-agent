//! RAII-owned `iolatency` probe: attach the block-layer kprobes and dump the
//! per-disk latency histogram map on each collection pass. The counters
//! accumulate in a `HASH` map keyed by gendisk pointer, so the read path is a
//! full-map dump (one value per disk).

use std::sync::{Arc, Mutex};

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject};

use super::{iolatency_skel, map_attach_err, map_load_err, skeleton_storage};
use crate::BpfError;
use crate::abi::{IolatencyCgKey, IolatencyDisk, IolatencyProbeStats, IolatencySample};

/// Loaded and attached `iolatency` probe.
///
/// Drop order (fields drop in declaration order): the two links detach first,
/// then the skeleton closes its maps/FDs — the same RAII order as
/// [`super::OomProbe`].
pub struct IolatencyProbe {
    // RAII-owned only: never read, but dropping the links detaches the probes
    // before the skeleton closes its maps/FDs.
    #[allow(dead_code)]
    links: Vec<Link>,
    // RAII-owned only: never read, but dropping it last closes the map/FDs
    // after the links detach.
    #[allow(dead_code)]
    skel: iolatency_skel::IolatencySkel<'static>,
    stats: Arc<Mutex<IolatencyProbeStats>>,
}

impl IolatencyProbe {
    /// Load `bpf/iolatency.bpf.o` and attach the two block-layer kprobes.
    ///
    /// Failures: `BpfError::VerifierRejected` (with libbpf log),
    /// `BpfError::AttachTargetMissing` (kprobe symbol absent),
    /// `BpfError::KernelFeatureMissing` (BTF/tracefs/permissions).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = iolatency_skel::IolatencySkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("iolatency.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("iolatency.bpf.o", e))?;
        let start = skel
            .progs
            .kprobe_start_request
            .attach_kprobe(false, "blk_mq_start_request")
            .map_err(|e| {
                map_attach_err("kprobe_start_request", "kprobe/blk_mq_start_request", e)
            })?;
        let done = skel
            .progs
            .kprobe_done_bio
            .attach_kprobe(false, "__rq_qos_done_bio")
            .map_err(|e| map_attach_err("kprobe_done_bio", "kprobe/__rq_qos_done_bio", e))?;

        Ok(Self {
            links: vec![start, done],
            skel,
            stats: Arc::new(Mutex::new(IolatencyProbeStats::default())),
        })
    }

    /// Dump the whole `blkdisk_map` into decoded per-disk samples.
    pub fn dump(&self) -> Result<Vec<IolatencySample>, BpfError> {
        let map = &self.skel.maps.blkdisk_map;

        // Collect raw values first so the map borrow ends before the decode
        // loop touches `self.stats`.
        let mut raw: Vec<Vec<u8>> = Vec::new();
        for key in map.keys() {
            if let Some(bytes) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("blkdisk_map", e))?
            {
                raw.push(bytes);
            }
        }

        let mut out = Vec::with_capacity(raw.len());
        let mut malformed = 0u64;
        for bytes in raw {
            match IolatencyDisk::from_le_bytes(&bytes) {
                Ok(disk) => out.push(IolatencySample {
                    major: disk.major,
                    minor: disk.minor,
                    q2c_zones: disk.q2c_zones,
                    d2c_zones: disk.d2c_zones,
                }),
                Err(_) => malformed += 1,
            }
        }
        if malformed > 0 {
            self.stats.lock().unwrap().malformed_samples += malformed;
        }
        Ok(out)
    }

    /// Dump the per-cgroup map: `(blkcg / io css address, per-device
    /// sample)` pairs.
    pub fn dump_cgroups(&self) -> Result<Vec<(u64, IolatencySample)>, BpfError> {
        let map = &self.skel.maps.blkcg_map;
        let mut raw: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for key in map.keys() {
            // An LRU entry evicted between keys() and lookup is simply gone.
            if let Some(bytes) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("blkcg_map", e))?
            {
                raw.push((key, bytes));
            }
        }
        let mut out = Vec::with_capacity(raw.len());
        let mut malformed = 0u64;
        for (key, bytes) in raw {
            match (
                IolatencyCgKey::from_le_bytes(&key),
                IolatencyDisk::from_le_bytes(&bytes),
            ) {
                (Ok(key), Ok(disk)) => out.push((
                    key.blkcg,
                    IolatencySample {
                        major: key.major,
                        minor: key.minor,
                        q2c_zones: disk.q2c_zones,
                        d2c_zones: disk.d2c_zones,
                    },
                )),
                _ => malformed += 1,
            }
        }
        if malformed > 0 {
            self.stats.lock().unwrap().malformed_samples += malformed;
        }
        Ok(out)
    }

    /// Current malformed-sample counter for self-monitoring.
    pub fn stats(&self) -> IolatencyProbeStats {
        self.stats.lock().unwrap().clone()
    }
}
