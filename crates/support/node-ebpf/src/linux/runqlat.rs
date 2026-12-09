//! RAII-owned `runqlat` probe: attach the scheduler wakeup tracepoints and the
//! `sched_switch`/`sched_process_exit` raw tracepoints, and dump the per-cpu
//! run-queue latency histogram on each collection pass. Like [`super::SoftirqProbe`],
//! the counters accumulate in a `PERCPU_ARRAY`, so the read path is a full-map
//! dump rather than an event queue; unlike softirq, the host metric is a single
//! per-cpu value aggregated across CPUs.

use std::sync::{Arc, Mutex};

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, TracepointCategory};

use super::{map_attach_err, map_load_err, runqlat_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{RUNQLAT_ZONE_MAX, RunqlatProbeStats, RunqlatStat};

/// Loaded and attached `runqlat` probe.
///
/// Drop order (fields drop in declaration order): the four links detach first,
/// then the skeleton closes its maps/FDs — the same RAII order as
/// [`super::OomProbe`].
pub struct RunqlatProbe {
    // RAII-owned only: never read, but dropping the links detaches the probes
    // before the skeleton closes its maps/FDs.
    #[allow(dead_code)]
    links: Vec<Link>,
    // RAII-owned only: never read, but dropping it last closes the map/FDs
    // after the links detach.
    #[allow(dead_code)]
    skel: runqlat_skel::RunqlatSkel<'static>,
    stats: Arc<Mutex<RunqlatProbeStats>>,
    tg_free_tracked: bool,
}

impl RunqlatProbe {
    /// Load `bpf/runqlat.bpf.o` and attach the four scheduler probes.
    ///
    /// Failures: `BpfError::VerifierRejected` (with libbpf log),
    /// `BpfError::AttachTargetMissing` (tracepoint/raw tracepoint absent),
    /// `BpfError::KernelFeatureMissing` (BTF/tracefs/permissions).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = runqlat_skel::RunqlatSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("runqlat.bpf.o", e))?;
        let skel = open.load().map_err(|e| map_load_err("runqlat.bpf.o", e))?;
        let wakeup_new = skel
            .progs
            .sched_wakeup_new_entry
            .attach_tracepoint(TracepointCategory::Sched, "sched_wakeup_new")
            .map_err(|e| {
                map_attach_err(
                    "sched_wakeup_new_entry",
                    "tracepoint/sched/sched_wakeup_new",
                    e,
                )
            })?;
        let wakeup = skel
            .progs
            .sched_wakeup_entry
            .attach_tracepoint(TracepointCategory::Sched, "sched_wakeup")
            .map_err(|e| {
                map_attach_err("sched_wakeup_entry", "tracepoint/sched/sched_wakeup", e)
            })?;
        let switch = skel
            .progs
            .sched_switch_entry
            .attach_raw_tracepoint("sched_switch")
            .map_err(|e| map_attach_err("sched_switch_entry", "raw_tracepoint/sched_switch", e))?;
        let exit = skel
            .progs
            .sched_process_exit_entry
            .attach_raw_tracepoint("sched_process_exit")
            .map_err(|e| {
                map_attach_err(
                    "sched_process_exit_entry",
                    "raw_tracepoint/sched_process_exit",
                    e,
                )
            })?;

        let mut links = vec![wakeup_new, wakeup, switch, exit];
        // Optional: without it, freed task_group entries linger until the
        // map's capacity bound and are dropped by css attribution.
        let tg_free_tracked = match skel.progs.free_fair_sched_group_entry.attach() {
            Ok(link) => {
                links.push(link);
                true
            }
            Err(_) => false,
        };

        Ok(Self {
            links,
            skel,
            stats: Arc::new(Mutex::new(RunqlatProbeStats::default())),
            tg_free_tracked,
        })
    }

    /// Dump the single-entry `cpu_host_metric` map, summing the four latency
    /// zones across all CPUs into one aggregated stat.
    pub fn dump(&self) -> Result<RunqlatStat, BpfError> {
        let map = &self.skel.maps.cpu_host_metric;
        let key = 0u32.to_le_bytes();
        let per_cpu = match map
            .lookup_percpu(&key, MapFlags::ANY)
            .map_err(|e| map_load_err("cpu_host_metric", e))?
        {
            Some(per_cpu) => per_cpu,
            None => {
                return Ok(RunqlatStat {
                    zones: [0; RUNQLAT_ZONE_MAX],
                });
            }
        };

        let mut zones = [0u64; RUNQLAT_ZONE_MAX];
        let mut malformed = 0u64;
        for bytes in &per_cpu {
            match RunqlatStat::from_le_bytes(bytes) {
                Ok(stat) => {
                    for (acc, zone) in zones.iter_mut().zip(stat.zones) {
                        *acc += zone;
                    }
                }
                Err(_) => malformed += 1,
            }
        }
        if malformed > 0 {
            self.stats.lock().unwrap().malformed_samples += malformed;
        }
        Ok(RunqlatStat { zones })
    }

    /// Whether freed task_group entries are removed from the map.
    pub fn tg_free_tracked(&self) -> bool {
        self.tg_free_tracked
    }

    /// Dump `(task_group address, zones summed across CPUs)` pairs; the
    /// address equals the task's cpu cgroup css address.
    pub fn dump_task_groups(&self) -> Result<Vec<(u64, RunqlatStat)>, BpfError> {
        let map = &self.skel.maps.cpu_tg_metric;
        let mut out = Vec::new();
        let mut malformed = 0u64;
        for key in map.keys() {
            let Ok(key_bytes) = <[u8; 8]>::try_from(key.as_slice()) else {
                malformed += 1;
                continue;
            };
            // An entry freed between keys() and lookup is simply gone.
            let Some(per_cpu) = map
                .lookup_percpu(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("cpu_tg_metric", e))?
            else {
                continue;
            };
            let mut zones = [0u64; RUNQLAT_ZONE_MAX];
            for bytes in &per_cpu {
                match RunqlatStat::from_le_bytes(bytes) {
                    Ok(stat) => {
                        for (acc, zone) in zones.iter_mut().zip(stat.zones) {
                            *acc += zone;
                        }
                    }
                    Err(_) => malformed += 1,
                }
            }
            out.push((u64::from_le_bytes(key_bytes), RunqlatStat { zones }));
        }
        if malformed > 0 {
            self.stats.lock().unwrap().malformed_samples += malformed;
        }
        Ok(out)
    }

    /// Current malformed-sample counter for self-monitoring.
    pub fn stats(&self) -> RunqlatProbeStats {
        self.stats.lock().unwrap().clone()
    }
}
