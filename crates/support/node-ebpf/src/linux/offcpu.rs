//! RAII-owned native off-CPU profiler: off-CPU time aggregated in the
//! kernel per (pid, kind, user stack, kernel stack); dumped with its
//! stacks after [`OffcpuProbe::detach`].

use std::collections::HashMap;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject};

use super::{map_attach_err, map_load_err, offcpu_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{OffcpuKey, OffcpuValue};

/// Which off-CPU intervals to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OffcpuPhase {
    #[default]
    All,
    /// Sleeping (not runnable) until woken.
    Blocked,
    /// Runnable but waiting for a CPU (preempted, yielded, woken).
    Runqueue,
}

impl OffcpuPhase {
    fn tag(self) -> u32 {
        match self {
            Self::All => 0,
            Self::Blocked => 1,
            Self::Runqueue => 2,
        }
    }
}

/// What to profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffcpuConfig {
    pub phase: OffcpuPhase,
    /// Shorter intervals are ignored (default 1 ms).
    pub min_duration_ns: u64,
    /// Only this process (tgid); 0: all.
    pub tgid: u32,
    /// Only tasks in this cgroup (inode of its cpu cgroup directory); 0: all.
    pub cgroup_ino: u64,
    pub cgroup_v2: bool,
}

impl Default for OffcpuConfig {
    fn default() -> Self {
        Self {
            phase: OffcpuPhase::All,
            min_duration_ns: 1_000_000,
            tgid: 0,
            cgroup_ino: 0,
            cgroup_v2: false,
        }
    }
}

/// One dumped aggregate with its stacks (innermost first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffcpuSample {
    pub key: OffcpuKey,
    pub value: OffcpuValue,
    pub user_stack: Vec<u64>,
    pub kernel_stack: Vec<u64>,
}

/// Self-monitoring counters (summed over CPUs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OffcpuStats {
    pub stack_failures: u64,
    pub state_full: u64,
    pub counts_full: u64,
    pub missed_wakeups: u64,
}

pub struct OffcpuProbe {
    links: Vec<Link>,
    skel: offcpu_skel::OffcpuSkel<'static>,
    malformed_entries: u64,
    /// `BPF_MAP_LOOKUP_AND_DELETE_ELEM` on hash maps (5.14+) was refused.
    no_lookup_and_delete: bool,
}

/// `offcpu_stacks` capacity (`STACK_ENTRIES` in bpf/offcpu.bpf.c).
const STACK_ENTRIES: usize = 16384;
/// Offset of `struct offcpu_key` in `struct offcpu_state`.
const STATE_KEY_OFFSET: usize = 8;

impl OffcpuProbe {
    /// Load `bpf/offcpu.bpf.o` with the filters patched in and attach the
    /// scheduler raw tracepoints.
    pub fn attach(config: &OffcpuConfig) -> Result<Self, BpfError> {
        let mut builder = offcpu_skel::OffcpuSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("offcpu.bpf.o", e))?;
        {
            let rodata = open.maps.rodata_data.as_deref_mut().ok_or_else(|| {
                BpfError::KernelFeatureMissing {
                    detail: "offcpu: .rodata is not mmapped".into(),
                }
            })?;
            rodata.filter_tgid = config.tgid;
            rodata.filter_cgroup_ino = config.cgroup_ino;
            rodata.filter_cgroup_v2 = u32::from(config.cgroup_v2);
            rodata.filter_phase = config.phase.tag();
            rodata.filter_min_duration_ns = config.min_duration_ns;
        }
        let skel = open.load().map_err(|e| map_load_err("offcpu.bpf.o", e))?;
        let progs = &skel.progs;
        let mut links = Vec::new();
        for (prog, name, tp) in [
            (
                &progs.offcpu_sched_switch,
                "offcpu_sched_switch",
                "sched_switch",
            ),
            (
                &progs.offcpu_sched_wakeup,
                "offcpu_sched_wakeup",
                "sched_wakeup",
            ),
            (
                &progs.offcpu_sched_wakeup_new,
                "offcpu_sched_wakeup_new",
                "sched_wakeup_new",
            ),
            (
                &progs.offcpu_process_exit,
                "offcpu_process_exit",
                "sched_process_exit",
            ),
            (
                &progs.offcpu_process_free,
                "offcpu_process_free",
                "sched_process_free",
            ),
        ] {
            links.push(
                prog.attach_raw_tracepoint(tp)
                    .map_err(|e| map_attach_err(name, &format!("raw_tp/{tp}"), e))?,
            );
        }
        Ok(Self {
            links,
            skel,
            malformed_entries: 0,
            no_lookup_and_delete: false,
        })
    }

    /// Stop profiling.
    pub fn detach(&mut self) {
        self.links.clear();
    }

    fn stack(&self, id: i32, cache: &mut HashMap<i32, Vec<u64>>) -> Vec<u64> {
        if id < 0 {
            return Vec::new();
        }
        cache
            .entry(id)
            .or_insert_with(|| {
                let bytes = self
                    .skel
                    .maps
                    .offcpu_stacks
                    .lookup(&id.to_le_bytes(), MapFlags::ANY)
                    .ok()
                    .flatten();
                bytes
                    .map(|b| {
                        b.chunks_exact(8)
                            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                            .take_while(|&a| a != 0)
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .clone()
    }

    /// Dump the aggregates with their stacks (call after `detach`).
    pub fn dump(&mut self) -> Result<Vec<OffcpuSample>, BpfError> {
        let map = &self.skel.maps.offcpu_counts;
        let mut entries = Vec::new();
        for key in map.keys() {
            let Some(value) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("offcpu_counts", e))?
            else {
                continue;
            };
            match (
                OffcpuKey::from_le_bytes(&key),
                OffcpuValue::from_le_bytes(&value),
            ) {
                (Ok(k), Ok(v)) => entries.push((k, v)),
                _ => self.malformed_entries += 1,
            }
        }
        let mut cache = HashMap::new();
        Ok(entries
            .into_iter()
            .map(|(key, value)| OffcpuSample {
                user_stack: self.stack(key.user_stack_id, &mut cache),
                kernel_stack: self.stack(key.kernel_stack_id, &mut cache),
                key,
                value,
            })
            .collect())
    }

    /// Read and remove every aggregate while tracing continues (continuous
    /// profiling windows), with its stacks. Stack ids are never freed by the
    /// kernel side: once `offcpu_stacks` is half full, the stacks no open
    /// interval refers to are deleted (a stack captured between that scan
    /// and the delete loses its frames). Atomic per key with
    /// `BPF_MAP_LOOKUP_AND_DELETE_ELEM` (5.14+), else lookup + delete.
    pub fn drain(&mut self) -> Result<Vec<OffcpuSample>, BpfError> {
        let map = &self.skel.maps.offcpu_counts;
        let keys: Vec<Vec<u8>> = map.keys().collect();
        let mut entries = Vec::with_capacity(keys.len());
        for key in keys {
            let value = if self.no_lookup_and_delete {
                None
            } else {
                match map.lookup_and_delete(&key) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        self.no_lookup_and_delete = true;
                        None
                    }
                }
            };
            let value = match value {
                Some(v) => v,
                None => {
                    let v = map
                        .lookup(&key, MapFlags::ANY)
                        .map_err(|e| map_load_err("offcpu_counts", e))?;
                    // Only ENOENT can fail here: this is the sole deleter.
                    let _ = map.delete(&key);
                    v
                }
            };
            let Some(value) = value else {
                continue;
            };
            match (
                OffcpuKey::from_le_bytes(&key),
                OffcpuValue::from_le_bytes(&value),
            ) {
                (Ok(k), Ok(v)) => entries.push((k, v)),
                _ => self.malformed_entries += 1,
            }
        }
        let mut cache = HashMap::new();
        let samples = entries
            .into_iter()
            .map(|(key, value)| OffcpuSample {
                user_stack: self.stack(key.user_stack_id, &mut cache),
                kernel_stack: self.stack(key.kernel_stack_id, &mut cache),
                key,
                value,
            })
            .collect();
        self.trim_stacks();
        Ok(samples)
    }

    /// Delete the stacks no open interval refers to once the stack map is
    /// half full.
    fn trim_stacks(&self) {
        let stacks = &self.skel.maps.offcpu_stacks;
        let ids: Vec<Vec<u8>> = stacks.keys().collect();
        if ids.len() < STACK_ENTRIES / 2 {
            return;
        }
        let mut live = std::collections::HashSet::new();
        let states = &self.skel.maps.offcpu_states;
        for task in states.keys() {
            let Ok(Some(state)) = states.lookup(&task, MapFlags::ANY) else {
                continue;
            };
            if let Some(Ok(key)) = state
                .get(STATE_KEY_OFFSET..STATE_KEY_OFFSET + OffcpuKey::SIZE)
                .map(OffcpuKey::from_le_bytes)
            {
                live.insert(key.user_stack_id);
                live.insert(key.kernel_stack_id);
            }
        }
        for id in ids {
            let Ok(bytes) = <[u8; 4]>::try_from(id.as_slice()) else {
                continue;
            };
            if !live.contains(&i32::from_le_bytes(bytes)) {
                let _ = stacks.delete(&id);
            }
        }
    }

    /// Entries in `offcpu_stacks`.
    pub fn stack_entries(&self) -> usize {
        self.skel.maps.offcpu_stacks.keys().count()
    }

    /// Counters summed over CPUs.
    pub fn stats(&self) -> OffcpuStats {
        let map = &self.skel.maps.offcpu_stats;
        let sum = |idx: u32| -> u64 {
            map.lookup_percpu(&idx.to_le_bytes(), MapFlags::ANY)
                .ok()
                .flatten()
                .map(|per_cpu| {
                    per_cpu
                        .iter()
                        .filter_map(|v| v.get(..8))
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                        .sum()
                })
                .unwrap_or(0)
        };
        OffcpuStats {
            stack_failures: sum(0),
            state_full: sum(1),
            counts_full: sum(2),
            missed_wakeups: sum(3),
        }
    }

    /// Tasks with an open off-CPU interval (`offcpu_states` entries):
    /// bounded by the selected live tasks once exits are cleaned up.
    pub fn states_in_flight(&self) -> usize {
        self.skel.maps.offcpu_states.keys().count()
    }

    pub fn malformed_entries(&self) -> u64 {
        self.malformed_entries
    }
}
