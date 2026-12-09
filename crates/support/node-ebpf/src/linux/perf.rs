//! RAII-owned on-CPU sampler: the perf program on one sampling event per
//! online CPU — hardware cycles when the PMU allows, else the software
//! cpu_clock; `counts` is dumped after
//! [`CpuSamplerProbe::detach`].

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject};

pub use super::perf_event::CpuEvent;
use super::perf_event::{Sampling, online_cpus, open_cpu_event};
use super::{map_attach_err, map_load_err, perf_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::PerfStackKey;

/// What to sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuSamplerConfig {
    /// Samples per second per CPU (default 99).
    pub frequency_hz: u64,
    /// Only this process (tgid); 0: all.
    pub tgid: u32,
    /// Only tasks in this cgroup (inode of its cpu cgroup directory); 0: all.
    pub cgroup_ino: u64,
    /// The cgroup is on the unified (v2) hierarchy.
    pub cgroup_v2: bool,
    /// Which sampling event to use.
    pub pmu: PmuPolicy,
}

/// Hardware PMU vs software clock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PmuPolicy {
    /// Hardware cycles, falling back to the software cpu_clock.
    #[default]
    PreferHardware,
    /// Hardware cycles or fail.
    RequireHardware,
    /// Software cpu_clock only.
    SoftwareOnly,
}

impl Default for CpuSamplerConfig {
    fn default() -> Self {
        Self {
            frequency_hz: 99,
            tgid: 0,
            cgroup_ino: 0,
            cgroup_v2: false,
            pmu: PmuPolicy::PreferHardware,
        }
    }
}

pub struct CpuSamplerProbe {
    links: Vec<Link>,
    skel: perf_skel::PerfSkel<'static>,
    event: CpuEvent,
    hardware_error: Option<String>,
    malformed_entries: u64,
    /// `BPF_MAP_LOOKUP_AND_DELETE_ELEM` on hash maps (5.14+) was refused:
    /// drain with lookup + delete.
    no_lookup_and_delete: bool,
}

impl CpuSamplerProbe {
    /// Load `bpf/perf.bpf.o` with the filters patched in and attach it to a
    /// cpu_clock event on every online CPU.
    pub fn attach(config: &CpuSamplerConfig) -> Result<Self, BpfError> {
        let mut builder = perf_skel::PerfSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let mut open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("perf.bpf.o", e))?;
        {
            let rodata = open.maps.rodata_data.as_deref_mut().ok_or_else(|| {
                BpfError::KernelFeatureMissing {
                    detail: "perf: .rodata is not mmapped".into(),
                }
            })?;
            rodata.filter_tgid = config.tgid;
            rodata.filter_cgroup_ino = config.cgroup_ino;
            rodata.filter_cgroup_v2 = u32::from(config.cgroup_v2);
        }
        let skel = open.load().map_err(|e| map_load_err("perf.bpf.o", e))?;
        let frequency = Sampling::Frequency(config.frequency_hz.max(1));
        let (event, links, hardware_error) = match config.pmu {
            PmuPolicy::SoftwareOnly => (
                CpuEvent::SoftwareCpuClock,
                attach_all(&skel, CpuEvent::SoftwareCpuClock, frequency)?,
                None,
            ),
            PmuPolicy::RequireHardware => (
                CpuEvent::HardwareCycles,
                attach_all(&skel, CpuEvent::HardwareCycles, frequency)?,
                None,
            ),
            PmuPolicy::PreferHardware => {
                match attach_all(&skel, CpuEvent::HardwareCycles, frequency) {
                    Ok(links) => (CpuEvent::HardwareCycles, links, None),
                    Err(hw) => match attach_all(&skel, CpuEvent::SoftwareCpuClock, frequency) {
                        Ok(links) => (CpuEvent::SoftwareCpuClock, links, Some(hw.to_string())),
                        Err(sw) => {
                            return Err(BpfError::KernelFeatureMissing {
                                detail: format!(
                                    "perf: hardware PMU: {hw}; software cpu_clock: {sw}"
                                ),
                            });
                        }
                    },
                }
            }
        };
        Ok(Self {
            links,
            skel,
            event,
            hardware_error,
            malformed_entries: 0,
            no_lookup_and_delete: false,
        })
    }

    /// The sampling event in use.
    pub fn event(&self) -> CpuEvent {
        self.event
    }

    /// Why the hardware PMU was not used (set only after a fallback).
    pub fn hardware_error(&self) -> Option<&str> {
        self.hardware_error.as_deref()
    }

    /// CPUs sampled.
    pub fn cpus(&self) -> usize {
        self.links.len()
    }

    /// Stop sampling (closes the perf events).
    pub fn detach(&mut self) {
        self.links.clear();
    }

    /// Dump `(stack key, sample count)` (call after [`detach`](Self::detach)).
    pub fn dump(&mut self) -> Result<Vec<(PerfStackKey, u64)>, BpfError> {
        let map = &self.skel.maps.counts;
        let mut out = Vec::new();
        for key in map.keys() {
            let Some(value) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("counts", e))?
            else {
                continue;
            };
            match (
                PerfStackKey::from_le_bytes(&key),
                <[u8; 8]>::try_from(value.as_slice()),
            ) {
                (Ok(k), Ok(v)) => out.push((k, u64::from_le_bytes(v))),
                _ => self.malformed_entries += 1,
            }
        }
        Ok(out)
    }

    /// Read and remove every count while sampling continues (continuous
    /// profiling windows). Atomic per key with
    /// `BPF_MAP_LOOKUP_AND_DELETE_ELEM` (5.14+); older kernels fall back to
    /// lookup + delete, where a sample landing between the two is lost.
    pub fn drain(&mut self) -> Result<Vec<(PerfStackKey, u64)>, BpfError> {
        let map = &self.skel.maps.counts;
        let keys: Vec<Vec<u8>> = map.keys().collect();
        let mut out = Vec::with_capacity(keys.len());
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
                        .map_err(|e| map_load_err("counts", e))?;
                    // Only ENOENT can fail here: this is the sole deleter.
                    let _ = map.delete(&key);
                    v
                }
            };
            let Some(value) = value else {
                continue;
            };
            match (
                PerfStackKey::from_le_bytes(&key),
                <[u8; 8]>::try_from(value.as_slice()),
            ) {
                (Ok(k), Ok(v)) => out.push((k, u64::from_le_bytes(v))),
                _ => self.malformed_entries += 1,
            }
        }
        Ok(out)
    }

    pub fn malformed_entries(&self) -> u64 {
        self.malformed_entries
    }
}

/// Attach the sampler to `event` on every online CPU; on any failure the
/// links made so far are dropped (closing their events).
fn attach_all(
    skel: &perf_skel::PerfSkel<'static>,
    event: CpuEvent,
    sampling: Sampling,
) -> Result<Vec<Link>, BpfError> {
    let mut links = Vec::new();
    let cpus = online_cpus();
    // Test hook: hardware cycles fail on the last CPU, as perf_event_open
    // does without a PMU (ENOENT), after the others were opened — the
    // fallback must drop those links.
    let simulate_no_pmu = event == CpuEvent::HardwareCycles
        && std::env::var_os("NODE_EBPF_SIMULATE_NO_PMU").is_some();
    for (i, &cpu) in cpus.iter().enumerate() {
        if simulate_no_pmu && i + 1 == cpus.len() {
            return Err(BpfError::KernelFeatureMissing {
                detail: format!(
                    "perf_event_open({}) failed: {} (simulated)",
                    event.as_str(),
                    std::io::Error::from_raw_os_error(libc::ENOENT)
                ),
            });
        }
        let fd = open_cpu_event(event, -1, cpu, sampling)?;
        match skel.progs.perf_cpu_clock_sample.attach_perf_event(fd) {
            Ok(link) => links.push(link),
            Err(e) => {
                // SAFETY: the fd was not handed to a link.
                unsafe { libc::close(fd) };
                return Err(map_attach_err("perf_cpu_clock_sample", event.as_str(), e));
            }
        }
    }
    if links.is_empty() {
        return Err(BpfError::KernelFeatureMissing {
            detail: "perf: no online CPU".into(),
        });
    }
    Ok(links)
}
