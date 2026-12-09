//! Attach feasibility probe: proves that the four representative probe
//! categories the collectors use attach on
//! the running kernel:
//!
//! | category        | BPF section                       | future collector |
//! |-----------------|-----------------------------------|------------------|
//! | kprobe          | `kprobe/oom_kill_process`         | oom              |
//! | tracepoint      | `tracepoint/sched/sched_wakeup_new` | runqlat        |
//! | tracepoint      | `tracepoint/skb/kfree_skb`        | dropwatch        |
//! | perf_event      | `perf_event` (software cpu_clock) | on-CPU profile   |
//!
//! Attach order is kprobe -> tracepoints -> perf_event; each program is
//! attached individually so a failure names the category and target that
//! broke (e.g. missing `CONFIG_PERF_EVENTS` privileges).

use std::os::raw::c_int;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, ProgramMut, TracepointCategory};

use super::{feasibility_skel, map_attach_err, map_load_err, skeleton_storage};
use crate::BpfError;

/// All four probes attached successfully; links are RAII-owned and detach on
/// drop.
pub struct FeasibilityProbe {
    // RAII-owned only: never read, but dropping it last closes the object's
    // maps/FDs after the links detach.
    #[allow(dead_code)]
    skel: feasibility_skel::FeasibilitySkel<'static>,
    _links: Vec<Link>,
}

impl FeasibilityProbe {
    /// Load `bpf/feasibility.bpf.o` and attach every probe. The returned
    /// error names the failing category.
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = feasibility_skel::FeasibilitySkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            // Prints the libbpf debug stream (verifier log, relocation and
            // BTF diagnostics) to stdout for troubleshooting load failures.
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("feasibility.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("feasibility.bpf.o", e))?;

        let mut links = Vec::new();
        Self::attach_kprobe(&skel.progs.probe_kprobe, &mut links)?;
        Self::attach_tracepoint(
            &skel.progs.probe_tp_sched_wakeup_new,
            TracepointCategory::Sched,
            "sched_wakeup_new",
            &mut links,
        )?;
        Self::attach_tracepoint(
            &skel.progs.probe_tp_kfree_skb,
            TracepointCategory::Skb,
            "kfree_skb",
            &mut links,
        )?;
        Self::attach_perf_event(&skel.progs.probe_perf_cpu_clock, &mut links)?;

        Ok(Self {
            skel,
            _links: links,
        })
    }

    fn attach_kprobe(prog: &ProgramMut, links: &mut Vec<Link>) -> Result<(), BpfError> {
        let link = prog
            .attach_kprobe(false, "oom_kill_process")
            .map_err(|e| map_attach_err("probe_kprobe", "kprobe/oom_kill_process", e))?;
        links.push(link);
        Ok(())
    }

    fn attach_tracepoint(
        prog: &ProgramMut,
        category: TracepointCategory,
        target: &str,
        links: &mut Vec<Link>,
    ) -> Result<(), BpfError> {
        let link = prog
            .attach_tracepoint(category, target)
            .map_err(|e| map_attach_err("tracepoint", target, e))?;
        links.push(link);
        Ok(())
    }

    fn attach_perf_event(prog: &ProgramMut, links: &mut Vec<Link>) -> Result<(), BpfError> {
        let fd = open_software_cpu_clock()?;
        let link = prog
            .attach_perf_event(fd)
            .map_err(|e| map_attach_err("probe_perf_cpu_clock", "perf_event", e))?;
        links.push(link);
        Ok(())
    }
}

/// A software `cpu_clock` event for the current process (pid 0, cpu -1)
/// with sample_period 1, the configuration the on-CPU profiler uses.
fn open_software_cpu_clock() -> Result<c_int, BpfError> {
    super::perf_event::open_software_cpu_clock(0, -1, super::perf_event::Sampling::Period(1))
}
