//! RAII-owned `netdev_bonding_lacp` probe: attach the
//! `ad_disable_collecting_distributing` kprobe (bonding module), read the
//! perf buffer, decode notification records. The record is empty by
//! design — bonding is a loadable module, so the probe reads nothing
//! from module data structures; user space enriches from
//! `/proc/net/bonding`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder};

use super::{map_attach_err, map_load_err, netdev_bonding_lacp_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{NetdevBondingLacpEvent, NetdevBondingLacpProbeStats};

/// Loaded and attached `netdev_bonding_lacp` probe (see `OomProbe` for
/// the ownership/drop-order contract).
pub struct NetdevBondingLacpProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Option<Link>,
    #[allow(dead_code)]
    skel: netdev_bonding_lacp_skel::NetdevBondingLacpSkel<'static>,
    events: Arc<Mutex<Vec<NetdevBondingLacpEvent>>>,
    stats: Arc<Mutex<NetdevBondingLacpProbeStats>>,
}

impl NetdevBondingLacpProbe {
    /// Load `bpf/netdev_bonding_lacp.bpf.o` and attach the kprobe. The
    /// attach target lives in the bonding module; on hosts without a
    /// loaded 802.3ad bond the symbol is absent and the caller reports the
    /// collector as Degraded/Unsupported.
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = netdev_bonding_lacp_skel::NetdevBondingLacpSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("netdev_bonding_lacp.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("netdev_bonding_lacp.bpf.o", e))?;
        let link = skel
            .progs
            .ad_disable
            .attach_kprobe(false, "ad_disable_collecting_distributing")
            .map_err(|e| {
                map_attach_err("ad_disable", "kprobe/ad_disable_collecting_distributing", e)
            })?;

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(NetdevBondingLacpProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.ad_event_map)
            .sample_cb(
                move |_cpu, data| match NetdevBondingLacpEvent::from_le_bytes(data) {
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
            .map_err(|e| map_load_err("netdev_bonding_lacp perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links: Some(link),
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
    pub fn take_events(&self) -> Vec<NetdevBondingLacpEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> NetdevBondingLacpProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for NetdevBondingLacpProbe {
    fn name(&self) -> &str {
        "netdev_bonding_lacp"
    }

    fn attach(&mut self) -> Result<(), BpfError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<(), BpfError> {
        self.poll(10)
    }

    fn detach(&mut self) {
        self.perf.lock().unwrap().take();
        self.links.take();
    }
}
