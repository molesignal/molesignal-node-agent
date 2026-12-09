//! RAII-owned `netdev_txqueue_timeout` probe: attach the
//! `net/net_dev_xmit_timeout` tracepoint, read the perf buffer, decode typed
//! records. Malformed samples (ABI skew) and lost perf-buffer samples are
//! counted and reported, never silently dropped.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder, TracepointCategory};

use super::{map_attach_err, map_load_err, netdev_txqueue_timeout_skel, skeleton_storage};
use crate::BpfError;
use crate::abi::{NetdevTxqueueTimeoutEvent, NetdevTxqueueTimeoutProbeStats};

/// Loaded and attached `netdev_txqueue_timeout` probe (see `OomProbe` for
/// the ownership/drop-order contract).
pub struct NetdevTxqueueTimeoutProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Vec<Link>,
    #[allow(dead_code)]
    skel: netdev_txqueue_timeout_skel::NetdevTxqueueTimeoutSkel<'static>,
    events: Arc<Mutex<Vec<NetdevTxqueueTimeoutEvent>>>,
    stats: Arc<Mutex<NetdevTxqueueTimeoutProbeStats>>,
}

impl NetdevTxqueueTimeoutProbe {
    /// Load `bpf/netdev_txqueue_timeout.bpf.o`, attach the tracepoint and
    /// start reading the perf buffer.
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = netdev_txqueue_timeout_skel::NetdevTxqueueTimeoutSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("netdev_txqueue_timeout.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("netdev_txqueue_timeout.bpf.o", e))?;
        let link = skel
            .progs
            .net_dev_xmit_timeout
            .attach_tracepoint(TracepointCategory::Net, "net_dev_xmit_timeout")
            .map_err(|e| {
                map_attach_err(
                    "net_dev_xmit_timeout",
                    "tracepoint/net/net_dev_xmit_timeout",
                    e,
                )
            })?;

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(NetdevTxqueueTimeoutProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.perf_events)
            .sample_cb(
                move |_cpu, data| match NetdevTxqueueTimeoutEvent::from_le_bytes(data) {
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
            .map_err(|e| map_load_err("netdev_txqueue_timeout perf buffer", e))?;

        Ok(Self {
            perf: Mutex::new(Some(perf)),
            links: vec![link],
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
    pub fn take_events(&self) -> Vec<NetdevTxqueueTimeoutEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> NetdevTxqueueTimeoutProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for NetdevTxqueueTimeoutProbe {
    fn name(&self) -> &str {
        "netdev_txqueue_timeout"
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
