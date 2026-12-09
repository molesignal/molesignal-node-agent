//! RAII-owned `tcp_retransmit` probe: TCP retransmission reporting from
//! `tcp_retransmit_skb` / `tcp_retransmit_synack` tracepoints and the
//! `tcp_send_loss_probe` kprobe. Malformed samples (ABI skew) and lost
//! perf-buffer samples are counted and reported.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, OpenObject, PerfBuffer, PerfBufferBuilder, TracepointCategory};

use super::{map_attach_err, map_load_err, skeleton_storage, tcp_retransmit_skel};
use crate::BpfError;
use crate::abi::{TcpRetransmitEvent, TcpRetransmitProbeStats};

/// Loaded and attached `tcp_retransmit` probe (see `OomProbe` for the
/// ownership and drop-order contract).
pub struct TcpRetransmitProbe {
    perf: Mutex<Option<PerfBuffer<'static>>>,
    links: Vec<Link>,
    #[allow(dead_code)]
    skel: tcp_retransmit_skel::TcpRetransmitSkel<'static>,
    events: Arc<Mutex<Vec<TcpRetransmitEvent>>>,
    stats: Arc<Mutex<TcpRetransmitProbeStats>>,
}

impl TcpRetransmitProbe {
    /// Load `bpf/tcp_retransmit.bpf.o` and attach the three hooks. The
    /// two tracepoints are mandatory; the TLP kprobe is optional (its
    /// symbol may be inlined away on some kernels) and a failed attach
    /// only disables TLP reporting.
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = tcp_retransmit_skel::TcpRetransmitSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("tcp_retransmit.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("tcp_retransmit.bpf.o", e))?;

        let mut links = Vec::new();
        let skb = skel
            .progs
            .retrans_skb
            .attach_tracepoint(TracepointCategory::Tcp, "tcp_retransmit_skb")
            .map_err(|e| map_attach_err("retrans_skb", "tracepoint/tcp/tcp_retransmit_skb", e))?;
        links.push(skb);
        let synack = skel
            .progs
            .retrans_synack
            .attach_tracepoint(TracepointCategory::Tcp, "tcp_retransmit_synack")
            .map_err(|e| {
                map_attach_err("retrans_synack", "tracepoint/tcp/tcp_retransmit_synack", e)
            })?;
        links.push(synack);
        // TLP kprobe: optional (inlined away on some kernels).
        match skel
            .progs
            .retrans_tlp
            .attach_kprobe(false, "tcp_send_loss_probe")
        {
            Ok(link) => links.push(link),
            Err(e) => {
                let _ = map_attach_err("retrans_tlp", "kprobe/tcp_send_loss_probe", e);
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(Mutex::new(TcpRetransmitProbeStats::default()));
        let perf_events = Arc::clone(&events);
        let sample_stats = Arc::clone(&stats);
        let lost_stats = Arc::clone(&stats);

        let perf = PerfBufferBuilder::new(&skel.maps.perf_events)
            .sample_cb(
                move |_cpu, data| match TcpRetransmitEvent::from_le_bytes(data) {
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
            .map_err(|e| map_load_err("tcp_retransmit perf buffer", e))?;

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
    pub fn take_events(&self) -> Vec<TcpRetransmitEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Current lost/malformed sample counters.
    pub fn stats(&self) -> TcpRetransmitProbeStats {
        self.stats.lock().unwrap().clone()
    }
}

impl crate::BpfProbe for TcpRetransmitProbe {
    fn name(&self) -> &str {
        "tcp_retransmit"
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
