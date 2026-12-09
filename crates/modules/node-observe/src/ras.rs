//! `ras` event tracer: hardware error events (MCE/EDAC/GHES/AER/
//! threshold).
//!
//! The BPF side delivers a tagged `ras_event` carrying the raw tracepoint
//! payload; this module decodes each of the six payload types into the
//! event body's json tags (`dev`/`event`/`type`/`timestamp`/`info`). The
//! MCE-threshold (THR) interrupt storm is suppressed by a flat backoff
//! window (default 1800 s); every event still bumps the per-type `hw_err_total` counter.

use std::collections::BTreeMap;
use std::sync::Arc;

use host_observe::event::{EventDomain, EventKind, HostEvent, Severity};
use host_observe::metric::{MetricRecord, MetricValue, Temporality};
#[cfg(target_os = "linux")]
use node_ebpf::BpfProbe;
use node_ebpf::abi::{RAS_EVENT_INFO_SIZE, RasEvent, RasProbeStats};
use uuid::Uuid;

use crate::collector::{CollectedRecord, Collector, CollectorId, CollectorKind};

/// HW_ERR_* union tags — must stay in sync with `bpf/ras.bpf.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RasHwErrType {
    Mce,
    Edac,
    NonStandard,
    Aer,
    Thr,
    ArmGhes,
}

impl RasHwErrType {
    /// Prometheus `type` label.
    pub fn label(self) -> &'static str {
        match self {
            RasHwErrType::Mce => "mce",
            RasHwErrType::Edac => "edac",
            RasHwErrType::NonStandard => "acpi",
            RasHwErrType::Aer => "aer",
            RasHwErrType::Thr => "thr",
            RasHwErrType::ArmGhes => "arm_ghes",
        }
    }

    fn from_tag(tag: u32) -> Option<Self> {
        match tag {
            0 => Some(RasHwErrType::Mce),
            1 => Some(RasHwErrType::Edac),
            2 => Some(RasHwErrType::NonStandard),
            3 => Some(RasHwErrType::Aer),
            4 => Some(RasHwErrType::Thr),
            5 => Some(RasHwErrType::ArmGhes),
            _ => None,
        }
    }
}

/// Error-severity strings.
const ERR_CORRECTED: &str = "Corrected";
const ERR_UNCORRECTED_RECOVERABLE: &str = "UncorrectedRecoverable";
const ERR_UNCORRECTED_DEFERRED: &str = "UncorrectedDeferred";
const ERR_UNCORRECTED_FATAL: &str = "UncorrectedFatal";
const ERR_INFO: &str = "Info";
const ERR_UNKNOWN: &str = "unknown";

/// MCE status MSR bits (include/uapi/linux/mce.h).
const MCI_STATUS_DEFERRED: u64 = 1 << 44;
const MCI_STATUS_UC: u64 = 1 << 61;

fn mce_err_type(status: u64) -> &'static str {
    if status & MCI_STATUS_DEFERRED != 0 {
        return ERR_UNCORRECTED_DEFERRED;
    }
    if status & MCI_STATUS_UC != 0 {
        return ERR_UNCORRECTED_RECOVERABLE;
    }
    ERR_CORRECTED
}

/// EDAC hw_event_mc_err_type (include/linux/edac.h).
fn edac_err_type(err_type: u32) -> &'static str {
    match err_type {
        0x0 => ERR_CORRECTED,
        0x1 => ERR_UNCORRECTED_RECOVERABLE,
        0x2 => ERR_UNCORRECTED_DEFERRED,
        0x3 => ERR_UNCORRECTED_FATAL,
        0x4 => ERR_INFO,
        _ => ERR_UNKNOWN,
    }
}

/// ACPI GHES severity (include/acpi/ghes.h) via ghes_edac mapping.
fn acpi_err_type(sev: u8) -> &'static str {
    match sev {
        0x0 => ERR_INFO,
        0x1 => ERR_CORRECTED,
        0x2 => ERR_UNCORRECTED_RECOVERABLE,
        0x3 => ERR_UNCORRECTED_FATAL,
        _ => ERR_UNKNOWN,
    }
}

/// PCIe AER severity (include/linux/aer.h).
fn aer_err_type(severity: u8) -> &'static str {
    match severity {
        2 => ERR_CORRECTED,
        1 => ERR_UNCORRECTED_FATAL,
        0 => ERR_UNCORRECTED_RECOVERABLE,
        _ => ERR_UNKNOWN,
    }
}

/// C-string at a `__data_loc`-style offset: the u32 holds the absolute
/// byte offset from the trace-event start in its low 16 bits; `base` is
/// the fixed-portion size of the payload struct.
fn cstring(buf: &[u8], raw_offset: u32, base: u32) -> String {
    let abs = raw_offset & 0xffff;
    if abs < base {
        return String::new();
    }
    let off = (abs - base) as usize;
    if off >= buf.len() {
        return String::new();
    }
    let end = buf[off..]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(buf.len() - off);
    String::from_utf8_lossy(&buf[off..off + end]).to_string()
}

/// LE primitive readers over the raw payload.
struct Le<'a> {
    b: &'a [u8],
}

impl Le<'_> {
    fn u8(&self, off: usize) -> u8 {
        self.b.get(off).copied().unwrap_or(0)
    }
    fn u16(&self, off: usize) -> u16 {
        let s = self.b.get(off..off + 2).unwrap_or(&[0, 0]);
        u16::from_le_bytes([s[0], s[1]])
    }
    fn u32(&self, off: usize) -> u32 {
        let s = self.b.get(off..off + 4).unwrap_or(&[0; 4]);
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    }
    fn u64(&self, off: usize) -> u64 {
        let s = self.b.get(off..off + 8).unwrap_or(&[0; 8]);
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        u64::from_le_bytes(a)
    }
    fn i8(&self, off: usize) -> i8 {
        self.u8(off) as i8
    }
}

/// Fixed-portion payload sizes per event type.
const BASE_EDAC: u32 = 60;
const BASE_ACPI: u32 = 56;
const BASE_AER: u32 = 36;

/// Decoded RAS tracing data (the event body's json tags).
#[derive(Debug, Clone, PartialEq)]
pub struct RasTracingData {
    pub device: String,
    pub event: String,
    pub err_type: String,
    pub timestamp: u64,
    pub info: serde_json::Value,
}

/// Decode one raw event by union tag.
pub fn decode_ras_event(ev: &RasEvent) -> Option<RasTracingData> {
    let p = Le { b: &ev.info };
    let make = |device: &str, event: &str, err_type: &str, info: serde_json::Value| {
        Some(RasTracingData {
            device: device.to_string(),
            event: event.to_string(),
            err_type: err_type.to_string(),
            timestamp: ev.timestamp,
            info,
        })
    };
    match RasHwErrType::from_tag(ev.type_)? {
        RasHwErrType::Mce => {
            // struct trace_event_raw_mce_record (x86 uapi mce.h). `Pad` is
            // the 8-byte trace_entry.
            let status = p.u64(24); // after pad/mcgcap/mcgstatus
            make(
                "CPU/MEM",
                "MCE",
                mce_err_type(status),
                serde_json::json!({
                    "mcg_cpu_cap": p.u64(8),
                    "mcg_msr_status": p.u64(16),
                    "banks_msr_status": status,
                    "banks_msr_addr": p.u64(32),
                    "banks_msr_misc": p.u64(40),
                    "mca_synd_msr": p.u64(48),
                    "mca_ipid_msr": p.u64(56),
                    "instr_pointer": p.u64(64),
                    "tsc_timestamp": p.u64(72),
                    "walltime": p.u64(80),
                    "cpu": p.u32(88),
                    "cpuid": p.u32(92),
                    "apicid": p.u32(96),
                    "socketid": p.u32(100),
                    "code_seg": p.u8(104),
                    "bank": p.u8(105),
                    "cpuvendor": p.u8(106),
                }),
            )
        }
        RasHwErrType::Edac => {
            // struct trace_event_raw_mc_event: the dynamic area
            // (error_msg/label/driver_detail) lives past the 60-byte
            // fixed portion.
            let err_type = edac_err_type(p.u32(8));
            let error_msg_offset = p.u32(12);
            let label_offset = p.u32(16);
            let err_count = p.u16(20);
            let mc_index = p.u8(22);
            let top_layer = p.i8(23);
            let mid_layer = p.i8(24);
            let low_layer = p.i8(25);
            let addr = p.u64(32);
            let grain_bits = p.u8(40);
            let syndrome = p.u64(48);
            let driver_detail = p.u32(56);
            // The dynamic strings live past the 60-byte fixed portion.
            let dyn_area = ev.info.get(BASE_EDAC as usize..).unwrap_or(&[]);
            make(
                "MEM",
                "EDAC",
                err_type,
                serde_json::json!({
                    "err_count": err_count,
                    "err_type": err_type,
                    "err_msg": cstring(dyn_area, error_msg_offset, BASE_EDAC),
                    "label": cstring(dyn_area, label_offset, BASE_EDAC),
                    "mc_index": mc_index,
                    "top_layer": top_layer,
                    "mid_layer": mid_layer,
                    "low_layer": low_layer,
                    "addr": addr,
                    "grain": 1u64 << grain_bits,
                    "syndrome": syndrome,
                    "driver": cstring(dyn_area, driver_detail, BASE_EDAC),
                }),
            )
        }
        RasHwErrType::NonStandard => {
            // struct trace_event_raw_non_standard_event.
            let sev = p.u8(40);
            let fru_txt_offset = p.u32(36);
            let len = p.u32(44);
            let buf_offset = p.u32(48);
            let mut sec_type = [0u8; 16];
            if ev.info.len() >= 24 {
                sec_type.copy_from_slice(&ev.info[8..24]);
            }
            let mut fru_id = [0u8; 16];
            if ev.info.len() >= 40 {
                fru_id.copy_from_slice(&ev.info[24..40]);
            }
            // Raw bytes at the FRU text location for the hex dump.
            let dyn_area = ev.info.get(BASE_ACPI as usize..).unwrap_or(&[]);
            let mut raw_data: Vec<u8> = Vec::new();
            let abs = fru_txt_offset & 0xffff;
            if abs >= BASE_ACPI {
                let start = (abs - BASE_ACPI) as usize;
                let end = (start as u64 + len as u64)
                    .min((RAS_EVENT_INFO_SIZE - BASE_ACPI as usize) as u64)
                    as usize;
                if start < dyn_area.len() {
                    raw_data = dyn_area[start..end.max(start)].to_vec();
                }
            }
            let _ = buf_offset;
            make(
                "ACPI",
                "NON_STANDARD",
                acpi_err_type(sev),
                serde_json::json!({
                    "severity": sev,
                    "sec_type": hex_lower(&sec_type),
                    "fru_id": hex_lower(&fru_id),
                    "fru_text": cstring(dyn_area, fru_txt_offset, BASE_ACPI),
                    "data_len": len,
                    "raw_data": raw_data.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
                }),
            )
        }
        RasHwErrType::Aer => {
            // struct trace_event_raw_aer_event.
            let dev_name_offset = p.u32(8);
            let status = p.u32(12);
            let severity = p.u8(16);
            let tlp_header_valid = p.u8(17);
            let err_type = aer_err_type(severity);
            let err_reason = pci_err_reason(status, severity == 2);
            let tlp_header = if tlp_header_valid != 0 {
                format!(
                    "{{{:#x},{:#x},{:#x},{:#x}}}",
                    p.u32(20),
                    p.u32(24),
                    p.u32(28),
                    p.u32(32)
                )
            } else {
                "not available".to_string()
            };
            let dyn_area = ev.info.get(BASE_AER as usize..).unwrap_or(&[]);
            let dev = cstring(dyn_area, dev_name_offset, BASE_AER);
            make(
                &format!("PCIe {dev}"),
                "AER",
                err_type,
                serde_json::json!({
                    "dev_name": dev,
                    "err_type": err_type,
                    "err_reason": err_reason,
                    "tlp_header": tlp_header,
                }),
            )
        }
        RasHwErrType::Thr => {
            // struct ras_thr_info written by the BPF probe.
            make(
                "CPU",
                "MCE_THRESHOLD",
                ERR_CORRECTED,
                serde_json::json!({
                    "vector": p.u32(0),
                    "cpu": p.u32(4),
                }),
            )
        }
        RasHwErrType::ArmGhes => {
            // struct trace_event_raw_arm_event (UEFI v2.7 §N.2.4.4).
            let mpidr = p.u64(8);
            let midr = p.u64(16);
            let running_state = p.u32(24);
            let psci_state = p.u32(28);
            let affinity = p.u8(32);
            let (run_state, psci) = arm_running_state(running_state, psci_state);
            make(
                "CPU",
                "ARM_GHES",
                ERR_UNKNOWN,
                serde_json::json!({
                    "mpidr": format!("{mpidr:#x}"),
                    "midr": format!("{midr:#x}"),
                    "running_state": run_state,
                    "psci_state": psci,
                    "affinity_level": if affinity == u8::MAX {
                        "N/A".to_string()
                    } else {
                        affinity.to_string()
                    },
                }),
            )
        }
    }
}

/// CPER running_state (both fields ^0 when the valid bit is absent).
fn arm_running_state(running_state: u32, psci_state: u32) -> (String, String) {
    if running_state == u32::MAX {
        return ("N/A".into(), "N/A".into());
    }
    if running_state & 1 == 1 {
        return ("running".into(), "N/A".into());
    }
    ("stopped".into(), format!("{psci_state:#x}"))
}

/// PCIe correctable status bits (PCIe Base Spec §7.8.4).
const AER_CORRECTABLE: &[(u32, &str)] = &[
    (0x1, "Receiver Error"),
    (0x40, "Bad TLP"),
    (0x80, "Bad DLLP"),
    (0x100, "REPLAY_NUM Rollover"),
    (0x1000, "Replay Timer Timeout"),
    (0x2000, "Advisory Non-Fatal Error"),
    (0x4000, "Corrected Internal Error"),
    (0x8000, "Header Log Overflow"),
];

/// PCIe uncorrectable status bits.
const AER_UNCORRECTABLE: &[(u32, &str)] = &[
    (0x1, "Undefined"),
    (0x10, "Data Link Protocol Error"),
    (0x20, "Surprise Down Error"),
    (0x1000, "Poisoned TLP"),
    (0x2000, "Flow Control Protocol Error"),
    (0x4000, "Completion Timeout"),
    (0x8000, "Completer Abort"),
    (0x10000, "Unexpected Completion"),
    (0x20000, "Receiver Overflow"),
    (0x40000, "Malformed TLP"),
    (0x80000, "ECRC Error"),
    (0x100000, "Unsupported Request Error"),
    (0x200000, "ACS Violation"),
    (0x400000, "Uncorrectable Internal Error"),
    (0x800000, "MC Blocked TLP"),
    (0x1000000, "AtomicOp Egress Blocked"),
    (0x2000000, "TLP Prefix Blocked Error"),
];

/// Lowercase hex of a byte slice, two digits per byte, no separator.
fn hex_lower(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

fn pci_err_reason(status: u32, correctable: bool) -> String {
    let table = if correctable {
        AER_CORRECTABLE
    } else {
        AER_UNCORRECTABLE
    };
    for (bit, name) in table {
        if status == *bit {
            return (*name).to_string();
        }
    }
    "unknown".to_string()
}

/// Narrow BPF port consumed by the collector.
pub trait RasSource: Send + Sync {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError>;
    fn take_events(&mut self) -> Vec<RasEvent>;
    fn stats(&self) -> RasProbeStats;
}

#[cfg(target_os = "linux")]
impl RasSource for node_ebpf::linux::RasProbe {
    fn poll(&mut self) -> Result<(), node_ebpf::BpfError> {
        BpfProbe::poll(self)
    }
    fn take_events(&mut self) -> Vec<RasEvent> {
        node_ebpf::linux::RasProbe::take_events(self)
    }
    fn stats(&self) -> RasProbeStats {
        node_ebpf::linux::RasProbe::stats(self)
    }
}

/// Flat backoff window for THR interrupt storms: the interval never grows,
/// i.e. a plain cooldown.
#[derive(Debug, Clone, Copy)]
pub struct ThrCooldown {
    pub window_ms: u64,
    next_allowed_ms: u64,
}

impl ThrCooldown {
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            next_allowed_ms: 0,
        }
    }

    /// True (and open a new window) when an event at `now_ms` passes.
    pub fn admit(&mut self, now_ms: u64) -> bool {
        if now_ms < self.next_allowed_ms {
            return false;
        }
        self.next_allowed_ms = now_ms.saturating_add(self.window_ms);
        true
    }
}

/// Default THR backoff window: 1800 s.
pub const DEFAULT_THR_BACKOFF_MS: u64 = 1_800_000;

/// RAS hardware-error tracer.
pub struct RasCollector {
    id: CollectorId,
    probe: Box<dyn RasSource>,
    platform: Arc<dyn node_platform::Platform>,
    thr_cooldown: ThrCooldown,
    /// Per-type cumulative counts (`hw_err_total`).
    counts: BTreeMap<&'static str, u64>,
    error_count: u64,
    last_lost_samples: u64,
    last_malformed_samples: u64,
}

impl std::fmt::Debug for RasCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RasCollector")
            .field("id", &self.id)
            .field("counts", &self.counts)
            .finish()
    }
}

impl RasCollector {
    pub fn new(probe: Box<dyn RasSource>, platform: Arc<dyn node_platform::Platform>) -> Self {
        Self::with_thr_backoff(probe, platform, DEFAULT_THR_BACKOFF_MS)
    }

    pub fn with_thr_backoff(
        probe: Box<dyn RasSource>,
        platform: Arc<dyn node_platform::Platform>,
        thr_backoff_ms: u64,
    ) -> Self {
        let stats = probe.stats();
        Self {
            id: CollectorId::new("ras"),
            probe,
            platform,
            thr_cooldown: ThrCooldown::new(thr_backoff_ms),
            counts: BTreeMap::new(),
            error_count: 0,
            last_lost_samples: stats.lost_samples,
            last_malformed_samples: stats.malformed_samples,
        }
    }
}

impl Collector for RasCollector {
    fn id(&self) -> &CollectorId {
        &self.id
    }

    fn kind(&self) -> CollectorKind {
        CollectorKind::Event
    }

    fn tick(&mut self) -> Vec<CollectedRecord> {
        // Events carry their kernel time (bpf_ktime_get_ns); one sampled
        // offset converts this drain's events to wall-clock time.
        let clock = node_platform::clock::MonotonicToWall::sample();
        let observed = clock.now_unix_ns();
        let now_ms = u64::try_from(observed / 1_000_000).unwrap_or(0);

        if self.probe.poll().is_err() {
            self.error_count += 1;
        }

        let Ok(resource) = self.platform.host_resource() else {
            self.error_count += 1;
            return Vec::new();
        };

        let mut records: Vec<CollectedRecord> = Vec::new();
        for event in self.probe.take_events() {
            let Some(hw_type) = RasHwErrType::from_tag(event.type_) else {
                self.error_count += 1;
                continue;
            };
            *self.counts.entry(hw_type.label()).or_default() += 1;

            // THR: interrupt storms are suppressed by the flat cooldown;
            // the counter above still records every one.
            if hw_type == RasHwErrType::Thr && !self.thr_cooldown.admit(now_ms) {
                continue;
            }

            let Some(data) = decode_ras_event(&event) else {
                self.error_count += 1;
                continue;
            };
            records.push(CollectedRecord::Event(HostEvent {
                schema_version: host_observe::event::EVENT_SCHEMA_VERSION,
                id: Uuid::now_v7(),
                domain: EventDomain::HostKernel,
                name: "ras".to_string(),
                kind: EventKind::Anomaly,
                severity: if data.err_type == ERR_CORRECTED || data.err_type == ERR_INFO {
                    Severity::Warn
                } else {
                    Severity::Error
                },
                time_unix_nano: clock.to_unix_ns(event.timestamp),
                observed_time_unix_nano: observed,
                body: serde_json::json!({
                    "dev": data.device,
                    "event": data.event,
                    "type": data.err_type,
                    "timestamp": data.timestamp,
                    "info": data.info,
                }),
                collector_name: Some("ras".to_string()),
                task_id: None,
                resource: resource.clone(),
            }));
        }

        // hw_err_total per source type.
        if !self.counts.is_empty() {
            for (label, count) in &self.counts {
                let mut labels = BTreeMap::new();
                labels.insert("type".to_string(), label.to_string());
                records.push(CollectedRecord::Metric(MetricRecord {
                    name: "molesignal_host_ras_hw_err_total".to_string(),
                    description: "total RAS hardware error events by source type".to_string(),
                    unit: None,
                    kind: host_observe::metric::MetricKind::Sum,
                    value: MetricValue::Int(*count as i64),
                    temporality: Some(Temporality::Cumulative),
                    monotonic: Some(true),
                    labels,
                    start_time_unix_nano: None,
                    time_unix_nano: observed,
                    resource: resource.clone(),
                }));
            }
        }

        // Lost/malformed sample deltas -> health event.
        let stats = self.probe.stats();
        let lost = stats.lost_samples.saturating_sub(self.last_lost_samples);
        let malformed = stats
            .malformed_samples
            .saturating_sub(self.last_malformed_samples);
        if lost > 0 || malformed > 0 {
            self.last_lost_samples = stats.lost_samples;
            self.last_malformed_samples = stats.malformed_samples;
            let schema = host_observe::builtin_lost_samples_schema();
            records.push(CollectedRecord::Event(schema.health_event(
                serde_json::json!({
                    "collector": "ras",
                    "lost_samples": lost,
                    "malformed_samples": malformed,
                }),
                observed,
                resource,
            )));
        }
        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_ebpf::BpfError;

    struct FakeSource {
        events: Vec<RasEvent>,
        stats: Arc<std::sync::Mutex<RasProbeStats>>,
    }

    impl RasSource for FakeSource {
        fn poll(&mut self) -> Result<(), BpfError> {
            Ok(())
        }
        fn take_events(&mut self) -> Vec<RasEvent> {
            std::mem::take(&mut self.events)
        }
        fn stats(&self) -> RasProbeStats {
            let s = self.stats.lock().unwrap();
            RasProbeStats {
                lost_samples: s.lost_samples,
                malformed_samples: s.malformed_samples,
            }
        }
    }

    fn raw_event(tag: u32, info: &[u8]) -> RasEvent {
        let mut ev = RasEvent {
            type_: tag,
            pad0: 0,
            timestamp: 123_456,
            info: [0u8; RAS_EVENT_INFO_SIZE],
        };
        let n = info.len().min(RAS_EVENT_INFO_SIZE);
        ev.info[..n].copy_from_slice(&info[..n]);
        ev
    }

    #[test]
    fn decodes_thr_payload() {
        let thr_payload = {
            let mut v = 12u32.to_le_bytes().to_vec();
            v.extend_from_slice(&3u32.to_le_bytes());
            v
        };
        let ev = raw_event(4, &thr_payload);
        let data = decode_ras_event(&ev).expect("thr decodes");
        assert_eq!(data.device, "CPU");
        assert_eq!(data.event, "MCE_THRESHOLD");
        assert_eq!(data.err_type, ERR_CORRECTED);
        assert_eq!(data.info["vector"], 12);
        assert_eq!(data.info["cpu"], 3);
    }

    #[test]
    fn decodes_mce_uncorrected_recoverable() {
        // pad(8) + mcgcap(8) + mcgstatus(8) + status(8 @24) with UC bit.
        let mut info = vec![0u8; 32];
        info[24..32].copy_from_slice(&(MCI_STATUS_UC).to_le_bytes());
        let ev = raw_event(0, &info);
        let data = decode_ras_event(&ev).expect("mce decodes");
        assert_eq!(data.device, "CPU/MEM");
        assert_eq!(data.event, "MCE");
        assert_eq!(data.err_type, ERR_UNCORRECTED_RECOVERABLE);
        assert_eq!(data.info["banks_msr_status"], MCI_STATUS_UC);
    }

    #[test]
    fn decodes_edac_with_dynamic_strings() {
        // Fixed portion to 60 bytes, then the dynamic strings.
        let mut info = vec![0u8; 128];
        info[8..12].copy_from_slice(&0u32.to_le_bytes()); // err_type corrected
        info[12..16].copy_from_slice(&(76u32 | (6 << 16)).to_le_bytes()); // error_msg
        info[16..20].copy_from_slice(&(96u32 | (5 << 16)).to_le_bytes()); // label
        info[20..22].copy_from_slice(&7u16.to_le_bytes()); // err_count
        info[76..82].copy_from_slice(b"handle");
        info[96..101].copy_from_slice(b"mc#0;");
        let ev = raw_event(1, &info);
        let data = decode_ras_event(&ev).expect("edac decodes");
        assert_eq!(data.err_type, ERR_CORRECTED);
        assert_eq!(data.info["err_count"], 7);
        assert_eq!(data.info["err_msg"], "handle");
        assert_eq!(data.info["label"], "mc#0;");
    }

    #[test]
    fn decodes_aer_with_dev_name_and_reason() {
        let mut info = vec![0u8; 96];
        info[8..12].copy_from_slice(&(40u32 | (4 << 16)).to_le_bytes()); // dev_name @40
        info[12..16].copy_from_slice(&0x40u32.to_le_bytes()); // status: Bad TLP
        info[16] = 2; // severity: correctable
        info[17] = 0; // tlp_header_valid
        info[40..44].copy_from_slice(b"0000"); // the dynamic string
        let ev = raw_event(3, &info);
        let data = decode_ras_event(&ev).expect("aer decodes");
        assert_eq!(data.device, "PCIe 0000");
        assert_eq!(data.event, "AER");
        assert_eq!(data.err_type, ERR_CORRECTED);
        assert_eq!(data.info["err_reason"], "Bad TLP");
        assert_eq!(data.info["tlp_header"], "not available");
    }

    #[test]
    fn decodes_arm_ghes_running_state() {
        // trace_entry(8) + mpidr(8) + midr(8) + running_state(4) +
        // psci_state(4) + affinity(1).
        let mut info = vec![0u8; 40];
        info[8..16].copy_from_slice(&0x8000_0100u64.to_le_bytes()); // mpidr
        info[24..28].copy_from_slice(&1u32.to_le_bytes()); // running
        info[32] = 2; // affinity
        let ev = raw_event(5, &info);
        let data = decode_ras_event(&ev).expect("arm decodes");
        assert_eq!(data.err_type, ERR_UNKNOWN);
        assert_eq!(data.info["running_state"], "running");
        assert_eq!(data.info["psci_state"], "N/A");
        assert_eq!(data.info["affinity_level"], "2");
        assert_eq!(data.info["mpidr"], "0x80000100");
    }

    #[test]
    fn unknown_tag_is_rejected() {
        let ev = raw_event(99, &[0u8; 8]);
        assert!(decode_ras_event(&ev).is_none());
    }

    #[test]
    fn thr_cooldown_is_a_flat_window() {
        let mut cd = ThrCooldown::new(1_000);
        assert!(cd.admit(100));
        assert!(!cd.admit(500), "inside the window");
        assert!(!cd.admit(1_099), "still inside");
        assert!(cd.admit(1_100), "window elapsed");
    }

    #[test]
    fn collector_emits_events_and_hw_err_total() {
        let collector = RasCollector::with_thr_backoff(
            Box::new(FakeSource {
                events: vec![
                    raw_event(4, &[0u8; 8]),  // THR
                    raw_event(1, &[0u8; 64]), // EDAC (all zero payload)
                ],
                stats: Arc::new(std::sync::Mutex::new(RasProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            DEFAULT_THR_BACKOFF_MS,
        );
        let mut collector = collector;
        let records = collector.tick();
        let events: Vec<_> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Event(e) => Some(e),
                _ => None,
            })
            .collect();
        // THR passes the first window; EDAC always emits.
        assert_eq!(events.len(), 2, "thr + edac events");
        assert_eq!(events[0].name, "ras");
        assert_eq!(events[0].body["event"], "MCE_THRESHOLD");
        assert_eq!(events[1].body["event"], "EDAC");
        assert_eq!(events[1].severity, Severity::Warn, "corrected -> warn");

        let metrics: Vec<_> = records
            .iter()
            .filter_map(|r| match r {
                CollectedRecord::Metric(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(metrics.len(), 2, "thr + edac counters");
        assert!(
            metrics
                .iter()
                .all(|m| m.name == "molesignal_host_ras_hw_err_total")
        );
        assert!(
            metrics
                .iter()
                .any(|m| m.labels.get("type").map(String::as_str) == Some("thr"))
        );
        assert!(
            metrics
                .iter()
                .any(|m| m.labels.get("type").map(String::as_str) == Some("edac"))
        );

        let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
        for e in &events {
            registry.validate_event(e).expect("schema-valid");
            e.validate().expect("valid");
        }
    }

    #[test]
    fn thr_storm_suppressed_but_counted() {
        let mut collector = RasCollector::with_thr_backoff(
            Box::new(FakeSource {
                events: vec![raw_event(4, &[0u8; 8]); 5],
                stats: Arc::new(std::sync::Mutex::new(RasProbeStats::default())),
            }),
            crate::test_platform::FakePlatform::arc(),
            3_600_000, // one hour: everything after the first is suppressed
        );
        let records = collector.tick();
        let events = records
            .iter()
            .filter(|r| matches!(r, CollectedRecord::Event(_)))
            .count();
        assert_eq!(events, 1, "only the first THR event passes");
        let metric = records
            .iter()
            .find_map(|r| match r {
                CollectedRecord::Metric(m)
                    if m.labels.get("type").map(String::as_str) == Some("thr") =>
                {
                    Some(m)
                }
                _ => None,
            })
            .expect("thr counter");
        assert_eq!(metric.value, MetricValue::Int(5), "counted all five");
    }
}
