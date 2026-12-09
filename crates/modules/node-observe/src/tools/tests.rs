//! Tool library tests. The golden files under `testdata/` are the shared
//! fixtures of every output path: CLI NDJSON / text and managed-task host
//! events are all checked against them. Regenerate with
//! `UPDATE_GOLDEN=1 cargo test -p node-observe --lib tools::`.

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use host_observe::resource::HostResource;
use node_ebpf::BpfError;
use node_ebpf::abi::{
    DropwatchPacketEvent, DropwatchPacketMeta, DropwatchPacketRaw, DropwatchProbeStats,
    TcpRetransmitEvent, TcpRetransmitProbeStats,
};

use super::dropwatch::DropwatchTool;
use super::output::{JsonSink, TextSink, json_value, rfc3339_nano, text};
use super::tcpshark::TcpsharkTool;
use super::*;
use crate::dropwatch::{DropReasonNames, DropwatchSource, StackSymbolizer};
use crate::tcp_retransmit::TcpRetransmitSource;

const TASK_ID: &str = "0198f3c2-7a10-7c3e-9d2b-4f6a8e1b2c3d";

/// 2026-08-04T01:02:03.456789Z
const T0: i64 = 1_785_805_323_456_789_000;

fn fixed_clock() -> i64 {
    T0
}

fn options() -> RunOptions {
    RunOptions {
        poll_interval: Duration::ZERO,
        clock: fixed_clock,
    }
}

// --- fakes -----------------------------------------------------------------

/// Hands out one batch of events per poll.
struct FakeDropwatch {
    batches: Vec<Vec<DropwatchPacketEvent>>,
    pending: Vec<DropwatchPacketEvent>,
    stats: DropwatchProbeStats,
    fail: bool,
}

impl FakeDropwatch {
    fn new(batches: Vec<Vec<DropwatchPacketEvent>>) -> Self {
        Self {
            batches,
            pending: Vec::new(),
            stats: DropwatchProbeStats::default(),
            fail: false,
        }
    }
}

impl DropwatchSource for FakeDropwatch {
    fn poll(&mut self) -> Result<(), BpfError> {
        if self.fail {
            return Err(BpfError::KernelFeatureMissing {
                detail: "perf buffer gone".into(),
            });
        }
        if !self.batches.is_empty() {
            self.pending = self.batches.remove(0);
        }
        Ok(())
    }
    fn take_events(&mut self) -> Vec<DropwatchPacketEvent> {
        std::mem::take(&mut self.pending)
    }
    fn stats(&self) -> DropwatchProbeStats {
        DropwatchProbeStats {
            lost_samples: self.stats.lost_samples,
            malformed_samples: self.stats.malformed_samples,
            bpf_rate_limited: self.stats.bpf_rate_limited,
        }
    }
}

struct FakeTcp {
    batches: Vec<Vec<TcpRetransmitEvent>>,
    pending: Vec<TcpRetransmitEvent>,
}

impl TcpRetransmitSource for FakeTcp {
    fn poll(&mut self) -> Result<(), BpfError> {
        if !self.batches.is_empty() {
            self.pending = self.batches.remove(0);
        }
        Ok(())
    }
    fn take_events(&mut self) -> Vec<TcpRetransmitEvent> {
        std::mem::take(&mut self.pending)
    }
    fn stats(&self) -> TcpRetransmitProbeStats {
        TcpRetransmitProbeStats {
            lost_samples: 3,
            malformed_samples: 0,
        }
    }
}

struct FakeSymbolizer;

impl StackSymbolizer for FakeSymbolizer {
    fn resolve(&self, stack: &[u64], max_depth: usize) -> Vec<String> {
        stack[..stack.len().min(max_depth)]
            .iter()
            .enumerate()
            .map(|(i, a)| format!("frame_{i}+0x{:x}", a & 0xff))
            .collect()
    }
}

// --- fixtures --------------------------------------------------------------

fn reasons() -> DropReasonNames {
    // The real names come from vmlinux BTF; the fixture keeps the numeric
    // fallback deterministic across kernels.
    DropReasonNames::default()
}

const SOFTWARE: u32 = 1;
const HARDWARE: u32 = 2;

fn drop_event(dev: &[u8], frame: &[u8], source: u32, reason: u32) -> DropwatchPacketEvent {
    let mut dev_name = [0u8; 16];
    dev_name[..dev.len()].copy_from_slice(dev);
    let mut raw = [0u8; 120];
    raw[..frame.len()].copy_from_slice(frame);
    let mut trap_name = [0u8; 64];
    let mut trap_group_name = [0u8; 64];
    if source == HARDWARE {
        trap_name[..17].copy_from_slice(b"ingress_vlan_filt");
        trap_group_name[..10].copy_from_slice(b"l2_drops\0\0");
    }
    let mut event = DropwatchPacketEvent {
        meta: DropwatchPacketMeta {
            ktime_ns: 1,
            tgid_pid: (4242u64 << 32) | 99,
            netns_cookie: 7,
            skb_addr: 0xffff_8880_0000_1000,
            drop_location: 0xffff_ffff_b130_0000,
            memcg_css_addr: 0xffff_8e8a_5103_d000,
            ifindex: 2,
            dev_flags: 0x10003,
            queue_mapping: 1,
            drop_reason: reason,
            netns_inum: 4026531840,
            drop_source: source,
            dev_name,
            comm: *b"nginx\0\0\0\0\0\0\0\0\0\0\0",
            trap_name,
            trap_group_name,
        },
        pkt_hdr: DropwatchPacketRaw {
            eth_proto: 0x0800,
            raw_len: frame.len() as u16,
            has_eth_hdr: 1,
            pad: 0,
            pkt_len: 512,
            sk_state: 1,
            raw,
        },
        stack_size: 16, // bytes: two frames
        stack: [0u64; 127],
    };
    event.stack[0] = 0xffff_ffff_b130_0010;
    event.stack[1] = 0xffff_ffff_b120_0020;
    event
}

/// Ethernet + IPv4 + TCP SYN 10.0.0.1:43210 -> 10.0.0.2:<dport>.
fn tcp_frame(dport: u16) -> Vec<u8> {
    let [hi, lo] = dport.to_be_bytes();
    [
        &[
            0x52, 0x54, 0, 0x11, 0x22, 0x33, 0x52, 0x54, 0, 0xaa, 0xbb, 0xcc, 0x08, 0x00,
        ][..],
        &[
            0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ],
        &[
            0xa8, 0xca, hi, lo, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ],
    ]
    .concat()
}

/// Ethernet + IPv4 + UDP 10.0.0.1:5353 -> 10.0.0.2:53.
fn udp_frame() -> Vec<u8> {
    [
        &[
            0x52, 0x54, 0, 0x11, 0x22, 0x33, 0x52, 0x54, 0, 0xaa, 0xbb, 0xcc, 0x08, 0x00,
        ][..],
        &[
            0x45, 0, 0, 28, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ],
        &[0x14, 0xe9, 0, 53, 0, 8, 0x12, 0x34],
    ]
    .concat()
}

fn dropwatch_fixture() -> Vec<DropwatchPacketEvent> {
    vec![
        drop_event(b"eth0", &tcp_frame(80), SOFTWARE, 2),
        drop_event(b"eth1", &udp_frame(), SOFTWARE, u32::MAX),
        drop_event(b"", &tcp_frame(443), HARDWARE, 0),
    ]
}

fn retransmit(event_type: u8, v6: bool, dport: u16, flags: u8) -> TcpRetransmitEvent {
    let mut event = TcpRetransmitEvent {
        ktime_ns: 1,
        tgid_pid: (4242u64 << 32) | 99,
        memcg_css_addr: 0xffff_8e8a_5103_d000,
        skb_addr: if event_type == 1 {
            0xffff_8880_0000_2000
        } else {
            0
        },
        netns_cookie: 7,
        netns_inum: 4026531840,
        state: 1,
        reord_seen: 0,
        dsack_dups: 1,
        tcp_seq: 100,
        tcp_ack: 200,
        tcp_end_seq: 300,
        sport: 43210,
        dport,
        family: if v6 { 10 } else { 2 },
        ca_state: 4,
        icsk_retransmits: 2,
        event_type,
        icsk_pending: 1,
        tcp_flags: flags,
        saddr: [0u8; 16],
        daddr: [0u8; 16],
        comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
        _pad: 0,
    };
    if v6 {
        event.saddr = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets();
        event.daddr = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets();
    } else {
        event.saddr[..4].copy_from_slice(&[10, 0, 0, 1]);
        event.daddr[..4].copy_from_slice(&[10, 0, 0, 2]);
    }
    event
}

fn tcpshark_fixture() -> Vec<TcpRetransmitEvent> {
    vec![
        retransmit(1, false, 443, 0x18), // skb, ACK|PSH
        retransmit(2, true, 8443, 0x10), // synack (flags forced SYN|ACK)
        retransmit(3, false, 443, 0x10), // TLP
    ]
}

fn dropwatch_engine(spec: &ToolSpec, batches: Vec<Vec<DropwatchPacketEvent>>) -> DropwatchTool {
    let filter = spec.validate(false).unwrap();
    DropwatchTool::new(
        Box::new(FakeDropwatch::new(batches)),
        reasons(),
        Box::new(FakeSymbolizer),
        filter,
        spec.devices.clone(),
    )
}

fn tcpshark_engine(spec: &ToolSpec, batches: Vec<Vec<TcpRetransmitEvent>>) -> TcpsharkTool {
    let filter = spec.validate(false).unwrap();
    TcpsharkTool::new(
        Box::new(FakeTcp {
            batches,
            pending: Vec::new(),
        }),
        filter,
        spec.enable_tlp,
    )
}

/// Run until the fakes are drained (two polls: the batch, then the stop).
fn run_once(engine: &mut dyn ToolEngine, sink: &mut dyn ToolSink, max_eps: u64) -> ToolSummary {
    let polls = Cell::new(0);
    run(
        engine,
        sink,
        max_eps,
        &|| {
            polls.set(polls.get() + 1);
            polls.get() > 1
        },
        options(),
    )
    .unwrap()
}

fn golden(name: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/tools/testdata")
        .join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing golden {}", path.display()));
    assert_eq!(
        actual, expected,
        "golden {name} differs (UPDATE_GOLDEN=1 to regenerate)"
    );
}

fn cli_output(engine: &mut dyn ToolEngine, json: bool) -> String {
    let mut out = Vec::new();
    if json {
        run_once(engine, &mut JsonSink::new(&mut out), 0);
    } else {
        run_once(engine, &mut TextSink::new(&mut out), 0);
    }
    String::from_utf8(out).unwrap()
}

fn iotracing_engine(spec: &ToolSpec) -> super::iotracing::IotracingTool {
    use crate::iotracing::tests::{
        FakeResolver, FakeSource, FakeSymbolizer as IoSymbolizer, fixture_records, stall,
    };
    super::iotracing::IotracingTool::new(
        Box::new(FakeSource {
            stalls: vec![stall(100, 250), stall(200, 120)],
            records: fixture_records(),
            finished: Arc::new(Mutex::new(false)),
        }),
        spec.io_options(),
        Arc::new(FakeResolver),
        Arc::new(IoSymbolizer),
    )
}

fn perf_engine(spec: &ToolSpec) -> super::perf::PerfTool {
    use crate::cpu_profile::tests::{FakeKernel, FakeSampler, FakeUser, fixture_samples};
    super::perf::PerfTool::new(
        Box::new(FakeSampler {
            samples: fixture_samples(),
            finished: Arc::new(Mutex::new(false)),
        }),
        spec.cpu_options(),
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
    )
}

fn perf_offcpu_engine(spec: &ToolSpec) -> super::perf::PerfTool {
    use crate::cpu_profile::tests::{FakeKernel, FakeUser};
    struct Fixed(Vec<crate::cpu_profile::offcpu::OffcpuAggregate>);
    impl crate::cpu_profile::offcpu::OffcpuSource for Fixed {
        fn finish(&mut self) -> Result<Vec<crate::cpu_profile::offcpu::OffcpuAggregate>, String> {
            Ok(std::mem::take(&mut self.0))
        }
    }
    let agg = |kind, user: &[u64], kernel: &[u64], ns, count| {
        crate::cpu_profile::offcpu::OffcpuAggregate {
            pid: 10,
            comm: "mysqld".into(),
            kind,
            user_stack: user.to_vec(),
            kernel_stack: kernel.to_vec(),
            total_ns: ns,
            count,
        }
    };
    super::perf::PerfTool::offcpu(
        Box::new(Fixed(vec![
            agg(
                node_ebpf::abi::OffcpuKind::Blocked,
                &[0x2, 0x1],
                &[0xb, 0xa],
                50_000_000,
                5,
            ),
            agg(
                node_ebpf::abi::OffcpuKind::RunqueuePreempted,
                &[0x3, 0x1],
                &[],
                6_000_000,
                30,
            ),
        ])),
        spec.cpu_options(),
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
    )
}

fn offcpu_spec() -> ToolSpec {
    let mut spec = ToolSpec::new(ToolName::Perf);
    spec.cpu.mode = crate::cpu_profile::ProfileMode::OffCpu;
    spec
}

#[test]
fn perf_offcpu_outputs_match_golden_and_the_managed_path() {
    let spec = offcpu_spec();
    let ndjson = cli_output(&mut perf_offcpu_engine(&spec), true);
    golden("perf-offcpu.ndjson", &ndjson);
    golden(
        "perf-offcpu.txt",
        &cli_output(&mut perf_offcpu_engine(&spec), false),
    );
    let mut cli: Value = serde_json::from_str(ndjson.lines().next().unwrap()).unwrap();
    cli.as_object_mut().unwrap().remove("observed_timestamp");
    assert_eq!(cli["mode"], "offcpu");
    assert_eq!(cli["value_unit"], "microseconds");
    assert_eq!(cli["total_offcpu_ns"], 56_000_000);

    let events = Mutex::new(Vec::new());
    let mut emit = |e: HostEvent| events.lock().unwrap().push(e);
    let key = LeaseKey::new(TASK_ID, 9);
    let mut sink = EventSink::new(
        task_uuid(&key).unwrap(),
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        None,
        &mut emit,
    );
    let mut engine = perf_offcpu_engine(&spec);
    let result = run_task(
        &key,
        &ToolSpec {
            duration: Duration::from_secs(5),
            ..spec
        },
        &mut engine,
        &mut sink,
        Arc::new(AtomicBool::new(true)),
        options(),
    );
    drop(sink);
    assert_eq!(result.status, TaskStatus::Cancelled);
    let events = events.into_inner().unwrap();
    assert_eq!(events[0].body, cli, "managed and CLI records are identical");
    host_observe::EventSchemaRegistry::load_builtin()
        .unwrap()
        .validate_event(&events[0])
        .unwrap();
}

#[test]
fn perf_offcpu_spec_round_trips_and_validates() {
    let spec = ToolSpec::from_json(&json!({
        "tool": "perf", "mode": "offcpu", "phase": "blocked", "min_duration_us": 500, "container_id": "abc", "duration_secs": 10
    }))
    .unwrap();
    assert_eq!(
        spec.cpu.offcpu_phase,
        crate::cpu_profile::offcpu::OffcpuPhase::Blocked
    );
    assert_eq!(spec.cpu.offcpu_min_duration, Duration::from_micros(500));
    assert_eq!(ToolSpec::from_json(&spec.to_json()).unwrap(), spec);
    assert!(spec.validate(true).is_ok());
    assert!(
        ToolSpec::from_json(&json!({"tool": "perf", "mode": "wall"}))
            .unwrap_err()
            .contains("invalid perf mode")
    );
    assert!(
        ToolSpec::from_json(&json!({"tool": "perf", "phase": "sleepy"}))
            .unwrap_err()
            .contains("invalid phase")
    );
    let oncpu_with_phase =
        ToolSpec::from_json(&json!({"tool": "perf", "phase": "blocked"})).unwrap();
    assert!(
        oncpu_with_phase
            .validate(false)
            .unwrap_err()
            .contains("offcpu")
    );
}

/// The fixture-backed engine of any tool.
fn engine_for(spec: &ToolSpec) -> Box<dyn ToolEngine> {
    match spec.tool {
        ToolName::Dropwatch => Box::new(dropwatch_engine(spec, vec![dropwatch_fixture()])),
        ToolName::Tcpshark => Box::new(tcpshark_engine(spec, vec![tcpshark_fixture()])),
        ToolName::Iotracing => Box::new(iotracing_engine(spec)),
        ToolName::Perf => Box::new(perf_engine(spec)),
    }
}

fn tcpshark_spec_with_tlp() -> ToolSpec {
    ToolSpec {
        enable_tlp: true,
        ..ToolSpec::new(ToolName::Tcpshark)
    }
}

// --- spec ------------------------------------------------------------------

#[test]
fn spec_json_round_trips_and_rejects_unknown_input() {
    let spec = ToolSpec::from_json(&json!({
        "tool": "dropwatch", "filter": "tcp and port 80", "duration_secs": 30,
        "max_events_per_second": 50, "devices": ["eth0,eth1"]
    }))
    .unwrap();
    assert_eq!(
        spec.devices,
        DeviceSelect::Only(vec!["eth0".into(), "eth1".into()])
    );
    assert_eq!(spec.duration, Duration::from_secs(30));
    assert_eq!(ToolSpec::from_json(&spec.to_json()).unwrap(), spec);
    let tcp =
        ToolSpec::from_json(&json!({"tool": "tcpshark", "mode": "retransmit", "enable_tlp": true}))
            .unwrap();
    assert!(tcp.enable_tlp);
    assert_eq!(ToolSpec::from_json(&tcp.to_json()).unwrap(), tcp);

    for (bad, why) in [
        (json!({"tool": "exec", "cmd": "rm -rf /"}), "unknown tool"),
        (json!({"filter": "tcp"}), "needs \"tool\""),
        (
            json!({"tool": "dropwatch", "command": "x"}),
            "unknown dropwatch spec field",
        ),
        (
            json!({"tool": "tcpshark", "devices": ["eth0"]}),
            "unknown tcpshark spec field",
        ),
        (
            json!({"tool": "tcpshark", "mode": "connect"}),
            "invalid tcpshark mode",
        ),
        (
            json!({"tool": "dropwatch", "devices": ["a"], "devices_excluded": ["b"]}),
            "mutually exclusive",
        ),
        (
            json!({"tool": "dropwatch", "duration_secs": -1}),
            "non-negative",
        ),
        (json!("dropwatch"), "JSON object"),
    ] {
        let err = ToolSpec::from_json(&bad).unwrap_err();
        assert!(err.contains(why), "{bad}: {err}");
    }
}

#[test]
fn managed_runs_must_be_bounded_and_filters_must_compile() {
    let mut spec = ToolSpec::new(ToolName::Dropwatch);
    assert!(spec.validate(false).is_ok(), "CLI: until cancelled");
    assert!(spec.validate(true).unwrap_err().contains("duration_secs"));
    spec.duration = MANAGED_MAX_DURATION + Duration::from_secs(1);
    assert!(spec.validate(true).is_err());
    spec.duration = Duration::from_secs(10);
    assert!(spec.validate(true).is_ok());
    spec.filter = "tcp and (".into();
    assert!(spec.validate(true).unwrap_err().contains("invalid filter"));

    assert!(
        task_spec(
            TaskKind::Profile,
            &json!({"tool": "dropwatch", "duration_secs": 5})
        )
        .is_err()
    );
    let (spec, _) = task_spec(
        TaskKind::Tool,
        &json!({"tool": "tcpshark", "duration_secs": 5}),
    )
    .unwrap();
    assert_eq!(spec.tool, ToolName::Tcpshark);
    assert!(task_uuid(&LeaseKey::new(TASK_ID, 1)).is_ok());
    assert!(
        task_uuid(&LeaseKey::new("t1", 1))
            .unwrap_err()
            .contains("not a UUID")
    );
}

#[test]
fn device_selection_allow_and_deny_lists() {
    let only = DeviceSelect::Only(vec!["eth0".into()]);
    assert!(only.admits("eth0"));
    assert!(!only.admits("eth1"));
    assert!(
        !only.admits(""),
        "allow list drops SKBs without a net_device"
    );
    let except = DeviceSelect::Except(vec!["lo".into()]);
    assert!(!except.admits("lo"));
    assert!(except.admits("eth0"));
    assert!(
        except.admits(""),
        "deny list passes SKBs without a net_device"
    );
}

#[test]
fn rate_limiter_admits_n_per_second() {
    let mut limiter = RateLimiter::new(2);
    assert!(limiter.admit(T0));
    assert!(limiter.admit(T0 + 1));
    assert!(!limiter.admit(T0 + 2));
    assert!(limiter.admit(T0 + 1_000_000_000), "next second");
    let mut unlimited = RateLimiter::new(0);
    assert!((0..1000).all(|i| unlimited.admit(T0 + i)));
}

#[test]
fn timestamps_are_rfc3339_with_trimmed_nanos() {
    assert_eq!(rfc3339_nano(T0), "2026-08-04T01:02:03.456789Z");
    assert_eq!(
        rfc3339_nano(1_785_805_323_000_000_000),
        "2026-08-04T01:02:03Z"
    );
    assert_eq!(
        rfc3339_nano(1_785_805_323_100_000_001),
        "2026-08-04T01:02:03.100000001Z"
    );
}

// --- golden outputs --------------------------------------------------------

#[test]
fn dropwatch_cli_outputs_match_golden() {
    let spec = ToolSpec::new(ToolName::Dropwatch);
    golden(
        "dropwatch.ndjson",
        &cli_output(
            &mut dropwatch_engine(&spec, vec![dropwatch_fixture()]),
            true,
        ),
    );
    golden(
        "dropwatch.txt",
        &cli_output(
            &mut dropwatch_engine(&spec, vec![dropwatch_fixture()]),
            false,
        ),
    );
}

#[test]
fn tcpshark_cli_outputs_match_golden() {
    let spec = tcpshark_spec_with_tlp();
    golden(
        "tcpshark.ndjson",
        &cli_output(&mut tcpshark_engine(&spec, vec![tcpshark_fixture()]), true),
    );
    golden(
        "tcpshark.txt",
        &cli_output(&mut tcpshark_engine(&spec, vec![tcpshark_fixture()]), false),
    );
}

#[test]
fn iotracing_cli_outputs_match_golden() {
    let spec = ToolSpec {
        duration: Duration::from_secs(4),
        ..ToolSpec::new(ToolName::Iotracing)
    };
    golden(
        "iotracing.ndjson",
        &cli_output(&mut iotracing_engine(&spec), true),
    );
    golden(
        "iotracing.txt",
        &cli_output(&mut iotracing_engine(&spec), false),
    );
}

#[test]
fn iotracing_emits_one_snapshot_at_the_end() {
    let spec = ToolSpec {
        duration: Duration::from_secs(4),
        ..ToolSpec::new(ToolName::Iotracing)
    };
    let mut engine = iotracing_engine(&spec);
    assert!(
        engine.poll(T0).unwrap().is_empty(),
        "nothing while recording"
    );
    let mut out = Vec::new();
    let summary = run_once(&mut engine, &mut JsonSink::new(&mut out), 0);
    assert_eq!(summary.events, 1);
    assert_eq!(summary.counters.lost_samples, 2);
    let line: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(line["source"], "tools");
    assert_eq!(line["process_file_io_stats"][0]["pid"], 100);
    assert_eq!(
        line["process_file_io_stats"][0]["total_fs_write_bps"],
        10 << 20,
        "per second over the 4 s window"
    );
    assert_eq!(
        line["io_schedule_timeout_stacks"].as_array().unwrap().len(),
        2
    );
}

#[test]
fn iotracing_spec_round_trips_and_validates() {
    let spec = ToolSpec::from_json(&json!({
        "tool": "iotracing", "duration_secs": 10, "devices": ["259:3", "8:0"],
        "max_stack": 4, "max_process": 3, "max_files_per_process": 2, "schedule_threshold_ms": 50
    }))
    .unwrap();
    assert_eq!(spec.io.devices, vec![(259, 3), (8, 0)]);
    assert_eq!(spec.io_options().duration, Duration::from_secs(10));
    assert_eq!(spec.io.schedule_threshold, Duration::from_millis(50));
    assert_eq!(ToolSpec::from_json(&spec.to_json()).unwrap(), spec);
    assert!(spec.validate(true).is_ok());
    assert_eq!(
        ToolSpec::new(ToolName::Iotracing).duration,
        Duration::from_secs(8),
        "default window"
    );
    assert!(
        ToolSpec::from_json(&json!({"tool": "iotracing", "filter": "tcp"}))
            .unwrap_err()
            .contains("unknown")
    );
    assert!(ToolSpec::from_json(&json!({"tool": "iotracing", "devices": ["sda"]})).is_err());
    let unbounded = ToolSpec {
        duration: Duration::ZERO,
        ..ToolSpec::new(ToolName::Iotracing)
    };
    assert!(
        unbounded.validate(false).is_err(),
        "a snapshot needs a window, even on the CLI"
    );
    let limited = ToolSpec {
        max_events_per_second: 5,
        ..ToolSpec::new(ToolName::Iotracing)
    };
    assert!(limited.validate(false).is_err());
}

#[test]
fn text_is_rendered_from_the_json_record() {
    let spec = ToolSpec::new(ToolName::Dropwatch);
    let mut engine = dropwatch_engine(&spec, vec![dropwatch_fixture()]);
    let records = engine.poll(T0).unwrap();
    let line = text(&records[0]);
    assert!(
        line.starts_with(
            "2026-08-04T01:02:03.456789Z IPv4/TCP smac=52:54:00:aa:bb:cc dmac=52:54:00:11:22:33 \
         10.0.0.1:43210 > 10.0.0.2:80 [SYN] seq=1 ack=0 win=65535"
        ),
        "{line}"
    );
    assert!(line.contains("\t#0   frame_0+0x10\n"), "{line}");
    assert_eq!(
        json_value(&records[0])["observed_timestamp"],
        "2026-08-04T01:02:03.456789Z"
    );
}

// --- one schema for every path ----------------------------------------------

/// Managed runs emit host events whose bodies are exactly the CLI NDJSON
/// records (minus the CLI timestamp field), validate against the registered
/// event schema and carry the task's result id.
fn managed_events_match_cli(tool: ToolName) {
    let spec = match tool {
        ToolName::Dropwatch | ToolName::Perf => ToolSpec {
            duration: Duration::from_secs(5),
            ..ToolSpec::new(tool)
        },
        // The same 4 s window as the CLI golden.
        ToolName::Iotracing => ToolSpec {
            duration: Duration::from_secs(4),
            ..ToolSpec::new(tool)
        },
        ToolName::Tcpshark => ToolSpec {
            duration: Duration::from_secs(5),
            ..tcpshark_spec_with_tlp()
        },
    };
    let mut cli_engine = engine_for(&spec);
    let ndjson = cli_output(cli_engine.as_mut(), true);
    golden(&format!("{}.ndjson", tool.as_str()), &ndjson);
    let cli: Vec<Value> = ndjson
        .lines()
        .map(|l| {
            let mut v: Value = serde_json::from_str(l).unwrap();
            v.as_object_mut().unwrap().remove("observed_timestamp");
            v
        })
        .collect();

    let mut engine = engine_for(&spec);
    let key = LeaseKey::new(TASK_ID, 2);
    let events = Mutex::new(Vec::new());
    let mut emit = |e: HostEvent| events.lock().unwrap().push(e);
    let resource = HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0");
    let mut sink = EventSink::new(task_uuid(&key).unwrap(), resource, None, &mut emit);
    let cancel = Arc::new(AtomicBool::new(false));
    // Cancel after the first poll so the run is short and deterministic.
    struct CancelAfterFirst<'a> {
        inner: &'a mut dyn ToolEngine,
        cancel: Arc<AtomicBool>,
    }
    impl ToolEngine for CancelAfterFirst<'_> {
        fn tool(&self) -> ToolName {
            self.inner.tool()
        }
        fn poll(&mut self, now: i64) -> Result<Vec<ToolRecord>, String> {
            let records = self.inner.poll(now);
            self.cancel.store(true, Ordering::SeqCst);
            records
        }
        fn finish(&mut self, now: i64) -> Result<Vec<ToolRecord>, String> {
            self.inner.finish(now)
        }
        fn counters(&self) -> EngineCounters {
            self.inner.counters()
        }
    }
    let mut wrapped = CancelAfterFirst {
        inner: engine.as_mut(),
        cancel: cancel.clone(),
    };
    let result = run_task(&key, &spec, &mut wrapped, &mut sink, cancel, options());
    assert_eq!(result.status, TaskStatus::Cancelled);
    assert_eq!(result.result_id(), format!("{TASK_ID}/2"));

    let events = events.into_inner().unwrap();
    let bodies: Vec<Value> = events.iter().map(|e| e.body.clone()).collect();
    assert_eq!(bodies, cli, "managed and CLI records differ");
    let registry = host_observe::event_schema::EventSchemaRegistry::load_builtin().unwrap();
    for event in &events {
        assert_eq!(event.name, tool.event_name());
        assert_eq!(
            event.task_id.map(|id| id.to_string()).as_deref(),
            Some(TASK_ID)
        );
        assert_eq!(event.body["source"], SOURCE_TOOLS);
        registry.validate_event(event).unwrap();
    }
}

#[test]
fn perf_managed_and_cli_share_records_and_schema() {
    managed_events_match_cli(ToolName::Perf);
}

#[test]
fn perf_cli_outputs_match_golden() {
    let spec = ToolSpec::new(ToolName::Perf);
    golden("perf.ndjson", &cli_output(&mut perf_engine(&spec), true));
    golden("perf.txt", &cli_output(&mut perf_engine(&spec), false));
}

#[test]
fn perf_spec_round_trips_and_validates() {
    let spec = ToolSpec::from_json(
        &json!({"tool": "perf", "duration_secs": 3, "container_id": "abc123", "frequency_hz": 49}),
    )
    .unwrap();
    assert_eq!(spec.cpu_options().container_id.as_deref(), Some("abc123"));
    assert_eq!(spec.cpu_options().duration, Duration::from_secs(3));
    assert_eq!(spec.cpu.frequency_hz, 49);
    assert_eq!(ToolSpec::from_json(&spec.to_json()).unwrap(), spec);
    assert!(spec.validate(true).is_ok());
    assert_eq!(
        ToolSpec::new(ToolName::Perf).duration,
        Duration::from_secs(5),
        "default window"
    );
    let both =
        ToolSpec::from_json(&json!({"tool": "perf", "pid": 7, "container_id": "abc"})).unwrap();
    assert!(both.validate(false).unwrap_err().contains("not both"));
    assert!(ToolSpec::from_json(&json!({"tool": "perf", "filter": "tcp"})).is_err());
    assert!(
        ToolSpec {
            duration: Duration::ZERO,
            ..ToolSpec::new(ToolName::Perf)
        }
        .validate(false)
        .is_err()
    );
}

#[test]
fn iotracing_managed_and_cli_share_records_and_schema() {
    managed_events_match_cli(ToolName::Iotracing);
}

#[test]
fn dropwatch_managed_and_cli_share_records_and_schema() {
    managed_events_match_cli(ToolName::Dropwatch);
}

#[test]
fn tcpshark_managed_and_cli_share_records_and_schema() {
    managed_events_match_cli(ToolName::Tcpshark);
}

#[test]
fn collector_and_tool_bodies_differ_only_in_source() {
    use crate::collector::{CollectedRecord, Collector};
    let event = dropwatch_fixture().remove(0);
    let mut collector = crate::dropwatch::DropwatchCollector::with_parts(
        Box::new(FakeDropwatch::new(vec![vec![event]])),
        crate::test_platform::FakePlatform::arc(),
        Box::new(FakeSymbolizer),
        reasons(),
    );
    let collected = collector.tick();
    let CollectedRecord::Event(collected) = &collected[0] else {
        panic!("expected an event");
    };
    let mut engine = dropwatch_engine(&ToolSpec::new(ToolName::Dropwatch), vec![vec![event]]);
    let mut tool_body = engine.poll(T0).unwrap().remove(0).body;
    assert_eq!(collected.body["source"], SOURCE_EVENTS);
    tool_body["source"] = json!(SOURCE_EVENTS);
    assert_eq!(collected.body, tool_body);
}

// --- behaviour ---------------------------------------------------------------

#[test]
fn filters_devices_and_tlp_are_applied_and_counted() {
    let spec = ToolSpec {
        filter: "tcp".into(),
        devices: DeviceSelect::Only(vec!["eth0".into()]),
        ..ToolSpec::new(ToolName::Dropwatch)
    };
    let mut out = Vec::new();
    let summary = run_once(
        &mut dropwatch_engine(&spec, vec![dropwatch_fixture()]),
        &mut JsonSink::new(&mut out),
        0,
    );
    assert_eq!(
        (summary.events, summary.counters.filtered),
        (1, 2),
        "udp + no-device dropped"
    );

    let spec = ToolSpec {
        filter: "port 443".into(),
        ..ToolSpec::new(ToolName::Tcpshark)
    };
    let summary = run_once(
        &mut tcpshark_engine(&spec, vec![tcpshark_fixture()]),
        &mut JsonSink::new(Vec::new()),
        0,
    );
    assert_eq!(
        (summary.events, summary.counters.filtered),
        (1, 2),
        "TLP off by default, 8443 filtered"
    );
    assert_eq!(summary.counters.lost_samples, 3);

    let spec = ToolSpec {
        filter: "ip6".into(),
        ..tcpshark_spec_with_tlp()
    };
    let summary = run_once(
        &mut tcpshark_engine(&spec, vec![tcpshark_fixture()]),
        &mut JsonSink::new(Vec::new()),
        0,
    );
    assert_eq!(
        summary.events, 1,
        "the synthesized connection header carries the family"
    );
}

#[test]
fn rate_limit_suppresses_and_reports() {
    let spec = ToolSpec::new(ToolName::Dropwatch);
    let summary = run_once(
        &mut dropwatch_engine(&spec, vec![dropwatch_fixture()]),
        &mut JsonSink::new(Vec::new()),
        2,
    );
    assert_eq!((summary.events, summary.rate_limited), (2, 1));
    assert_eq!(summary.to_json()["rate_limited"], 1);
}

#[test]
fn the_final_poll_drains_events_after_the_stop() {
    let spec = ToolSpec::new(ToolName::Dropwatch);
    let mut engine = dropwatch_engine(&spec, vec![dropwatch_fixture()]);
    let summary = run(
        &mut engine,
        &mut JsonSink::new(Vec::new()),
        0,
        &|| true,
        options(),
    )
    .unwrap();
    assert_eq!(
        summary.events, 3,
        "stopped before the first poll, still drained once"
    );
}

#[test]
fn source_failure_fails_the_task() {
    let mut source = FakeDropwatch::new(Vec::new());
    source.fail = true;
    let mut engine = DropwatchTool::new(
        Box::new(source),
        reasons(),
        Box::new(FakeSymbolizer),
        PacketFilter::compile("").unwrap(),
        DeviceSelect::All,
    );
    let spec = ToolSpec {
        duration: Duration::from_secs(1),
        ..ToolSpec::new(ToolName::Dropwatch)
    };
    let result = run_task(
        &LeaseKey::new("t", 1),
        &spec,
        &mut engine,
        &mut JsonSink::new(Vec::new()),
        Arc::new(AtomicBool::new(false)),
        options(),
    );
    assert_eq!(result.status, TaskStatus::Failed);
    assert!(
        result.summary.contains("perf buffer gone"),
        "{}",
        result.summary
    );
}

#[test]
fn deadline_completes_the_task_successfully() {
    let spec = ToolSpec {
        duration: Duration::from_millis(30),
        ..ToolSpec::new(ToolName::Dropwatch)
    };
    let mut engine = dropwatch_engine(&spec, vec![dropwatch_fixture()]);
    let result = run_task(
        &LeaseKey::new("t", 1),
        &spec,
        &mut engine,
        &mut JsonSink::new(Vec::new()),
        Arc::new(AtomicBool::new(false)),
        RunOptions {
            poll_interval: Duration::from_millis(5),
            clock: fixed_clock,
        },
    );
    assert_eq!(result.status, TaskStatus::Succeeded);
    let summary: Value = serde_json::from_str(&result.summary).unwrap();
    assert_eq!(summary["events"], 3);
    assert_eq!(summary["tool"], "dropwatch");
}

#[test]
fn unavailable_off_linux() {
    if cfg!(target_os = "linux") {
        return;
    }
    let spec = ToolSpec::new(ToolName::Dropwatch);
    let err = open_engine(&spec, spec.validate(false).unwrap())
        .err()
        .unwrap();
    assert!(matches!(err, ToolError::Unavailable(_)));
}

/// A managed `perf` task uploads its complete profile: the event carries
/// the reference, the task result the artifact, the upload the task id and
/// the target's identity.
#[test]
fn managed_perf_task_uploads_its_profile() {
    use prost::Message;
    let run = |spec: &ToolSpec, engine: &mut dyn ToolEngine| {
        let key = LeaseKey::new(TASK_ID, 1);
        let events = Mutex::new(Vec::new());
        let uploads = Mutex::new(Vec::new());
        let mut emit = |e: HostEvent| events.lock().unwrap().push(e);
        let mut emit_profile = |u: crate::pprof::ProfileUpload| uploads.lock().unwrap().push(u);
        let resource = HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0");
        let mut sink = EventSink::new(task_uuid(&key).unwrap(), resource, None, &mut emit)
            .with_profiles(&mut emit_profile);
        let cancel = Arc::new(AtomicBool::new(true));
        let result = run_task(&key, spec, engine, &mut sink, cancel, options());
        drop(sink);
        (
            result,
            events.into_inner().unwrap(),
            uploads.into_inner().unwrap(),
        )
    };

    let spec = ToolSpec::from_json(&json!({"tool": "perf", "container_id": "abc123"})).unwrap();
    let (result, events, uploads) = run(&spec, &mut perf_engine(&spec));
    assert_eq!(uploads.len(), 1);
    let upload = &uploads[0];
    upload.artifact.validate().unwrap();
    assert_eq!(
        upload.artifact.task_id.map(|id| id.to_string()).as_deref(),
        Some(TASK_ID)
    );
    assert_eq!(upload.artifact.service_name, "abc123");
    assert_eq!(
        upload
            .artifact
            .resource
            .container
            .as_ref()
            .unwrap()
            .id
            .as_deref(),
        Some("abc123")
    );
    assert_eq!(
        upload.artifact.profile_type,
        host_observe::profile::ProfileType::CpuOn
    );
    assert_eq!(upload.artifact.sample_frequency_hz, 99);
    let decoded = crate::pprof::Profile::decode(upload.payload.as_slice()).unwrap();
    let total: i64 = decoded.sample.iter().map(|s| s.value[0]).sum();
    assert_eq!(total, events[0].body["samples"].as_i64().unwrap());
    assert_eq!(
        events[0].body["profile"]["checksum_sha256"],
        upload.artifact.artifact.checksum_sha256
    );
    assert_eq!(
        result.artifact_refs,
        vec![format!(
            "pprof:sha256:{}",
            upload.artifact.artifact.checksum_sha256
        )]
    );
    let registry = host_observe::event_schema::EventSchemaRegistry::load_builtin().unwrap();
    registry.validate_event(&events[0]).unwrap();

    let spec = ToolSpec::from_json(&json!({"tool": "perf", "mode": "offcpu"})).unwrap();
    let (_, events, uploads) = run(&spec, &mut perf_offcpu_engine(&spec));
    let artifact = &uploads[0].artifact;
    assert_eq!(artifact.service_name, "host:n");
    assert!(artifact.resource.container.is_none());
    assert_eq!(
        artifact.profile_type,
        host_observe::profile::ProfileType::CpuOff
    );
    assert_eq!(artifact.sample_frequency_hz, 0, "traced, not sampled");
    assert_eq!(events[0].body["profile"]["profile_type"], "cpu_off");
}

fn perf_memory_engine(spec: &ToolSpec) -> super::perf::PerfTool {
    use crate::cpu_profile::memory::{MemAggregate, MemSource};
    use crate::cpu_profile::tests::{FakeKernel, FakeUser};
    struct Fixed(Vec<MemAggregate>);
    impl MemSource for Fixed {
        fn finish(&mut self) -> Result<Vec<MemAggregate>, String> {
            Ok(std::mem::take(&mut self.0))
        }
    }
    let crate::cpu_profile::ProfileMode::Memory(mode) = spec.cpu.mode else {
        panic!("a memory mode");
    };
    super::perf::PerfTool::memory(
        Box::new(Fixed(crate::cpu_profile::memory::tests::fixture())),
        mode,
        spec.cpu_options(),
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
    )
}

fn memory_spec(mode: &str) -> ToolSpec {
    ToolSpec::from_json(&json!({"tool": "perf", "mode": mode})).unwrap()
}

#[test]
fn perf_memory_outputs_match_golden() {
    // virtual_alloc: bytes as recorded (independent of the page size).
    let spec = memory_spec("virtual_alloc");
    let ndjson = cli_output(&mut perf_memory_engine(&spec), true);
    golden("perf-memory.ndjson", &ndjson);
    golden(
        "perf-memory.txt",
        &cli_output(&mut perf_memory_engine(&spec), false),
    );
    let body: Value = serde_json::from_str(ndjson.lines().next().unwrap()).unwrap();
    assert_eq!(body["mode"], "virtual_alloc");
    assert_eq!(body["value_unit"], "bytes");
    assert_eq!(body["total_bytes"], 400);
    assert!(
        body.get("probability").is_none(),
        "virtual_alloc is not sampled"
    );
}

#[test]
fn perf_memory_spec_round_trips_and_validates() {
    let spec = ToolSpec::from_json(
        &json!({"tool": "perf", "mode": "physical_usage", "probability": 10, "pid": 42}),
    )
    .unwrap();
    assert_eq!(spec.cpu.probability, 10);
    assert_eq!(ToolSpec::from_json(&spec.to_json()).unwrap(), spec);
    assert!(spec.validate(true).is_ok());
    let not_sampled =
        ToolSpec::from_json(&json!({"tool": "perf", "mode": "virtual_alloc", "probability": 10}))
            .unwrap();
    assert!(
        not_sampled
            .validate(false)
            .unwrap_err()
            .contains("probability")
    );
    let zero =
        ToolSpec::from_json(&json!({"tool": "perf", "mode": "physical_alloc", "probability": 0}))
            .unwrap();
    assert!(zero.validate(false).is_err());
    assert!(ToolSpec::from_json(&json!({"tool": "perf", "mode": "heap"})).is_err());
    let phase =
        ToolSpec::from_json(&json!({"tool": "perf", "mode": "virtual_alloc", "phase": "blocked"}))
            .unwrap();
    assert!(phase.validate(false).is_err(), "phase is off-CPU only");
}

#[test]
fn managed_memory_task_uploads_its_profile_type() {
    let spec = ToolSpec::from_json(
        &json!({"tool": "perf", "mode": "physical_usage", "probability": 50, "pid": 10}),
    )
    .unwrap();
    let key = LeaseKey::new(TASK_ID, 3);
    let events = Mutex::new(Vec::new());
    let uploads = Mutex::new(Vec::new());
    let mut emit = |e: HostEvent| events.lock().unwrap().push(e);
    let mut emit_profile = |u: crate::pprof::ProfileUpload| uploads.lock().unwrap().push(u);
    let mut sink = EventSink::new(
        task_uuid(&key).unwrap(),
        HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        None,
        &mut emit,
    )
    .with_profiles(&mut emit_profile);
    let mut engine = perf_memory_engine(&spec);
    let result = run_task(
        &key,
        &spec,
        &mut engine,
        &mut sink,
        Arc::new(AtomicBool::new(true)),
        options(),
    );
    drop(sink);
    assert_eq!(result.artifact_refs.len(), 1);
    let events = events.into_inner().unwrap();
    let uploads = uploads.into_inner().unwrap();
    let artifact = &uploads[0].artifact;
    artifact.validate().unwrap();
    assert_eq!(
        artifact.profile_type,
        host_observe::profile::ProfileType::PhysicalUsage
    );
    assert_eq!(artifact.service_name, "pid:10");
    let body = &events[0].body;
    assert_eq!(body["probability"], 50);
    // 400 sampled pages at 50 %.
    let page = crate::cpu_profile::memory::page_size();
    assert_eq!(body["total_bytes"], 400 * page * 2);
    host_observe::event_schema::EventSchemaRegistry::load_builtin()
        .unwrap()
        .validate_event(&events[0])
        .unwrap();
}

#[test]
fn perf_language_runtime_specs() {
    use crate::runtime_profile::{RuntimeLanguage, RuntimeMode};
    let spec = ToolSpec::from_json(&json!({
        "tool": "perf", "language": "java", "mode": "alloc",
        "container_id": "0123456789ab", "duration_secs": 30,
    }))
    .expect("java alloc");
    assert_eq!(
        spec.runtime,
        Some(RuntimeSpec {
            language: RuntimeLanguage::Java,
            mode: RuntimeMode::JavaAllocation
        })
    );
    spec.validate(true).expect("valid");
    assert_eq!(
        spec.runtime_tools.dir,
        std::path::PathBuf::from(crate::runtime_profile::RuntimeTools::DEFAULT_DIR),
        "a managed spec never chooses the tool directory"
    );
    let round = ToolSpec::from_json(&spec.to_json()).expect("round trip");
    assert_eq!(round.runtime, spec.runtime);
    assert_eq!(round.cpu.container_id, spec.cpu.container_id);

    let python = ToolSpec::from_json(&json!({
        "tool": "perf", "language": "python", "pid": 42, "frequency_hz": 50, "duration_secs": 10,
    }))
    .expect("python");
    assert_eq!(python.runtime.unwrap().mode, RuntimeMode::Cpu);
    assert_eq!(
        ToolSpec::from_json(&python.to_json())
            .unwrap()
            .cpu
            .frequency_hz,
        50
    );

    let err = |v: serde_json::Value| {
        ToolSpec::from_json(&v)
            .and_then(|s| s.validate(true).map(|_| ()))
            .unwrap_err()
    };
    assert!(err(json!({"tool": "perf", "language": "python", "mode": "alloc", "pid": 1, "duration_secs": 5})).contains("python profiling mode"));
    assert!(err(json!({"tool": "perf", "language": "java", "phase": "blocked", "pid": 1, "duration_secs": 5})).contains("does not apply to java"));
    assert!(
        err(json!({"tool": "perf", "language": "java", "duration_secs": 5}))
            .contains("needs a pid or a container")
    );
    assert!(
        err(json!({"tool": "perf", "language": "ruby", "pid": 1}))
            .contains("invalid perf language")
    );
    assert!(
        err(json!({"tool": "perf", "language": "java", "pid": 1, "tool_dir": "/tmp"}))
            .contains("unknown perf spec field")
    );
    // native stays the default
    assert!(
        ToolSpec::from_json(&json!({"tool": "perf", "language": "native"}))
            .unwrap()
            .runtime
            .is_none()
    );
}
