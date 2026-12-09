//! Linux integration test: the on-demand tools on a real kernel, through
//! both output paths of the shared library.
//!
//! An nftables input-hook rule drops TCP to `127.0.0.1:<port>`; a connect
//! there loses its SYN and retransmits it (see dropwatch_filter_linux.rs
//! for why the input hook). While that happens:
//!   - `dropwatch` (filter `tcp and dst port <port>`) runs the CLI path
//!     into an NDJSON sink: lines carry the SYN drop with `source: tools`
//!     and an `observed_timestamp`;
//!   - `tcpshark` (filter `port <port>`) runs as a managed task: host
//!     events tagged with the task id, valid against the registered
//!     `tcp_retransmit` schema, and a `Succeeded` result whose summary
//!     counts them.
//!
//! Requires root with BTF and `nft`; skips with a printed reason.
//!
//!   cargo test -p node-observe --test tools_linux

#![cfg(target_os = "linux")]

use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use host_observe::event::HostEvent;
use node_observe::control::lease::{LeaseKey, TaskKind, TaskStatus};
use node_observe::tools::output::JsonSink;
use node_observe::tools::{self, EventSink, RunOptions, StopSignal, ToolName, ToolSpec};
use serde_json::{Value, json};

const PORT: u16 = 39557;
const NFT_TABLE: &str = "molesignal_tools_test";
const TASK_ID: &str = "0198f3c2-7a10-7c3e-9d2b-4f6a8e1b2c3d";

struct NftCleanup;

impl Drop for NftCleanup {
    fn drop(&mut self) {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", NFT_TABLE])
            .output();
    }
}

fn nft(script: &str) -> bool {
    use std::io::Write;
    let Ok(mut child) = std::process::Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let _ = child.stdin.take().unwrap().write_all(script.as_bytes());
    child.wait().map(|s| s.success()).unwrap_or(false)
}

#[test]
fn dropwatch_cli_and_tcpshark_task_on_real_drops() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: requires root");
        return;
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        eprintln!("SKIP: kernel BTF not available");
        return;
    }

    // CLI path: dropwatch into NDJSON.
    let dropwatch_spec = ToolSpec {
        filter: format!("tcp and dst port {PORT}"),
        duration: Duration::from_secs(6),
        ..ToolSpec::new(ToolName::Dropwatch)
    };
    let filter = dropwatch_spec.validate(false).unwrap();
    let mut dropwatch = tools::open_engine(&dropwatch_spec, filter).expect("attach dropwatch");

    // Managed path: tcpshark as a lease task.
    let (tcpshark_spec, filter) = tools::task_spec(
        TaskKind::Tool,
        &json!({"tool": "tcpshark", "filter": format!("port {PORT}"), "duration_secs": 6}),
    )
    .unwrap();
    let mut tcpshark = tools::open_engine(&tcpshark_spec, filter).expect("attach tcp_retransmit");

    let _nft = NftCleanup;
    if !nft(&format!(
        "table inet {NFT_TABLE} {{\n\
           chain in {{\n\
             type filter hook input priority 0; policy accept;\n\
             ip daddr 127.0.0.1 tcp dport {PORT} drop\n\
           }}\n\
         }}\n"
    )) {
        eprintln!("SKIP: cannot install the nftables drop rule");
        return;
    }

    let cli = std::thread::spawn(move || {
        let stop = StopSignal::new(dropwatch_spec.duration, Arc::new(AtomicBool::new(false)));
        let mut out = Vec::new();
        let summary = tools::run(
            dropwatch.as_mut(),
            &mut JsonSink::new(&mut out),
            0,
            &|| stop.stopped(),
            RunOptions::default(),
        )
        .expect("dropwatch run");
        (String::from_utf8(out).unwrap(), summary)
    });
    let task = std::thread::spawn(move || {
        let key = LeaseKey::new(TASK_ID, 1);
        let events = Mutex::new(Vec::<HostEvent>::new());
        let mut emit = |e: HostEvent| events.lock().unwrap().push(e);
        let resource = {
            use node_platform::Platform;
            node_platform::LinuxProcfsPlatform::new()
                .host_resource()
                .unwrap()
        };
        let mut sink = EventSink::new(tools::task_uuid(&key).unwrap(), resource, None, &mut emit);
        let result = tools::run_task(
            &key,
            &tcpshark_spec,
            tcpshark.as_mut(),
            &mut sink,
            Arc::new(AtomicBool::new(false)),
            RunOptions::default(),
        );
        drop(sink);
        (result, events.into_inner().unwrap())
    });

    std::thread::sleep(Duration::from_millis(500));
    let target: SocketAddr = format!("127.0.0.1:{PORT}").parse().unwrap();
    let _ = TcpStream::connect_timeout(&target, Duration::from_millis(3500));

    let (ndjson, summary) = cli.join().unwrap();
    let (result, events) = task.join().unwrap();

    let lines: Vec<Value> = ndjson
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    eprintln!(
        "dropwatch: {} lines, summary {}",
        lines.len(),
        summary.to_json()
    );
    assert!(!lines.is_empty(), "the SYN drops reach the NDJSON output");
    for line in &lines {
        assert_eq!(line["source"], "tools");
        assert_eq!(line["layers"]["tcp"]["dport"], PORT);
        assert!(line["observed_timestamp"].as_str().unwrap().ends_with('Z'));
    }
    assert_eq!(summary.events as usize, lines.len());

    eprintln!(
        "tcpshark task: {:?} {} events: {}",
        result.status,
        events.len(),
        result.summary
    );
    assert_eq!(result.status, TaskStatus::Succeeded);
    assert!(!events.is_empty(), "the SYN retransmits become task events");
    let registry = host_observe::EventSchemaRegistry::load_builtin().unwrap();
    for e in &events {
        assert_eq!(e.name, "tcp_retransmit");
        assert_eq!(e.task_id.map(|id| id.to_string()).as_deref(), Some(TASK_ID));
        assert_eq!(e.body["source"], "tools");
        assert_eq!(e.body["tcp_dport"], PORT);
        assert_eq!(e.body["tcp_state"], "SYN_SENT");
        registry.validate_event(e).expect("schema-valid");
    }
    let summary: Value = serde_json::from_str(&result.summary).unwrap();
    assert_eq!(summary["events"].as_u64().unwrap() as usize, events.len());
}

/// iotracing as a managed task on a real kernel: a file written with
/// fsync during the window shows up under this process with its path,
/// page-cache and block-layer write rates, in one schema-valid
/// `iotracing` event.
#[test]
fn iotracing_task_attributes_a_written_file() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: requires root");
        return;
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        eprintln!("SKIP: kernel BTF not available");
        return;
    }
    let (spec, filter) = tools::task_spec(
        TaskKind::Tool,
        &json!({"tool": "iotracing", "duration_secs": 3}),
    )
    .unwrap();
    let mut engine = tools::open_engine(&spec, filter).expect("attach iotracing");

    let dir =
        std::path::Path::new("/var/tmp").join(format!("iotracing-tool-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tool-payload.bin");
    let writer_path = path.clone();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        std::thread::sleep(Duration::from_millis(300));
        let mut f = std::fs::File::create(&writer_path).unwrap();
        for _ in 0..12 {
            f.write_all(&vec![0x5au8; 1 << 20]).unwrap();
        }
        f.sync_all().unwrap();
    });

    let key = LeaseKey::new(TASK_ID, 3);
    let events = Mutex::new(Vec::<HostEvent>::new());
    let mut emit = |e: HostEvent| events.lock().unwrap().push(e);
    let resource = {
        use node_platform::Platform;
        node_platform::LinuxProcfsPlatform::new()
            .host_resource()
            .unwrap()
    };
    let mut sink = EventSink::new(tools::task_uuid(&key).unwrap(), resource, None, &mut emit);
    let result = tools::run_task(
        &key,
        &spec,
        engine.as_mut(),
        &mut sink,
        Arc::new(AtomicBool::new(false)),
        RunOptions::default(),
    );
    drop(sink);
    writer.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let events = events.into_inner().unwrap();

    eprintln!("iotracing task: {:?} {}", result.status, result.summary);
    assert_eq!(result.status, TaskStatus::Succeeded);
    assert_eq!(events.len(), 1, "one snapshot per window");
    let event = &events[0];
    host_observe::EventSchemaRegistry::load_builtin()
        .unwrap()
        .validate_event(event)
        .expect("schema-valid");
    assert_eq!(event.name, "iotracing");
    assert_eq!(event.body["source"], "tools");
    let me = std::process::id() as u64;
    let processes = event.body["process_file_io_stats"].as_array().unwrap();
    let mine = processes
        .iter()
        .find(|p| p["pid"] == me)
        .expect("this process is in the top list");
    eprintln!("this process: {mine}");
    let file = mine["total_files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| {
            f["path"]
                .as_str()
                .unwrap_or("")
                .ends_with("tool-payload.bin")
        })
        .expect("the written file is listed");
    assert_eq!(
        file["fs_write_bps"],
        (12u64 << 20) / 3,
        "12 MiB over the 3 s window"
    );
    assert!(
        file["disk_write_bps"].as_u64().unwrap() > 0,
        "block writes of the file"
    );
    assert!(
        file["dev_name"].as_str().unwrap() != "n/a",
        "device resolved: {file}"
    );
    assert_eq!(file["is_direct"], false);
}

#[inline(never)]
fn perf_test_spin_target(stop: &AtomicBool) -> u64 {
    let mut x = 1u64;
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        x = x.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
    }
    x
}

/// perf as a managed task sampling this process: ~2 s x 99 Hz of a
/// spinning thread, its user frame symbolized from the test binary, in one
/// schema-valid `perf` event.
#[test]
fn perf_task_samples_and_symbolizes_this_process() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: requires root");
        return;
    }
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        eprintln!("SKIP: kernel BTF not available");
        return;
    }
    let me = std::process::id();
    let (spec, filter) = tools::task_spec(
        TaskKind::Tool,
        &json!({"tool": "perf", "duration_secs": 2, "pid": me}),
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let spinner = {
        let stop = stop.clone();
        std::thread::spawn(move || perf_test_spin_target(&stop))
    };
    let mut engine = tools::open_engine(&spec, filter).expect("attach perf sampler");

    let key = LeaseKey::new(TASK_ID, 4);
    let events = Mutex::new(Vec::<HostEvent>::new());
    let mut emit = |e: HostEvent| events.lock().unwrap().push(e);
    let resource = {
        use node_platform::Platform;
        node_platform::LinuxProcfsPlatform::new()
            .host_resource()
            .unwrap()
    };
    let mut sink = EventSink::new(tools::task_uuid(&key).unwrap(), resource, None, &mut emit);
    let result = tools::run_task(
        &key,
        &spec,
        engine.as_mut(),
        &mut sink,
        Arc::new(AtomicBool::new(false)),
        RunOptions::default(),
    );
    drop(sink);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    spinner.join().unwrap();
    let events = events.into_inner().unwrap();

    assert_eq!(result.status, TaskStatus::Succeeded);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    host_observe::EventSchemaRegistry::load_builtin()
        .unwrap()
        .validate_event(event)
        .expect("schema-valid");
    let samples = event.body["samples"].as_u64().unwrap();
    let rows = event.body["flamedata"].as_array().unwrap();
    let labels: Vec<&str> = rows.iter().filter_map(|r| r["label"].as_str()).collect();
    // User stacks unwind by frame pointer: in a debug build only the leaf
    // (the spin loop or its inlined-away atomics) and glibc's frames are
    // recovered, so the spin function is a leaf, not the whole subtree.
    let spin: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|r| {
            r["label"]
                .as_str()
                .unwrap_or("")
                .contains("perf_test_spin_target")
        })
        .collect();
    let spin_value: u64 = spin.iter().map(|r| r["value"].as_u64().unwrap_or(0)).sum();
    eprintln!(
        "perf: {samples} samples, {} rows, {spin_value} samples under the spin function",
        rows.len()
    );
    assert!(samples >= 150, "about 2 s x 99 Hz of a spinning thread");
    assert_eq!(labels[0], "total");
    assert!(
        !spin.is_empty(),
        "the spinning function is symbolized from the binary: {labels:?}"
    );
}
