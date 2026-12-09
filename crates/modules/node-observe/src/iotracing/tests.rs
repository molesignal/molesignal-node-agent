use std::sync::Mutex;

use node_ebpf::abi::{
    IOTRACING_DNAME_LEN, IotracingIoData, IotracingLatency, IotracingScheduleDelayEvent,
};

use super::*;

pub(crate) struct FakeResolver;

impl IoResolver for FakeResolver {
    fn process_comm(&self, pid: u32) -> Option<String> {
        (pid != 300).then(|| format!("proc-{pid}"))
    }
    fn hostname(&self, pid: u32) -> Option<String> {
        (pid == 200).then(|| "web-0".to_string())
    }
    fn block_device_name(&self, major: u32, minor: u32) -> Option<String> {
        (major == 259).then(|| format!("nvme0n1p{minor}"))
    }
}

pub(crate) struct FakeSymbolizer;

impl StackSymbolizer for FakeSymbolizer {
    fn resolve(&self, stack: &[u64], max_depth: usize) -> Vec<String> {
        stack
            .iter()
            .take(max_depth)
            .map(|a| format!("fn_{:x}", a & 0xfff))
            .collect()
    }
}

/// A file record: `path` leaf first.
pub(crate) fn record(
    pid: u32,
    inode: u64,
    path: &[&str],
    fs: (u64, u64),
    block: (u64, u64),
) -> IotracingIoData {
    let mut r = IotracingIoData::zeroed();
    r.pid = pid;
    r.tgid = pid + 1;
    r.dev = (259 << 20) | 3;
    r.inode = inode;
    (r.fs_read_bytes, r.fs_write_bytes) = fs;
    (r.block_read_bytes, r.block_write_bytes) = block;
    r.comm[..4].copy_from_slice(b"kern");
    for (i, seg) in path.iter().enumerate() {
        r.filepath[i][..seg.len().min(IOTRACING_DNAME_LEN)].copy_from_slice(seg.as_bytes());
    }
    if block.0 + block.1 > 0 {
        r.latency = IotracingLatency {
            cnt: 4,
            max_d2c: 9_000_000,
            sum_d2c: 20_000_000,
            max_q2c: 12_000_000,
            sum_q2c: 28_000_000,
        };
    }
    r
}

pub(crate) fn stall(pid: u32, cost_ms: u64) -> IotracingScheduleDelayEvent {
    let mut stack = [0u64; 16];
    stack[0] = 0xffff_ffff_8100_0abc;
    stack[1] = 0xffff_ffff_8100_0def;
    let mut comm = [0u8; 16];
    comm[..2].copy_from_slice(b"dd");
    IotracingScheduleDelayEvent {
        stack,
        ts: 1,
        cost: cost_ms * 1_000_000,
        stack_size: 16,
        pid,
        tid: pid,
        cpu: 0,
        comm,
    }
}

/// Hands out the stalls on the first poll and the records at finish.
pub(crate) struct FakeSource {
    pub stalls: Vec<IotracingScheduleDelayEvent>,
    pub records: Vec<IotracingIoData>,
    pub finished: Arc<Mutex<bool>>,
}

impl IotracingSource for FakeSource {
    fn poll(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn take_stalls(&mut self) -> Vec<IotracingScheduleDelayEvent> {
        std::mem::take(&mut self.stalls)
    }
    fn finish(&mut self) -> Result<Vec<IotracingIoData>, String> {
        *self.finished.lock().unwrap() = true;
        Ok(std::mem::take(&mut self.records))
    }
    fn lost_samples(&self) -> u64 {
        2
    }
}

pub(crate) fn fixture_records() -> Vec<IotracingIoData> {
    vec![
        // pid 100: two files, the log dominates.
        record(
            100,
            11,
            &["app.log", "log", "var", "/"],
            (0, 40 << 20),
            (0, 40 << 20),
        ),
        record(
            100,
            12,
            &["index.db", "data", "/"],
            (8 << 20, 0),
            (4 << 20, 0),
        ),
        // pid 200: one direct-IO read without an inode, in a container.
        record(200, 0, &[], (0, 0), (30 << 20, 0)),
        // pid 300: page-cache only (no block IO), comm from the record.
        record(300, 31, &["notes.txt", "home", "/"], (1 << 20, 0), (0, 0)),
    ]
}

#[test]
fn devices_parse_and_validate() {
    assert_eq!(parse_devices("8:0, 253:1").unwrap(), vec![(8, 0), (253, 1)]);
    assert_eq!(parse_devices("").unwrap(), vec![]);
    assert!(
        parse_devices("8")
            .unwrap_err()
            .contains("invalid device format")
    );
    assert!(parse_devices("4096:0").unwrap_err().contains("exceeds max"));
    assert!(
        parse_devices("8:1048576")
            .unwrap_err()
            .contains("exceeds max")
    );
    let many = (0..17)
        .map(|i| format!("8:{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(parse_devices(&many).unwrap_err().contains("too many"));

    let options = IotracingOptions {
        devices: vec![(8, 1), (259, 3)],
        ..IotracingOptions::default()
    };
    assert_eq!(
        options.encoded_devices(),
        vec![(8 << 20) | 1, (259 << 20) | 3]
    );
    assert!(options.validate().is_ok());
    assert!(
        IotracingOptions {
            duration: Duration::ZERO,
            ..options.clone()
        }
        .validate()
        .is_err()
    );
    assert!(
        IotracingOptions {
            schedule_threshold: Duration::ZERO,
            ..options
        }
        .validate()
        .is_err()
    );
}

#[test]
fn aggregation_ranks_processes_and_files_by_block_io() {
    let options = IotracingOptions {
        max_files_per_process: 1,
        ..IotracingOptions::default()
    };
    let processes = aggregate(&fixture_records(), &options, 4, &FakeResolver);
    let pids: Vec<u64> = processes
        .iter()
        .map(|p| p["pid"].as_u64().unwrap())
        .collect();
    assert_eq!(pids, vec![100, 200, 300], "by total block IO, then pid");

    let p100 = &processes[0];
    assert_eq!(p100["comm"], "proc-100");
    assert_eq!(p100["total_file_count"], 2, "every file counts");
    assert_eq!(
        p100["total_files"].as_array().unwrap().len(),
        1,
        "only the top file is listed"
    );
    assert_eq!(
        p100["total_fs_write_bps"],
        10 << 20,
        "per second over the window"
    );
    assert_eq!(
        p100["total_fs_read_bps"],
        2 << 20,
        "totals include unlisted files"
    );
    let top = &p100["total_files"][0];
    assert_eq!(top["path"], "/var/log/app.log");
    assert_eq!(top["dev_name"], "nvme0n1p3");
    assert_eq!(
        (top["major"].as_u64(), top["minor"].as_u64()),
        (Some(259), Some(3))
    );
    assert_eq!(top["disk_write_bps"], 10 << 20);
    assert_eq!(
        (top["q2c_us"].as_u64(), top["d2c_us"].as_u64()),
        (Some(7000), Some(5000))
    );
    assert_eq!(
        (top["max_q2c_us"].as_u64(), top["max_d2c_us"].as_u64()),
        (Some(12000), Some(9000))
    );
    assert_eq!(top["is_direct"], false);

    let p200 = &processes[1];
    assert_eq!(p200["container_hostname"], "web-0");
    assert_eq!(p200["total_files"][0]["is_direct"], true);
    assert_eq!(p200["total_files"][0]["path"], "");
    assert_eq!(
        processes[2]["comm"], "kern",
        "falls back to the record comm"
    );

    let capped = aggregate(
        &fixture_records(),
        &IotracingOptions {
            max_process: 1,
            ..options
        },
        4,
        &FakeResolver,
    );
    assert_eq!(capped.len(), 1);
}

#[test]
fn session_keeps_the_most_recent_stalls() {
    let finished = Arc::new(Mutex::new(false));
    let source = FakeSource {
        stalls: (1..=5).map(|i| stall(400 + i, 100 + i as u64)).collect(),
        records: fixture_records(),
        finished: finished.clone(),
    };
    let options = IotracingOptions {
        max_stack: 3,
        ..IotracingOptions::default()
    };
    let mut session = IotracingSession::new(Box::new(source), options);
    session.poll(&FakeResolver, &FakeSymbolizer).unwrap();
    let (body, lost) = session.finish(&FakeResolver, &FakeSymbolizer).unwrap();
    assert!(*finished.lock().unwrap());
    assert_eq!(lost, 2);
    let stalls = body["io_schedule_timeout_stacks"].as_array().unwrap();
    let pids: Vec<u64> = stalls.iter().map(|s| s["pid"].as_u64().unwrap()).collect();
    assert_eq!(
        pids,
        vec![403, 404, 405],
        "oldest evicted, chronological order"
    );
    assert_eq!(stalls[0]["schedule_latency_us"], 103_000);
    assert_eq!(stalls[0]["stack"], json!(["fn_abc", "fn_def"]));
    assert_eq!(body["process_file_io_stats"].as_array().unwrap().len(), 3);
}

#[test]
fn bytes_format_human_readable() {
    for (n, want) in [
        (0, "0B"),
        (512, "512B"),
        (1536, "1.5KB"),
        (10 * 1024, "10KB"),
        (1 << 20, "1.0MB"),
        (40 << 20, "40MB"),
        (3 << 30, "3.0GB"),
    ] {
        assert_eq!(format_bytes(n), want, "{n}");
    }
}

#[test]
fn text_renders_both_tables() {
    let body = snapshot_body(
        aggregate(
            &fixture_records(),
            &IotracingOptions::default(),
            4,
            &FakeResolver,
        ),
        vec![],
    );
    let text = snapshot_text(&body);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        "PID      COMMAND              FS_READ FS_WRITE DISK_READ DISK_WRITE FILES"
    );
    assert_eq!(
        lines[2],
        "100      proc-100               2.0MB     10MB     1.0MB       10MB     2"
    );
    assert!(text.contains("[259:3]      0B 10485760B        0B 10485760B   q2c=7000 max_q2c=12000 d2c=5000 max_d2c=9000 /var/log/app.log (11)"), "{text}");
    assert!(
        text.contains("q2c=7000 max_q2c=12000 d2c=5000 max_d2c=9000 [direct IO]\n"),
        "{text}"
    );
}
