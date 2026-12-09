//! Locked-layout regression test: the committed `abi-layout.json` —
//! which is the C compiler's view of `bpf/include/abi/oom_types.h` — must
//! match the Rust binding exactly. The same contract holds at compile time
//! inside src/abi.rs; this test makes the drift visible in one place.

use node_ebpf::abi::{
    CgroupCssEvent, DropwatchPacketEvent, DropwatchPacketMeta, DropwatchPacketRaw, HungtaskEvent,
    IolatencyCgKey, IolatencyDisk, IotracingIoData, IotracingLatency, IotracingScheduleDelayEvent,
    MemoryReclaimEvent, MemoryReclaimStat, MemprofKey, MemprofValue, MmFreeCompactEntry,
    NetRxLatencyEvent, NetdevBondingLacpEvent, NetdevTxqueueTimeoutEvent, OffcpuKey, OffcpuValue,
    OomEvent, PerfStackKey, RasEvent, RunqlatStat, SoftirqLat, SoftirqTracingEvent,
    SoftlockupEvent, TcpRetransmitEvent,
};
use std::collections::BTreeMap;
use std::mem::{align_of, offset_of, size_of};

fn layout_json() -> BTreeMap<String, u64> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/abi-layout.json");
    let json = std::fs::read_to_string(path).expect("abi-layout.json committed");
    serde_json::from_str(&json).expect("abi-layout.json is valid JSON")
}

#[test]
fn c_layout_json_matches_rust_binding() {
    let map = layout_json();

    assert_eq!(map["oom_event.size"], size_of::<OomEvent>() as u64);
    assert_eq!(map["oom_event.align"], align_of::<OomEvent>() as u64);
    assert_eq!(
        map["oom_event.trigger_comm"],
        offset_of!(OomEvent, trigger_comm) as u64
    );
    assert_eq!(
        map["oom_event.victim_comm"],
        offset_of!(OomEvent, victim_comm) as u64
    );
    assert_eq!(
        map["oom_event.trigger_pid"],
        offset_of!(OomEvent, trigger_pid) as u64
    );
    assert_eq!(
        map["oom_event.victim_pid"],
        offset_of!(OomEvent, victim_pid) as u64
    );
    assert_eq!(
        map["oom_event.trigger_memcg_css"],
        offset_of!(OomEvent, trigger_memcg_css) as u64
    );
    assert_eq!(
        map["oom_event.victim_memcg_css"],
        offset_of!(OomEvent, victim_memcg_css) as u64
    );
    assert_eq!(
        map["oom_event.mem_limit_pages"],
        offset_of!(OomEvent, mem_limit_pages) as u64
    );
    assert_eq!(
        map["oom_event.mem_usage_pages"],
        offset_of!(OomEvent, mem_usage_pages) as u64
    );
    assert_eq!(
        map["oom_event.occurrence_ns"],
        offset_of!(OomEvent, occurrence_ns) as u64
    );

    assert_eq!(map["softirq_lat.size"], size_of::<SoftirqLat>() as u64);
    assert_eq!(map["softirq_lat.align"], align_of::<SoftirqLat>() as u64);
    assert_eq!(
        map["softirq_lat.enable"],
        offset_of!(SoftirqLat, enable) as u64
    );
    assert_eq!(
        map["softirq_lat.timestamp"],
        offset_of!(SoftirqLat, timestamp) as u64
    );
    assert_eq!(
        map["softirq_lat.total_latency"],
        offset_of!(SoftirqLat, total_latency) as u64
    );

    assert_eq!(map["runqlat_stat.size"], size_of::<RunqlatStat>() as u64);
    assert_eq!(map["runqlat_stat.align"], align_of::<RunqlatStat>() as u64);
    assert_eq!(
        map["runqlat_stat.zones"],
        offset_of!(RunqlatStat, zones) as u64
    );

    assert_eq!(
        map["iolatency_disk.size"],
        size_of::<IolatencyDisk>() as u64
    );
    assert_eq!(
        map["iolatency_disk.align"],
        align_of::<IolatencyDisk>() as u64
    );
    assert_eq!(
        map["iolatency_disk.major"],
        offset_of!(IolatencyDisk, major) as u64
    );
    assert_eq!(
        map["iolatency_disk.minor"],
        offset_of!(IolatencyDisk, minor) as u64
    );
    assert_eq!(
        map["iolatency_disk.q2c_zone"],
        offset_of!(IolatencyDisk, q2c_zones) as u64
    );
    assert_eq!(
        map["iolatency_disk.d2c_zone"],
        offset_of!(IolatencyDisk, d2c_zones) as u64
    );

    assert_eq!(
        map["mm_free_compact_entry.size"],
        size_of::<MmFreeCompactEntry>() as u64
    );
    assert_eq!(
        map["mm_free_compact_entry.align"],
        align_of::<MmFreeCompactEntry>() as u64
    );
    assert_eq!(
        map["mm_free_compact_entry.compaction_stat"],
        offset_of!(MmFreeCompactEntry, compaction_stat) as u64
    );
    assert_eq!(
        map["mm_free_compact_entry.allocstall_stat"],
        offset_of!(MmFreeCompactEntry, allocstall_stat) as u64
    );

    assert_eq!(
        map["netdev_txqueue_timeout_event.size"],
        size_of::<NetdevTxqueueTimeoutEvent>() as u64
    );
    assert_eq!(
        map["netdev_txqueue_timeout_event.align"],
        align_of::<NetdevTxqueueTimeoutEvent>() as u64
    );
    assert_eq!(
        map["netdev_txqueue_timeout_event.queue_index"],
        offset_of!(NetdevTxqueueTimeoutEvent, queue_index) as u64
    );
    assert_eq!(
        map["netdev_txqueue_timeout_event.name"],
        offset_of!(NetdevTxqueueTimeoutEvent, name) as u64
    );
    assert_eq!(
        map["netdev_txqueue_timeout_event.driver"],
        offset_of!(NetdevTxqueueTimeoutEvent, driver) as u64
    );
    assert_eq!(
        map["netdev_txqueue_timeout_event.ktime_ns"],
        offset_of!(NetdevTxqueueTimeoutEvent, ktime_ns) as u64
    );

    assert_eq!(
        map["netdev_bonding_lacp_event.size"],
        size_of::<NetdevBondingLacpEvent>() as u64
    );
    assert_eq!(
        map["netdev_bonding_lacp_event.align"],
        align_of::<NetdevBondingLacpEvent>() as u64
    );
    assert_eq!(
        map["netdev_bonding_lacp_event.ktime_ns"],
        offset_of!(NetdevBondingLacpEvent, ktime_ns) as u64
    );

    assert_eq!(
        map["hungtask_event.size"],
        size_of::<HungtaskEvent>() as u64
    );
    assert_eq!(
        map["hungtask_event.align"],
        align_of::<HungtaskEvent>() as u64
    );
    assert_eq!(
        map["hungtask_event.pid"],
        offset_of!(HungtaskEvent, pid) as u64
    );
    assert_eq!(
        map["hungtask_event.comm"],
        offset_of!(HungtaskEvent, comm) as u64
    );
    assert_eq!(
        map["hungtask_event.ktime_ns"],
        offset_of!(HungtaskEvent, ktime_ns) as u64
    );
    assert_eq!(
        map["hungtask_event.timeout_secs"],
        offset_of!(HungtaskEvent, timeout_secs) as u64
    );

    assert_eq!(
        map["softlockup_event.size"],
        size_of::<SoftlockupEvent>() as u64
    );
    assert_eq!(
        map["softlockup_event.align"],
        align_of::<SoftlockupEvent>() as u64
    );
    assert_eq!(
        map["softlockup_event.cpu"],
        offset_of!(SoftlockupEvent, cpu) as u64
    );
    assert_eq!(
        map["softlockup_event.pid"],
        offset_of!(SoftlockupEvent, pid) as u64
    );
    assert_eq!(
        map["softlockup_event.comm"],
        offset_of!(SoftlockupEvent, comm) as u64
    );
    assert_eq!(
        map["softlockup_event.ktime_ns"],
        offset_of!(SoftlockupEvent, ktime_ns) as u64
    );

    assert_eq!(map["ras_event.size"], size_of::<RasEvent>() as u64);
    assert_eq!(map["ras_event.align"], align_of::<RasEvent>() as u64);
    assert_eq!(map["ras_event.type"], offset_of!(RasEvent, type_) as u64);
    assert_eq!(map["ras_event.pad0"], offset_of!(RasEvent, pad0) as u64);
    assert_eq!(
        map["ras_event.timestamp"],
        offset_of!(RasEvent, timestamp) as u64
    );
    assert_eq!(map["ras_event.info"], offset_of!(RasEvent, info) as u64);

    assert_eq!(
        map["softirq_tracing_event.size"],
        size_of::<SoftirqTracingEvent>() as u64
    );
    assert_eq!(
        map["softirq_tracing_event.align"],
        align_of::<SoftirqTracingEvent>() as u64
    );
    assert_eq!(
        map["softirq_tracing_event.stack"],
        offset_of!(SoftirqTracingEvent, stack) as u64
    );
    assert_eq!(
        map["softirq_tracing_event.stack_size"],
        offset_of!(SoftirqTracingEvent, stack_size) as u64
    );
    assert_eq!(
        map["softirq_tracing_event.now"],
        offset_of!(SoftirqTracingEvent, now) as u64
    );
    assert_eq!(
        map["softirq_tracing_event.stall_time"],
        offset_of!(SoftirqTracingEvent, stall_time) as u64
    );
    assert_eq!(
        map["softirq_tracing_event.comm"],
        offset_of!(SoftirqTracingEvent, comm) as u64
    );
    assert_eq!(
        map["softirq_tracing_event.pid"],
        offset_of!(SoftirqTracingEvent, pid) as u64
    );
    assert_eq!(
        map["softirq_tracing_event.cpu"],
        offset_of!(SoftirqTracingEvent, cpu) as u64
    );

    assert_eq!(
        map["dropwatch_packet_meta.size"],
        size_of::<DropwatchPacketMeta>() as u64
    );
    assert_eq!(
        map["dropwatch_packet_meta.ktime_ns"],
        offset_of!(DropwatchPacketMeta, ktime_ns) as u64
    );
    assert_eq!(
        map["dropwatch_packet_meta.trap_group_name"],
        offset_of!(DropwatchPacketMeta, trap_group_name) as u64
    );
    assert_eq!(
        map["dropwatch_packet_raw.size"],
        size_of::<DropwatchPacketRaw>() as u64
    );
    assert_eq!(
        map["dropwatch_packet_raw.raw"],
        offset_of!(DropwatchPacketRaw, raw) as u64
    );
    assert_eq!(
        map["dropwatch_packet_event.size"],
        size_of::<DropwatchPacketEvent>() as u64
    );
    assert_eq!(
        map["dropwatch_packet_event.stack"],
        offset_of!(DropwatchPacketEvent, stack) as u64
    );

    assert_eq!(
        map["tcp_retransmit_event.size"],
        size_of::<TcpRetransmitEvent>() as u64
    );
    assert_eq!(
        map["tcp_retransmit_event.align"],
        align_of::<TcpRetransmitEvent>() as u64
    );
    assert_eq!(
        map["tcp_retransmit_event.ktime_ns"],
        offset_of!(TcpRetransmitEvent, ktime_ns) as u64
    );
    assert_eq!(
        map["tcp_retransmit_event.event_type"],
        offset_of!(TcpRetransmitEvent, event_type) as u64
    );
    assert_eq!(
        map["tcp_retransmit_event.saddr"],
        offset_of!(TcpRetransmitEvent, saddr) as u64
    );
    assert_eq!(
        map["tcp_retransmit_event.comm"],
        offset_of!(TcpRetransmitEvent, comm) as u64
    );

    assert_eq!(
        map["net_rx_latency_event.size"],
        size_of::<NetRxLatencyEvent>() as u64
    );
    assert_eq!(
        map["net_rx_latency_event.align"],
        align_of::<NetRxLatencyEvent>() as u64
    );
    assert_eq!(
        map["net_rx_latency_event.comm"],
        offset_of!(NetRxLatencyEvent, comm) as u64
    );
    assert_eq!(
        map["net_rx_latency_event.latency"],
        offset_of!(NetRxLatencyEvent, latency) as u64
    );
    assert_eq!(
        map["net_rx_latency_event.netns_cookie"],
        offset_of!(NetRxLatencyEvent, netns_cookie) as u64
    );
    assert_eq!(
        map["net_rx_latency_event.ktime_ns"],
        offset_of!(NetRxLatencyEvent, ktime_ns) as u64
    );

    assert_eq!(
        map["cgroup_css_event.size"],
        size_of::<CgroupCssEvent>() as u64
    );
    assert_eq!(
        map["cgroup_css_event.align"],
        align_of::<CgroupCssEvent>() as u64
    );
    assert_eq!(
        map["cgroup_css_event.css_memory"],
        offset_of!(CgroupCssEvent, css_memory) as u64
    );
    assert_eq!(
        map["cgroup_css_event.knode_name"],
        offset_of!(CgroupCssEvent, knode_name) as u64
    );
    assert_eq!(
        map["cgroup_css_event.ktime_ns"],
        offset_of!(CgroupCssEvent, ktime_ns) as u64
    );

    assert_eq!(
        map["memory_reclaim_event.size"],
        size_of::<MemoryReclaimEvent>() as u64
    );
    assert_eq!(
        map["memory_reclaim_event.pid"],
        offset_of!(MemoryReclaimEvent, pid) as u64
    );
    assert_eq!(
        map["memory_reclaim_event.ktime_ns"],
        offset_of!(MemoryReclaimEvent, ktime_ns) as u64
    );
    assert_eq!(
        map["memory_reclaim_stat.size"],
        size_of::<MemoryReclaimStat>() as u64
    );

    // Every iotracing entry, struct by struct.
    let check = |key: &str, actual: usize| assert_eq!(map[key], actual as u64, "{key}");
    check(
        "iotracing_schedule_delay_event.size",
        size_of::<IotracingScheduleDelayEvent>(),
    );
    check(
        "iotracing_schedule_delay_event.align",
        align_of::<IotracingScheduleDelayEvent>(),
    );
    check(
        "iotracing_schedule_delay_event.stack",
        offset_of!(IotracingScheduleDelayEvent, stack),
    );
    check(
        "iotracing_schedule_delay_event.ts",
        offset_of!(IotracingScheduleDelayEvent, ts),
    );
    check(
        "iotracing_schedule_delay_event.cost",
        offset_of!(IotracingScheduleDelayEvent, cost),
    );
    check(
        "iotracing_schedule_delay_event.stack_size",
        offset_of!(IotracingScheduleDelayEvent, stack_size),
    );
    check(
        "iotracing_schedule_delay_event.pid",
        offset_of!(IotracingScheduleDelayEvent, pid),
    );
    check(
        "iotracing_schedule_delay_event.tid",
        offset_of!(IotracingScheduleDelayEvent, tid),
    );
    check(
        "iotracing_schedule_delay_event.cpu",
        offset_of!(IotracingScheduleDelayEvent, cpu),
    );
    check(
        "iotracing_schedule_delay_event.comm",
        offset_of!(IotracingScheduleDelayEvent, comm),
    );
    check("iotracing_latency.size", size_of::<IotracingLatency>());
    check("iotracing_latency.cnt", offset_of!(IotracingLatency, cnt));
    check(
        "iotracing_latency.max_d2c",
        offset_of!(IotracingLatency, max_d2c),
    );
    check(
        "iotracing_latency.sum_d2c",
        offset_of!(IotracingLatency, sum_d2c),
    );
    check(
        "iotracing_latency.max_q2c",
        offset_of!(IotracingLatency, max_q2c),
    );
    check(
        "iotracing_latency.sum_q2c",
        offset_of!(IotracingLatency, sum_q2c),
    );
    check("iotracing_io_data.size", size_of::<IotracingIoData>());
    check("iotracing_io_data.align", align_of::<IotracingIoData>());
    check("iotracing_io_data.tgid", offset_of!(IotracingIoData, tgid));
    check("iotracing_io_data.pid", offset_of!(IotracingIoData, pid));
    check("iotracing_io_data.dev", offset_of!(IotracingIoData, dev));
    check("iotracing_io_data.flag", offset_of!(IotracingIoData, flag));
    check(
        "iotracing_io_data.fs_write_bytes",
        offset_of!(IotracingIoData, fs_write_bytes),
    );
    check(
        "iotracing_io_data.fs_read_bytes",
        offset_of!(IotracingIoData, fs_read_bytes),
    );
    check(
        "iotracing_io_data.block_write_bytes",
        offset_of!(IotracingIoData, block_write_bytes),
    );
    check(
        "iotracing_io_data.block_read_bytes",
        offset_of!(IotracingIoData, block_read_bytes),
    );
    check(
        "iotracing_io_data.inode",
        offset_of!(IotracingIoData, inode),
    );
    check(
        "iotracing_io_data.blkcg_gq",
        offset_of!(IotracingIoData, blkcg_gq),
    );
    check(
        "iotracing_io_data.latency",
        offset_of!(IotracingIoData, latency),
    );
    check("iotracing_io_data.comm", offset_of!(IotracingIoData, comm));
    check(
        "iotracing_io_data.filepath",
        offset_of!(IotracingIoData, filepath),
    );

    check("perf_stack_key.size", size_of::<PerfStackKey>());
    check("perf_stack_key.align", align_of::<PerfStackKey>());
    check("perf_stack_key.ustack", offset_of!(PerfStackKey, ustack));
    check("perf_stack_key.kstack", offset_of!(PerfStackKey, kstack));
    check(
        "perf_stack_key.ustack_size",
        offset_of!(PerfStackKey, ustack_size),
    );
    check(
        "perf_stack_key.kstack_size",
        offset_of!(PerfStackKey, kstack_size),
    );
    check("perf_stack_key.pid", offset_of!(PerfStackKey, pid));
    check("perf_stack_key.comm", offset_of!(PerfStackKey, comm));
    check("perf_stack_key._pad", offset_of!(PerfStackKey, _pad));

    check("offcpu_key.size", size_of::<OffcpuKey>());
    check("offcpu_key.align", align_of::<OffcpuKey>());
    check("offcpu_key.pid", offset_of!(OffcpuKey, pid));
    check("offcpu_key.kind", offset_of!(OffcpuKey, kind));
    check(
        "offcpu_key.user_stack_id",
        offset_of!(OffcpuKey, user_stack_id),
    );
    check(
        "offcpu_key.kernel_stack_id",
        offset_of!(OffcpuKey, kernel_stack_id),
    );
    check("offcpu_key.comm", offset_of!(OffcpuKey, comm));
    check("offcpu_value.size", size_of::<OffcpuValue>());
    check("offcpu_value.total_ns", offset_of!(OffcpuValue, total_ns));
    check("offcpu_value.count", offset_of!(OffcpuValue, count));

    check("memprof_key.size", size_of::<MemprofKey>());
    check("memprof_key.align", align_of::<MemprofKey>());
    check("memprof_key.pid", offset_of!(MemprofKey, pid));
    check(
        "memprof_key.user_stack_id",
        offset_of!(MemprofKey, user_stack_id),
    );
    check(
        "memprof_key.kernel_stack_id",
        offset_of!(MemprofKey, kernel_stack_id),
    );
    check("memprof_key.comm", offset_of!(MemprofKey, comm));
    check("memprof_value.size", size_of::<MemprofValue>());
    check("memprof_value.amount", offset_of!(MemprofValue, amount));
    check("memprof_value.events", offset_of!(MemprofValue, events));

    check("iolatency_cg_key.size", size_of::<IolatencyCgKey>());
    check("iolatency_cg_key.align", align_of::<IolatencyCgKey>());
    check("iolatency_cg_key.blkcg", offset_of!(IolatencyCgKey, blkcg));
    check("iolatency_cg_key.major", offset_of!(IolatencyCgKey, major));
    check("iolatency_cg_key.minor", offset_of!(IolatencyCgKey, minor));

    // The JSON must not gain or lose entries silently.
    assert_eq!(map.len(), 230, "unexpected ABI entries: {map:?}");
}

#[test]
fn decode_of_fixture_matches_wire_bytes() {
    let ev = OomEvent {
        trigger_comm: *b"systemd\0\0\0\0\0\0\0\0\0",
        victim_comm: *b"java\0\0\0\0\0\0\0\0\0\0\0\0",
        trigger_pid: 1,
        victim_pid: 4242,
        trigger_memcg_css: 0,
        victim_memcg_css: 0xdead_beef_cafe_f00d,
        mem_limit_pages: 1 << 20,
        mem_usage_pages: (1 << 20) - 3,
        occurrence_ns: 123_456_789,
    };
    let bytes = ev.to_le_bytes();
    assert_eq!(OomEvent::from_le_bytes(&bytes), Ok(ev));
}
