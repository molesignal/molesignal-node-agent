// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The HuaTuo Authors
//
// The zone series
// [0,10)/[10,20)/[20,50)/[50,inf) ms is counted globally and per
// task_group (keyed by its address, which is also the cpu cgroup css
// address since `css` is the first member of `struct task_group`, so
// userspace attributes it to containers). nvcsw/nivcsw are not counted:
// no metric uses them.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/runqlat_types.h"

/* Compile-time ABI lock on the BPF side (mirrors abi-layout.json). */
_Static_assert(sizeof(struct runqlat_stat) == 32, "runqlat_stat must be 32 bytes");

char __license[] SEC("license") = "Dual MIT/GPL";

/* pid -> enqueue timestamp (ns). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u32);
	__type(value, u64);
	__uint(max_entries, 10000);
} latency SEC(".maps");

/* task_group address -> per-cpu zone counts. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__type(key, u64);
	__type(value, struct runqlat_stat);
	__uint(max_entries, 10000);
} cpu_tg_metric SEC(".maps");

/* One global stat per cpu, aggregated across cpus by the collector. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct runqlat_stat);
	__uint(max_entries, 1);
} cpu_host_metric SEC(".maps");

static void trace_enqueue(u32 pid)
{
	u64 ts;

	if (pid == 0)
		return;

	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&latency, &pid, &ts, COMPAT_BPF_ANY);
}

SEC("tracepoint/sched/sched_wakeup_new")
int sched_wakeup_new_entry(struct trace_event_raw_sched_wakeup_template *ctx)
{
	trace_enqueue(ctx->pid);
	return 0;
}

SEC("tracepoint/sched/sched_wakeup")
int sched_wakeup_entry(struct trace_event_raw_sched_wakeup_template *ctx)
{
	trace_enqueue(ctx->pid);
	return 0;
}

SEC("raw_tracepoint/sched_switch")
int sched_switch_entry(struct bpf_raw_tracepoint_args *ctx)
{
	u32 g_key = 0;
	u64 *tsp, delta;
	u64 now = bpf_ktime_get_ns();
	struct runqlat_stat *g_entry;

	/* TP_PROTO(bool preempt, struct task_struct *prev, struct task_struct *next) */
	struct task_struct *next = (struct task_struct *)ctx->args[2];

	g_entry = bpf_map_lookup_elem(&cpu_host_metric, &g_key);
	if (!g_entry)
		return 0;

	u32 next_pid = BPF_CORE_READ(next, pid);
	if (next_pid == 0)
		return 0;

	/* fetch timestamp and calculate delta */
	tsp = bpf_map_lookup_elem(&latency, &next_pid);
	if (!tsp || *tsp == 0)
		return 0; /* missed enqueue */

	delta = now - *tsp;
	bpf_map_delete_elem(&latency, &next_pid);

	u32 zone;
	if (delta < 10 * NSEC_PER_MSEC)
		zone = 0;
	else if (delta < 20 * NSEC_PER_MSEC)
		zone = 1;
	else if (delta < 50 * NSEC_PER_MSEC)
		zone = 2;
	else
		zone = 3;
	g_entry->zones[zone]++;

	u64 tg = (u64)BPF_CORE_READ(next, sched_task_group);
	if (!tg)
		return 0;
	struct runqlat_stat *entry = bpf_map_lookup_elem(&cpu_tg_metric, &tg);
	if (!entry) {
		struct runqlat_stat zero = {};
		bpf_map_update_elem(&cpu_tg_metric, &tg, &zero, COMPAT_BPF_NOEXIST);
		entry = bpf_map_lookup_elem(&cpu_tg_metric, &tg);
		if (!entry)
			return 0;
	}
	entry->zones[zone]++;

	return 0;
}

SEC("raw_tracepoint/sched_process_exit")
int sched_process_exit_entry(struct bpf_raw_tracepoint_args *ctx)
{
	u32 pid;

	/* TP_PROTO(struct task_struct *tsk) */
	struct task_struct *p = (struct task_struct *)ctx->args[0];

	pid = BPF_CORE_READ(p, pid);
	/* Delete the latency item when a task exits: a task that is woken but
	 * then exits on another cpu never becomes `next`, so its timestamp would
	 * otherwise leak and overflow the map. */
	if (bpf_map_lookup_elem(&latency, &pid))
		bpf_map_delete_elem(&latency, &pid);

	return 0;
}

/* Optional cleanup: drop a task_group's counters when it is freed. */
SEC("kprobe/free_fair_sched_group")
int free_fair_sched_group_entry(struct pt_regs *ctx)
{
	u64 tg = (u64)PT_REGS_PARM1_CORE(ctx);

	bpf_map_delete_elem(&cpu_tg_metric, &tg);
	return 0;
}
