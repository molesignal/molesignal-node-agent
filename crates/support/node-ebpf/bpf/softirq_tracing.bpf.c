// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Detect softirq-disabled stalls
// by measuring the gap between scheduler ticks. `account_process_tick`
// stamps the tick; when the next tick arrives more than `softirq_thresh`
// (default 10 ms) later, a report
// with the current comm/pid/cpu and a kernel stack goes to user space.
//
// The tick_stop / tick_nohz_restart_sched_tick state machine matters:
// idle CPUs legitimately skip ticks, so tracing stops on
// tick_stop(success, no dependency) and restarts (with a fresh baseline)
// when the tick restarts. There is no BPF-side rate limiter (the userspace
// event gate bounds the stream). Attach order is load-bearing — tick_stop
// before
// account_process_tick before tick_nohz_restart_sched_tick — because a
// gap between attaches could otherwise produce one false positive.

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/softirq_tracing_types.h"

/* Compile-time ABI lock (mirrors abi-layout.json). */
_Static_assert(sizeof(struct softirq_tracing_event) == 1064,
	       "softirq_tracing_event must be 1064 bytes");

/* Default stall threshold: 10 ms. */
#define SOFTIRQ_THRESH 10000000UL

volatile const u64 softirq_thresh = SOFTIRQ_THRESH;

/* Boot state: ticks are expected until the first tick_stop is observed
 * (`idle_polling = true`). */
bool idle_polling = true;

#define TICK_DEP_MASK_NONE 0

char __license[] SEC("license") = "Dual MIT/GPL";

struct timer_softirq_run_ts {
	u32 start_trace;
	u32 restarting_tick;
	u64 soft_ts;
};

/* Per-CPU map recording the last tick timestamp and trace state. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct timer_softirq_run_ts));
	__uint(max_entries, 1);
} timerts_map SEC(".maps");

/* Per-CPU scratch for the 1KB report event (off the BPF stack). */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct softirq_tracing_event));
	__uint(max_entries, 1);
} report_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} irqoff_event_map SEC(".maps");

SEC("kprobe/account_process_tick")
int BPF_KPROBE(probe_account_process_tick, struct task_struct *p, int user_tick)
{
	int key = 0;
	struct timer_softirq_run_ts *ts;
	struct softirq_tracing_event *event;
	u64 now, delta;

	ts = bpf_map_lookup_elem(&timerts_map, &key);
	if (!ts)
		return 0;

	/* Trace while ticks are expected: always before the first tick_stop
	 * (idle_polling boot state), afterwards only when start_trace. */
	if (!ts->start_trace && !idle_polling)
		return 0;

	if (!ts->soft_ts) {
		ts->soft_ts = bpf_ktime_get_ns();
		return 0;
	}

	event = bpf_map_lookup_elem(&report_map, &key);
	if (!event)
		return 0;

	/* The tick just restarted: re-baseline, never report the idle gap. */
	if (ts->restarting_tick) {
		ts->restarting_tick = 0;
		ts->soft_ts = bpf_ktime_get_ns();
		return 0;
	}

	now = bpf_ktime_get_ns();
	delta = now - ts->soft_ts;

	if (delta >= softirq_thresh) {
		event->now = now;
		event->stall_time = delta;
		__builtin_memset(event->comm, 0, sizeof(event->comm));
		bpf_get_current_comm(&event->comm, sizeof(event->comm));
		event->pid = bpf_get_current_pid_tgid() >> 32;
		event->cpu = bpf_get_smp_processor_id();
		event->stack_size = bpf_get_stack(ctx, event->stack,
						  sizeof(event->stack), 0);

		bpf_perf_event_output(ctx, &irqoff_event_map,
				      COMPAT_BPF_F_CURRENT_CPU, event,
				      sizeof(*event));
	}

	/* Re-baseline for the next interval either way. */
	ts->soft_ts = now;
	return 0;
}

SEC("tracepoint/timer/tick_stop")
int probe_tick_stop(struct trace_event_raw_tick_stop *ctx)
{
	int key = 0;
	struct timer_softirq_run_ts *ts;

	if (idle_polling)
		idle_polling = false;

	ts = bpf_map_lookup_elem(&timerts_map, &key);
	if (!ts)
		return 0;

	/* A fully idle CPU (no tick dependency) stops expecting ticks. */
	if (ctx->success == 1 && ctx->dependency == TICK_DEP_MASK_NONE) {
		ts->start_trace = 0;
	}
	return 0;
}

SEC("kprobe/tick_nohz_restart_sched_tick")
int BPF_KPROBE(probe_tick_nohz_restart_sched_tick)
{
	int key = 0;
	struct timer_softirq_run_ts *ts;

	ts = bpf_map_lookup_elem(&timerts_map, &key);
	if (!ts)
		return 0;

	ts->soft_ts = bpf_ktime_get_ns();
	ts->start_trace = 1;
	ts->restarting_tick = 1;
	return 0;
}
