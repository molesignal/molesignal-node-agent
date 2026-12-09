// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Slow direct reclaim.
// kprobe/kretprobe on try_to_free_pages time each direct reclaim per
// thread; a run longer than `deltath` (patched by userspace, default
// 900 ms) is reported with the task's cpu
// cgroup css address for container attribution.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "bpf_func_trace.h"
#include "abi/memory_reclaim_types.h"

_Static_assert(sizeof(struct memory_reclaim_event) == 48,
	       "memory_reclaim_event must be 48 bytes");

volatile const u64 deltath = 0;

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} reclaim_perf_events SEC(".maps");

SEC("kprobe/try_to_free_pages")
int try_to_free_pages_entry_prog(struct pt_regs *ctx)
{
	func_trace_begin(bpf_get_current_pid_tgid());
	return 0;
}

SEC("kretprobe/try_to_free_pages")
int try_to_free_pages_exit_prog(struct pt_regs *ctx)
{
	struct trace_entry_ctx *entry;
	struct task_struct *task;

	entry = func_trace_end(bpf_get_current_pid_tgid());
	if (!entry)
		return 0;

	if (entry->delta_ns > deltath) {
		task = (struct task_struct *)bpf_get_current_task();

		struct memory_reclaim_event data = {
			.pid = entry->id,
			.css = (u64)BPF_CORE_READ(task, cgroups,
						  subsys[cpu_cgrp_id]),
			.delta_time = entry->delta_ns,
			.ktime_ns = bpf_ktime_get_ns(),
		};

		bpf_get_current_comm(data.comm, sizeof(data.comm));
		bpf_perf_event_output(ctx, &reclaim_perf_events,
				      COMPAT_BPF_F_CURRENT_CPU, &data,
				      sizeof(data));
	}

	func_trace_destroy(entry->id);
	return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";
