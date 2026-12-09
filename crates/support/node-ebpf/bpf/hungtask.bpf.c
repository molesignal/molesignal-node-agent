// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Emit a hungtask_event whenever the
// kernel's hung-task detector fires (tracepoint sched/sched_process_hang,
// gated by /proc/sys/kernel/hung_task_timeout_secs). The event layout is
// a locked user-space ABI (abi-layout.json).

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#include "bpf_common.h"
#include "bpf_tracepoint.h"
#include "abi/sched_types.h"

/* Compile-time ABI lock (mirrors abi-layout.json). */
_Static_assert(sizeof(struct hungtask_event) == 40,
	       "hungtask_event must be 40 bytes");

/* Address of sysctl_hung_task_timeout_secs from /proc/kallsyms (0 =
 * unresolved), patched in before load: the timeout is read at the event,
 * not when userspace drains the record. */
volatile const u64 timeout_secs_addr = 0;

char __license[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} hungtask_perf_events SEC(".maps");

SEC("tracepoint/sched/sched_process_hang")
int sched_process_hang(struct trace_event_raw_sched_process_hang *ctx)
{
	struct hungtask_event info = {};

	info.pid = ctx->pid;
	info.ktime_ns = bpf_ktime_get_ns();
	info.timeout_secs = -1;
	if (timeout_secs_addr) {
		unsigned long timeout = 0;

		if (!bpf_probe_read(&timeout, sizeof(timeout),
				    (void *)timeout_secs_addr))
			info.timeout_secs = (s64)timeout;
	}

	if (bpf_core_field_exists(ctx->comm)) {
		BPF_CORE_READ_STR_INTO(&info.comm, ctx, comm);
	} else {
		struct trace_event_raw_sched_process_hang___7_0_compat *ctx7 =
			(void *)ctx;
		u32 dl = BPF_CORE_READ(ctx7, __data_loc_comm);

		bpf_probe_read_kernel_str(info.comm, sizeof(info.comm),
					  (void *)ctx + (dl & 0xffff));
	}

	bpf_perf_event_output(ctx, &hungtask_perf_events,
			      COMPAT_BPF_F_CURRENT_CPU, &info, sizeof(info));
	return 0;
}
