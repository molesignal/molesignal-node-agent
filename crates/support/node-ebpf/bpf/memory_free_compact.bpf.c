// SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause
//
// Copyright 2026 The MoleSignal Authors
//
// Host memory-compaction and direct-reclaim stall latency accumulation.
// `try_to_compact_pages` (kprobe/kretprobe) contributes the compaction stall;
// the `mm_vmscan_direct_reclaim_begin/end` tracepoints contribute the direct
// reclaim (allocstall) latency. Both accumulate into `mm_free_compact_map`
// under a single host key.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#include "bpf_common.h"
#include "bpf_func_trace.h"
#include "abi/memory_free_types.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, int);
	__type(value, struct mm_free_compact_entry);
	__uint(max_entries, 10240);
} mm_free_compact_map SEC(".maps");

char __license[] SEC("license") = "Dual MIT/GPL";

static __always_inline void update_metric_map(u64 free_delta_ns,
					      u64 compact_delta_ns)
{
	struct mm_free_compact_entry *valp;
	int key = 0;

	valp = bpf_map_lookup_elem(&mm_free_compact_map, &key);
	if (!valp) {
		struct mm_free_compact_entry new_metrics = {
			.allocstall_stat = free_delta_ns,
			.compaction_stat = compact_delta_ns,
		};
		bpf_map_update_elem(&mm_free_compact_map, &key, &new_metrics,
				    COMPAT_BPF_ANY);
		return;
	}

	if (free_delta_ns)
		__sync_fetch_and_add(&valp->allocstall_stat, free_delta_ns);

	if (compact_delta_ns)
		__sync_fetch_and_add(&valp->compaction_stat, compact_delta_ns);
}

static __always_inline void trace_end_and_update(bool free_pages)
{
	struct trace_entry_ctx *entry;

	entry = func_trace_end(bpf_get_current_pid_tgid());
	if (!entry)
		return;

	if (free_pages)
		update_metric_map(entry->delta_ns, 0);
	else
		update_metric_map(0, entry->delta_ns);

	func_trace_destroy(entry->id);
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_begin")
int tracepoint_direct_reclaim_begin(struct pt_regs *ctx)
{
	func_trace_begin(bpf_get_current_pid_tgid());
	return 0;
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_end")
int tracepoint_direct_reclaim_end(struct pt_regs *ctx)
{
	trace_end_and_update(true);
	return 0;
}

SEC("kprobe/try_to_compact_pages")
int kprobe_try_to_compact_pages(struct pt_regs *ctx)
{
	func_trace_begin(bpf_get_current_pid_tgid());
	return 0;
}

SEC("kretprobe/try_to_compact_pages")
int kretprobe_try_to_compact_pages(struct pt_regs *ctx)
{
	trace_end_and_update(false);
	return 0;
}
