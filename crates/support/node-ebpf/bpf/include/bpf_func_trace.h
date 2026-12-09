// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2026 The MoleSignal Authors
//
// Per-thread function-latency tracker: `func_trace_begin` records the
// ktime for a thread id, `func_trace_end` returns the elapsed entry so the
// caller can accumulate the delta into a metric map. The entry is keyed by
// `bpf_get_current_pid_tgid()` and destroyed after reading.

#ifndef __BPF_FUNC_TRACE_H__
#define __BPF_FUNC_TRACE_H__

#include <bpf/bpf_helpers.h>

#include "bpf_common.h"

struct trace_entry_ctx {
	u64 id;
	u64 start_ns;
	u64 delta_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u64);
	__type(value, struct trace_entry_ctx);
	__uint(max_entries, 10240);
} func_trace_map SEC(".maps");

static __always_inline void func_trace_begin(u64 id)
{
	struct trace_entry_ctx entry = {
		.start_ns = bpf_ktime_get_ns(),
		.id = id,
	};

	bpf_map_update_elem(&func_trace_map, &id, &entry, COMPAT_BPF_ANY);
}

static __always_inline struct trace_entry_ctx *func_trace_end(u64 id)
{
	struct trace_entry_ctx *entry;

	entry = bpf_map_lookup_elem(&func_trace_map, &id);
	if (!entry)
		return NULL;

	entry->delta_ns = bpf_ktime_get_ns() - entry->start_ns;
	return entry;
}

static __always_inline void func_trace_destroy(u64 id)
{
	bpf_map_delete_elem(&func_trace_map, &id);
}

#endif /* __BPF_FUNC_TRACE_H__ */
