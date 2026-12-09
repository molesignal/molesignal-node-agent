// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The HuaTuo Authors
//
// Measures the softirq
// raise -> entry latency for the NET_TX / NET_RX vectors and buckets it into
// four zones. The value layout (`struct softirq_lat`,
// bpf/include/abi/softirq_types.h) is a locked user-space ABI
// (abi-layout.json).

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/softirq_types.h"

/* Compile-time ABI lock on the BPF side (mirrors abi-layout.json): if the
 * compiler lays the map value out at any other size, the build fails instead
 * of shipping a silent on-wire skew. */
_Static_assert(sizeof(struct softirq_lat) == 48, "softirq_lat must be 48 bytes");

char __license[] SEC("license") = "Dual MIT/GPL";

/* Per-CPU array keyed by softirq vector. Only NET_TX (2) and NET_RX (3) are
 * read back by the collector; the other vectors accumulate for free. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct softirq_lat));
	__uint(max_entries, NR_SOFTIRQS_MAX);
} softirq_percpu_lats SEC(".maps");

SEC("tracepoint/irq/softirq_raise")
int probe_softirq_raise(struct trace_event_raw_softirq *ctx)
{
	struct softirq_lat *lat;
	u32 vec = ctx->vec;

	if (vec >= NR_SOFTIRQS)
		return 0;

	lat = bpf_map_lookup_elem(&softirq_percpu_lats, &vec);
	if (!lat) {
		struct softirq_lat init = {
			.timestamp = bpf_ktime_get_ns(),
			.enable = 1,
		};
		bpf_map_update_elem(&softirq_percpu_lats, &vec, &init, COMPAT_BPF_ANY);
		return 0;
	}

	if (!lat->enable) {
		lat->timestamp = bpf_ktime_get_ns();
		lat->enable = 1;
	}

	return 0;
}

SEC("tracepoint/irq/softirq_entry")
int probe_softirq_entry(struct trace_event_raw_softirq *ctx)
{
	struct softirq_lat *lat;
	u32 vec = ctx->vec;
	u64 latency;

	if (vec >= NR_SOFTIRQS)
		return 0;

	lat = bpf_map_lookup_elem(&softirq_percpu_lats, &vec);
	if (!lat)
		return 0;
	if (!lat->enable)
		return 0;

	latency = bpf_ktime_get_ns() - lat->timestamp;

	if (latency < 10 * NSEC_PER_USEC)
		__sync_fetch_and_add(&lat->total_latency[0], 1);
	else if (latency < 100 * NSEC_PER_USEC)
		__sync_fetch_and_add(&lat->total_latency[1], 1);
	else if (latency < 1 * NSEC_PER_MSEC)
		__sync_fetch_and_add(&lat->total_latency[2], 1);
	else
		__sync_fetch_and_add(&lat->total_latency[3], 1);

	lat->enable = 0;

	return 0;
}
