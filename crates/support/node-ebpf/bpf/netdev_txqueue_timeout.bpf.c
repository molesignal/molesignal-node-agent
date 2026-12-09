// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Emit a
// netdev_txqueue_timeout_event whenever the kernel reports a transmit
// queue timeout on a network device (tracepoint net/net_dev_xmit_timeout).
// The event layout is a locked user-space ABI (abi-layout.json).

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

#include "bpf_common.h"
#include "abi/netdev_types.h"

/* Compile-time ABI lock (mirrors abi-layout.json). */
_Static_assert(sizeof(struct netdev_txqueue_timeout_event) == 48,
	       "netdev_txqueue_timeout_event must be 48 bytes");

char __license[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} perf_events SEC(".maps");

/* Resolve a __data_loc string field: the u32 holds the string length in
 * its upper 16 bits and the offset from the trace-event start in the
 * lower 16 bits. */
static __always_inline char *data_loc_str(void *ctx, u32 data_loc)
{
	return (char *)ctx + (data_loc & 0xffff);
}

SEC("tracepoint/net/net_dev_xmit_timeout")
int net_dev_xmit_timeout(struct trace_event_raw_net_dev_xmit_timeout *ctx)
{
	struct netdev_txqueue_timeout_event data = {
		.queue_index = (u32)ctx->queue_index,
		.ktime_ns = bpf_ktime_get_ns(),
	};

	bpf_probe_read_kernel_str(&data.name, sizeof(data.name),
				  data_loc_str(ctx, ctx->__data_loc_name));
	bpf_probe_read_kernel_str(&data.driver, sizeof(data.driver),
				  data_loc_str(ctx, ctx->__data_loc_driver));

	bpf_perf_event_output(ctx, &perf_events, COMPAT_BPF_F_CURRENT_CPU,
			      &data, sizeof(data));
	return 0;
}
