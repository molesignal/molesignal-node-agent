// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Notify user space whenever
// a 802.3ad bond disables collecting/distributing on a port. The record is
// empty (notification only): bonding is a loadable module, so the probe
// deliberately reads nothing from the module's data structures (CO-RE
// cannot relocate into module BTF); user space enriches from
// /proc/net/bonding.

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

#include "bpf_common.h"
#include "abi/netdev_types.h"

/* Compile-time ABI lock (mirrors abi-layout.json). */
_Static_assert(sizeof(struct netdev_bonding_lacp_event) == 8,
	       "netdev_bonding_lacp_event must be 8 bytes");

char __license[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} ad_event_map SEC(".maps");

SEC("kprobe/ad_disable_collecting_distributing")
int ad_disable(struct pt_regs *ctx)
{
	struct netdev_bonding_lacp_event event = {
		.ktime_ns = bpf_ktime_get_ns(),
	};

	bpf_perf_event_output(ctx, &ad_event_map, COMPAT_BPF_F_CURRENT_CPU,
			      &event, sizeof(event));
	return 0;
}
