// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The HuaTuo Authors
//
// Tracks the network core's
// software RX drop counter (`net_device.rx_dropped`) per interface, keyed by
// ifindex, so the collector can subtract software drops from the sysfs
// `rx_dropped` total to derive the hardware drop count.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"

char __license[] SEC("license") = "Dual MIT/GPL";

/* key: interface index (ifindex); value: software rx_dropped counter. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u32);
	__type(value, u64);
} rx_sw_dropped_stats SEC(".maps");

SEC("kprobe/carrier_down_count_show")
int BPF_KPROBE(carrier_down_count_show, struct device *dev)
{
	struct net_device *netdev = container_of(dev, struct net_device, dev);
	u32 key = BPF_CORE_READ(netdev, ifindex);
	u64 value = 0;

	if (bpf_core_field_exists(netdev->rx_dropped))
		value = BPF_CORE_READ(netdev, rx_dropped.counter);

	bpf_map_update_elem(&rx_sw_dropped_stats, &key, &value, COMPAT_BPF_ANY);
	return 0;
}
