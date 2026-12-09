// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
//
// Copyright 2026 The MoleSignal Authors
//
// Device filter for
// kfree_skb-style programs, configured at load time.
//
// filter_dev_mode == 0 : disabled — all devices pass (default)
// filter_dev_mode == 1 : whitelist — only ifindexes present in
//                        skb_filter_dev_map pass
// filter_dev_mode == 2 : blacklist — ifindexes present in
//                        skb_filter_dev_map are dropped, others pass
//
// The mode constant and the map are patched by userspace after load
// (set_filter_config / set_filter_devices). SKBs with no net_device are
// classified as ifindex 0: kernel ifindex allocation starts at 1, so a
// real device can never collide — a NULL dev always misses the map,
// which yields the strict semantics of each mode (whitelist drops it,
// blacklist passes it).

#ifndef __BPF_SKB_FILTER_H__
#define __BPF_SKB_FILTER_H__

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#include "bpf_skbuff.h"

#define SKB_FILTER_DEV_MAP_MAX_ENTRIES 64

static volatile const __u32 filter_dev_mode = 0;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, SKB_FILTER_DEV_MAP_MAX_ENTRIES);
	__type(key, __u32);
	__type(value, __u8);
} skb_filter_dev_map SEC(".maps");

static __always_inline bool skb_filter_pass_netdev(struct net_device *dev)
{
	if (filter_dev_mode == 0)
		return true;

	__u32 idx = dev ? BPF_CORE_READ(dev, ifindex) : 0;
	bool hit = bpf_map_lookup_elem(&skb_filter_dev_map, &idx) != NULL;

	/* mode 1: whitelist (hit passes); mode 2: blacklist (hit dropped) */
	return filter_dev_mode == 1 ? hit : !hit;
}

static __always_inline bool skb_filter_pass_dev(struct sk_buff *skb)
{
	return skb_filter_pass_netdev(BPF_CORE_READ(skb, dev));
}

#endif /* __BPF_SKB_FILTER_H__ */
