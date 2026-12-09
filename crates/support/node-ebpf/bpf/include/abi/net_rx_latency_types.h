// Copyright 2026 The MoleSignal Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef __BPF_ABI_NET_RX_LATENCY_H__
#define __BPF_ABI_NET_RX_LATENCY_H__

#include "bpf_abi.h"

/* IFNAMSIZ / COMPAT_TASK_COMM_LEN come from bpf_common.h in BPF
 * compilations; local fallbacks keep the host-target ABI layout
 * generator self-contained. */
#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif
#ifndef COMPAT_TASK_COMM_LEN
#define COMPAT_TASK_COMM_LEN 16
#endif

/* Per-stage receive-latency report (bpf/net_rx_latency.bpf.c). Layout
 * locked by abi-layout.json. */
struct net_rx_latency_event {
	u8 comm[COMPAT_TASK_COMM_LEN];
	u64 latency;
	u64 tgid_pid;
	u64 pkt_len;
	u16 tcp_sport;
	u16 tcp_dport;
	u32 tcp_saddr;
	u32 tcp_daddr;
	u32 tcp_seq;
	u32 tcp_ack_seq;
	u8 tcp_state;
	u8 lat_stage;
	u8 pad[2];
	u8 netdev_name[IFNAMSIZ];
	u32 netns_inum;
	u64 netns_cookie;
	/* bpf_ktime_get_ns() at the event (CLOCK_MONOTONIC); userspace converts
	 * it to wall-clock time, so the event time is the occurrence time, not
	 * when the perf buffer was drained. */
	u64 ktime_ns;
};

BPF_ABI_EXPORT(net_rx_latency_event);

#endif /* __BPF_ABI_NET_RX_LATENCY_H__ */
