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

#ifndef __BPF_ABI_NETDEV_TXQUEUE_TIMEOUT_H__
#define __BPF_ABI_NETDEV_TXQUEUE_TIMEOUT_H__

#include "bpf_abi.h"

/* Transmit-queue timeout report. Layout locked by abi-layout.json;
 * IFNAMSIZ = 16. */
struct netdev_txqueue_timeout_event {
	u32 queue_index;
	u8 name[16];
	u8 driver[16];
	/* bpf_ktime_get_ns() at the event (CLOCK_MONOTONIC); userspace converts
	 * it to wall-clock time, so the event time is the occurrence time, not
	 * when the perf buffer was drained. */
	u64 ktime_ns;
};

BPF_ABI_EXPORT(netdev_txqueue_timeout_event);

/* LACP disable report. Layout locked by abi-layout.json: a
 * notification-only record, no payload. */
struct netdev_bonding_lacp_event {
	/* bpf_ktime_get_ns() at the event (CLOCK_MONOTONIC); userspace converts
	 * it to wall-clock time, so the event time is the occurrence time, not
	 * when the perf buffer was drained. */
	u64 ktime_ns;
};

BPF_ABI_EXPORT(netdev_bonding_lacp_event);

#endif /* __BPF_ABI_NETDEV_TXQUEUE_TIMEOUT_H__ */
