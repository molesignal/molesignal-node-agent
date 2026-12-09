// Copyright 2026 The HuaTuo Authors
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

#ifndef __BPF_ABI_SOFTIRQ_H__
#define __BPF_ABI_SOFTIRQ_H__

#include "bpf_abi.h"

/* Latency histogram buckets (zones):
 *   zone 0: < 10us
 *   zone 1: 10us .. < 100us
 *   zone 2: 100us .. < 1ms
 *   zone 3: >= 1ms
 */
#define SOFTIRQ_LAT_ZONE_MAX 4

struct softirq_lat {
	/* BPF-side internal state: whether a raise has been observed and the
	 * softirq_raise timestamp used to measure the raise->entry latency.
	 * Not part of the emitted metric. */
	u64 enable;
	u64 timestamp;
	/* Cumulative count of softirq entries per latency zone. Monotonic for
	 * the life of the map (agent attach); the collector emits it as a
	 * cumulative Sum. */
	u64 total_latency[SOFTIRQ_LAT_ZONE_MAX];
};

BPF_ABI_EXPORT(softirq_lat);

#endif /* __BPF_ABI_SOFTIRQ_H__ */
