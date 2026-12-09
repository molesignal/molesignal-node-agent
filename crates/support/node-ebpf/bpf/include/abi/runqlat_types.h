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

#ifndef __BPF_ABI_RUNQLAT_H__
#define __BPF_ABI_RUNQLAT_H__

#include "bpf_abi.h"

/* Run-queue latency histogram buckets (zone series):
 *   zone 0: [0, 10) ms
 *   zone 1: [10, 20) ms
 *   zone 2: [20, 50) ms
 *   zone 3: [50, inf) ms
 */
#define RUNQLAT_ZONE_MAX 4

struct runqlat_stat {
	/* Cumulative count of scheduler wakeup -> on-cpu latencies per zone.
	 * Monotonic for the life of the map (agent attach); the collector emits
	 * it as a cumulative Sum. */
	u64 zones[RUNQLAT_ZONE_MAX];
};

BPF_ABI_EXPORT(runqlat_stat);

#endif /* __BPF_ABI_RUNQLAT_H__ */
