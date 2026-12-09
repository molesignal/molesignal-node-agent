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

#ifndef __BPF_ABI_IOLATENCY_H__
#define __BPF_ABI_IOLATENCY_H__

#include "bpf_abi.h"

/* Block I/O latency histogram buckets (zone series, in milliseconds):
 *   zone 0: [20, 30]
 *   zone 1: (30, 50]
 *   zone 2: (50, 100]
 *   zone 3: (100, 200]
 *   zone 4: (200, 400]
 *   zone 5: > 400
 * (latencies below 20 ms are ignored by the tracer.)
 */
#define IOLATENCY_ZONE_MAX 6

struct iolatency_disk {
	/* Device numbers for the `disk` label (major:minor). */
	u32 major;
	u32 minor;
	/* Queue-to-complete latency counts per zone. */
	u64 q2c_zone[IOLATENCY_ZONE_MAX];
	/* Dispatch-to-complete latency counts per zone. */
	u64 d2c_zone[IOLATENCY_ZONE_MAX];
};

BPF_ABI_EXPORT(iolatency_disk);

/* Per-cgroup map key: the bio's blkcg (whose address is the io / blkio
 * cgroup css address) and the device it targets. */
struct iolatency_cg_key {
	u64 blkcg;
	u32 major;
	u32 minor;
};

BPF_ABI_EXPORT(iolatency_cg_key);

#endif /* __BPF_ABI_IOLATENCY_H__ */
