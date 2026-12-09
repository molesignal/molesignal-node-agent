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

#ifndef __BPF_ABI_MEMORY_RECLAIM_H__
#define __BPF_ABI_MEMORY_RECLAIM_H__

#include "bpf_abi.h"

/* COMPAT_TASK_COMM_LEN comes from bpf_common.h in BPF compilations; the
 * fallback keeps the host-target ABI layout generator self-contained. */
#ifndef COMPAT_TASK_COMM_LEN
#define COMPAT_TASK_COMM_LEN 16
#endif

/* Slow direct reclaim (try_to_free_pages above the threshold), as produced
 * by bpf/memory_reclaim_events.bpf.c. Layout locked by abi-layout.json;
 * `pid` is the raw bpf_get_current_pid_tgid()
 * value and `css` the task's cpu cgroup css address. */
struct memory_reclaim_event {
	u8 comm[COMPAT_TASK_COMM_LEN];
	u64 delta_time;
	u64 css;
	u64 pid;
	/* bpf_ktime_get_ns() at the event (CLOCK_MONOTONIC); userspace converts
	 * it to wall-clock time, so the event time is the occurrence time, not
	 * when the perf buffer was drained. */
	u64 ktime_ns;
};

BPF_ABI_EXPORT(memory_reclaim_event);

/* Per-memcg direct-stall counter (value of the
 * `memory_cgroup_allocpages_stall` hash map, keyed by the memory cgroup
 * css address), as produced by bpf/memory_reclaim.bpf.c. */
struct memory_reclaim_stat {
	u64 directstall_count;
};

BPF_ABI_EXPORT(memory_reclaim_stat);

#endif /* __BPF_ABI_MEMORY_RECLAIM_H__ */
