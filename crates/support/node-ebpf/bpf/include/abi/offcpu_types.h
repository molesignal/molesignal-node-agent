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

#ifndef __BPF_ABI_OFFCPU_H__
#define __BPF_ABI_OFFCPU_H__

#include "bpf_abi.h"

#ifndef COMPAT_TASK_COMM_LEN
#define COMPAT_TASK_COMM_LEN 16
#endif

/* Off-CPU interval kinds. */
enum offcpu_kind {
	OFFCPU_KIND_UNKNOWN = 0,
	/* Slept (not runnable) until woken. */
	OFFCPU_KIND_BLOCKED,
	/* Woken, waiting on the runqueue for a CPU. */
	OFFCPU_KIND_RUNQUEUE,
	/* Switched out while runnable: preempted. */
	OFFCPU_KIND_RUNQUEUE_PREEMPTED,
	/* Switched out while runnable: yielded. */
	OFFCPU_KIND_RUNQUEUE_YIELDED,
	/* Blocked, but the wakeup was not seen: the blocked / runqueue
	 * boundary is unknown, reported apart rather than misattributed. */
	OFFCPU_KIND_RUNQUEUE_MISSED_WAKEUP,
};

BPF_ABI_EXPORT_ENUM(offcpu_kind);

/* Key of the `offcpu_counts` hash map of bpf/offcpu.bpf.c: off-CPU time
 * is aggregated in the kernel per (process, kind, user stack, kernel
 * stack); stack ids index `offcpu_stacks` (negative: capture failed). */
struct offcpu_key {
	u32 pid;
	u32 kind;
	s32 user_stack_id;
	s32 kernel_stack_id;
	u8 comm[COMPAT_TASK_COMM_LEN];
};

BPF_ABI_EXPORT(offcpu_key);

struct offcpu_value {
	u64 total_ns;
	u64 count;
};

BPF_ABI_EXPORT(offcpu_value);

#endif /* __BPF_ABI_OFFCPU_H__ */
