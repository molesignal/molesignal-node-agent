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

#ifndef __BPF_ABI_MEMPROF_H__
#define __BPF_ABI_MEMPROF_H__

#include "bpf_abi.h"

#ifndef COMPAT_TASK_COMM_LEN
#define COMPAT_TASK_COMM_LEN 16
#endif

/* Key of the `memprof_counts` hash map of bpf/memprof.bpf.c: memory is
 * aggregated in the kernel per (process, user stack, kernel stack); stack
 * ids index `memprof_stacks` (negative: capture failed). */
struct memprof_key {
	u32 pid;
	s32 user_stack_id;
	s32 kernel_stack_id;
	u8 comm[COMPAT_TASK_COMM_LEN];
};

BPF_ABI_EXPORT(memprof_key);

/* `amount`: bytes (virtual_alloc) or base pages (physical modes; negative
 * contributions are frees in physical_usage). `events`: hook hits. */
struct memprof_value {
	s64 amount;
	u64 events;
};

BPF_ABI_EXPORT(memprof_value);

#endif /* __BPF_ABI_MEMPROF_H__ */
