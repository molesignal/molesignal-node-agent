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

#ifndef __BPF_ABI_PERF_H__
#define __BPF_ABI_PERF_H__

#include "bpf_abi.h"

#ifndef COMPAT_TASK_COMM_LEN
#define COMPAT_TASK_COMM_LEN 16
#endif

#define PERF_SAMPLE_STACK_DEPTH 20

/* Key of the `counts` hash map (value: u64 sample count) of
 * bpf/perf.bpf.c: one distinct (process, user stack, kernel stack). The
 * stack sizes are bpf_get_stack() byte counts (negative: error). Explicit
 * tail padding: hash keys must have deterministic padding. */
struct perf_stack_key {
	u64 ustack[PERF_SAMPLE_STACK_DEPTH];
	u64 kstack[PERF_SAMPLE_STACK_DEPTH];
	s64 ustack_size;
	s64 kstack_size;
	u32 pid;
	u8 comm[COMPAT_TASK_COMM_LEN];
	u32 _pad;
};

BPF_ABI_EXPORT(perf_stack_key);

#endif /* __BPF_ABI_PERF_H__ */
