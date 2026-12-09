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

#ifndef __BPF_ABI_SCHED_H__
#define __BPF_ABI_SCHED_H__

#include "bpf_abi.h"

/* Hung-task report (bpf/hungtask.bpf.c). Layout locked by
 * abi-layout.json. */
struct hungtask_event {
	s32 pid;
	u8 comm[COMPAT_TASK_COMM_LEN];
	/* bpf_ktime_get_ns() at the event (CLOCK_MONOTONIC); userspace converts
	 * it to wall-clock time, so the event time is the occurrence time, not
	 * when the perf buffer was drained. */
	u64 ktime_ns;
	/* sysctl_hung_task_timeout_secs at the event; -1 when its address
	 * could not be resolved (userspace then reads the sysctl). */
	s64 timeout_secs;
};

BPF_ABI_EXPORT(hungtask_event);

/* Soft-lockup report (bpf/softlockup.bpf.c). Layout locked by
 * abi-layout.json. */
struct softlockup_event {
	u32 cpu;
	u32 pid;
	u8 comm[COMPAT_TASK_COMM_LEN];
	/* bpf_ktime_get_ns() at the event (CLOCK_MONOTONIC); userspace converts
	 * it to wall-clock time, so the event time is the occurrence time, not
	 * when the perf buffer was drained. */
	u64 ktime_ns;
};

BPF_ABI_EXPORT(softlockup_event);

#endif /* __BPF_ABI_SCHED_H__ */
