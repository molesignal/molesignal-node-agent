// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Emit a softlockup_event whenever
// the kernel taints itself with TAINT_SOFTLOCKUP (kprobe add_taint). The
// event layout is a locked user-space ABI (abi-layout.json).
//
// There is no BPF-side rate limiter: the userspace event gate applies an
// exponential backoff (10m -> 3h, 1h decay), which bounds the
// event stream; a kernel-side limiter can be added if the perf-buffer
// volume ever needs it.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/sched_types.h"

/* Compile-time ABI lock (mirrors abi-layout.json). */
_Static_assert(sizeof(struct softlockup_event) == 32,
	       "softlockup_event must be 32 bytes");

char __license[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} softlockup_perf_events SEC(".maps");

SEC("kprobe/add_taint")
int BPF_KPROBE(kprobe_softlockup, unsigned int taint, bool lock)
{
	if (taint != 14 /* TAINT_SOFTLOCKUP (include/linux/kernel.h) */)
		return 0;

	struct softlockup_event info = {
		.cpu = bpf_get_smp_processor_id(),
		.pid = bpf_get_current_pid_tgid() >> 32,
		.ktime_ns = bpf_ktime_get_ns(),
	};

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	BPF_CORE_READ_STR_INTO(&info.comm, task, comm);

	bpf_perf_event_output(ctx, &softlockup_perf_events,
			      COMPAT_BPF_F_CURRENT_CPU, &info, sizeof(info));
	return 0;
}
