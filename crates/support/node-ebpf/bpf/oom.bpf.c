// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The HuaTuo Authors
//
// The event layout
// (`struct oom_event`, bpf/include/abi/oom_types.h) is a locked user-space
// ABI (abi-layout.json). There is no BPF-side rate limiter or counter map:
// the userspace event gate applies the per-event policy.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/oom_types.h"

/* Compile-time ABI lock on the BPF side (mirrors abi-layout.json): if the
 * compiler lays the event out at any other size, the build fails instead of
 * shipping a silent on-wire skew. */
_Static_assert(sizeof(struct oom_event) == 80, "oom_event must be 80 bytes");

char __license[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} oom_perf_events SEC(".maps");

SEC("kprobe/oom_kill_process")
int BPF_KPROBE(oom_kill_process, struct oom_control *oc, const char *message)
{
	struct oom_event info = {};
	struct task_struct *trigger_task, *victim_task;

	if (!oc)
		return 0;

	trigger_task	 = (struct task_struct *)bpf_get_current_task();
	victim_task	 = BPF_CORE_READ(oc, chosen);
	info.trigger_pid = BPF_CORE_READ(trigger_task, pid);
	info.victim_pid	 = BPF_CORE_READ(victim_task, pid);
	BPF_CORE_READ_STR_INTO(&info.trigger_comm, trigger_task, comm);
	BPF_CORE_READ_STR_INTO(&info.victim_comm, victim_task, comm);

	info.victim_memcg_css =
	    (u64)BPF_CORE_READ(victim_task, cgroups, subsys[memory_cgrp_id]);
	info.trigger_memcg_css =
	    (u64)BPF_CORE_READ(trigger_task, cgroups, subsys[memory_cgrp_id]);

	info.mem_limit_pages = BPF_CORE_READ(oc, totalpages);
	struct mem_cgroup *memcg = BPF_CORE_READ(oc, memcg);
	if (memcg) {
		info.mem_usage_pages =
		    (u64)BPF_CORE_READ(memcg, memory.usage.counter);
	}
	/* CLOCK_MONOTONIC; userspace converts it to wall-clock time. Not
	 * bpf_ktime_get_tai_ns(): that helper needs kernel 6.1 (the 4.18
	 * baseline would fail to load) and runs ahead of Unix time by the
	 * kernel TAI offset wherever chrony/ntpd sets it (37 s). */
	info.occurrence_ns = bpf_ktime_get_ns();

	bpf_perf_event_output(ctx, &oom_perf_events, COMPAT_BPF_F_CURRENT_CPU,
			      &info, sizeof(info));
	return 0;
}
