// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Per-memory-cgroup direct-stall
// counter. Every memcg reclaim entered from a charge (try_charge ->
// try_to_free_mem_cgroup_pages) by a task other than kswapd increments the
// counter keyed by the task's memory cgroup css address; the entry is
// removed when the css is released. Userspace maps css addresses to
// containers (css -> container attribution).

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/memory_reclaim_types.h"

/* include/linux/sched.h: I am kswapd. */
#define PF_KSWAPD 0x00020000

_Static_assert(sizeof(struct memory_reclaim_stat) == 8,
	       "memory_reclaim_stat must be 8 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u64);
	__type(value, struct memory_reclaim_stat);
	__uint(max_entries, 10240);
} memory_cgroup_allocpages_stall SEC(".maps");

SEC("tracepoint/vmscan/mm_vmscan_memcg_reclaim_begin")
int memcg_reclaim_begin_prog(void *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct memory_reclaim_stat *valp;
	u64 css;

	if (BPF_CORE_READ(task, flags) & PF_KSWAPD)
		return 0;

	css = (u64)BPF_CORE_READ(task, cgroups, subsys[memory_cgrp_id]);
	valp = bpf_map_lookup_elem(&memory_cgroup_allocpages_stall, &css);
	if (!valp) {
		struct memory_reclaim_stat new = {
			.directstall_count = 1,
		};
		bpf_map_update_elem(&memory_cgroup_allocpages_stall, &css, &new,
				    COMPAT_BPF_ANY);
		return 0;
	}

	__sync_fetch_and_add(&valp->directstall_count, 1);
	return 0;
}

SEC("kprobe/mem_cgroup_css_released")
int mem_cgroup_css_released_prog(struct pt_regs *ctx)
{
	u64 css = (u64)PT_REGS_PARM1_CORE(ctx);

	bpf_map_delete_elem(&memory_cgroup_allocpages_stall, &css);
	return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";
