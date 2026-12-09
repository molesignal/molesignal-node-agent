// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// On-CPU sampling for the `perf` tool and
// the cpuidle / cpusys AutoTracing rules. A software cpu_clock perf event
// per CPU (99 Hz, opened by userspace) runs this program; every sample of
// a matching task counts its (pid, user stack, kernel stack) in `counts`,
// which userspace dumps after detaching.
//
// Filters (patched rodata): `filter_tgid` (0: all) and a cgroup — on
// cgroup v2 the task's default-hierarchy cgroup id, on v1 the kernfs id of
// its cpu-controller cgroup — compared with the inode of the target cgroup
// directory (`filter_cgroup_ino`, 0: all). The inode needs no css-address lookup.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/perf_types.h"

char __license[] SEC("license") = "Dual MIT/GPL";

_Static_assert(sizeof(struct perf_stack_key) == 360, "perf_stack_key must be 360 bytes");

volatile const u64 filter_cgroup_ino = 0;
volatile const u32 filter_cgroup_v2  = 0;
volatile const u32 filter_tgid	     = 0;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, struct perf_stack_key);
	__type(value, u64);
} counts SEC(".maps");

/* Kernel cgroup id of the task's cpu-controller cgroup (v1). The low 32
 * bits are the inode on every kernel (pre-5.5 `kernfs_node.id` was an
 * {ino, generation} union). */
static __always_inline u32 cpu_cgroup_ino(struct task_struct *task)
{
	int cpu_id = bpf_core_enum_value(enum cgroup_subsys_id, cpu_cgrp_id);
	struct cgroup_subsys_state *css;
	struct kernfs_node *kn;
	u32 ino = 0;

	css = BPF_CORE_READ(task, cgroups, subsys[cpu_id]);
	kn  = BPF_CORE_READ(css, cgroup, kn);
	/* First 4 bytes of `id`: the inode in both layouts (little endian). */
	bpf_core_read(&ino, sizeof(ino), &kn->id);
	return ino;
}

static __always_inline int matches(void)
{
	u64 id;

	if (filter_tgid && (bpf_get_current_pid_tgid() >> 32) != filter_tgid)
		return 0;
	if (!filter_cgroup_ino)
		return 1;
	if (filter_cgroup_v2) {
		id = bpf_get_current_cgroup_id();
		return id == filter_cgroup_ino;
	}
	return cpu_cgroup_ino((struct task_struct *)bpf_get_current_task()) == (u32)filter_cgroup_ino;
}

SEC("perf_event")
int perf_cpu_clock_sample(struct bpf_perf_event_data *ctx)
{
	struct perf_stack_key key;
	u64 one = 1, *count;

	if (!matches())
		return 0;

	__builtin_memset(&key, 0, sizeof(key));
	key.pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(key.comm, sizeof(key.comm));
	key.ustack_size = bpf_get_stack(ctx, key.ustack, sizeof(key.ustack), COMPAT_BPF_F_USER_STACK);
	key.kstack_size = bpf_get_stack(ctx, key.kstack, sizeof(key.kstack), 0);

	count = bpf_map_lookup_elem(&counts, &key);
	if (count)
		__sync_fetch_and_add(count, 1);
	else
		bpf_map_update_elem(&counts, &key, &one, COMPAT_BPF_NOEXIST);
	return 0;
}
