// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Native off-CPU
// profiling. sched_switch records the stacks of a task switched out —
// blocked (not runnable) or runqueue (preempted / yielded while runnable)
// — and closes the interval of the task switched in; sched_wakeup turns a
// blocked interval into a runqueue (scheduler delay) one. Intervals at
// least `filter_min_duration_ns` long and of the selected phase are
// summed per (pid, kind, user stack, kernel stack) in `offcpu_counts`,
// which userspace dumps after detaching (no per-interval perf-buffer
// traffic).
//
// Filters (patched rodata): tgid, cgroup (v2 cgroup id / v1 cpu-controller
// kernfs id vs the target cgroup directory inode, as bpf/perf.bpf.c) and
// phase (0 all, 1 blocked, 2 runqueue).

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/offcpu_types.h"

char __license[] SEC("license") = "Dual MIT/GPL";

_Static_assert(sizeof(struct offcpu_key) == 32, "offcpu_key must be 32 bytes");
_Static_assert(sizeof(struct offcpu_value) == 16, "offcpu_value must be 16 bytes");

#define PHASE_ALL 0
#define PHASE_BLOCKED 1
#define PHASE_RUNQUEUE 2
#define STATE_ENTRIES 32768
#define STACK_ENTRIES 16384
#define COUNT_ENTRIES 16384

volatile const u64 filter_cgroup_ino	   = 0;
volatile const u32 filter_cgroup_v2	   = 0;
volatile const u32 filter_tgid		   = 0;
volatile const u32 filter_phase		   = PHASE_ALL;
volatile const u64 filter_min_duration_ns = 1000000;

enum offcpu_stat {
	OFFCPU_STAT_STACK_FAILURE = 0,
	OFFCPU_STAT_STATE_FULL,
	OFFCPU_STAT_COUNTS_FULL,
	OFFCPU_STAT_MISSED_WAKEUP,
	OFFCPU_STAT_MAX,
};

struct offcpu_state {
	u64 phase_start_ns;
	struct offcpu_key key;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, STATE_ENTRIES);
	__type(key, u64);
	__type(value, struct offcpu_state);
} offcpu_states SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, STACK_ENTRIES);
	__uint(key_size, sizeof(u32));
	__uint(value_size, PERF_MAX_STACK_DEPTH * sizeof(u64));
} offcpu_stacks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, COUNT_ENTRIES);
	__type(key, struct offcpu_key);
	__type(value, struct offcpu_value);
} offcpu_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, OFFCPU_STAT_MAX);
	__type(key, u32);
	__type(value, u64);
} offcpu_stats SEC(".maps");

struct task_struct___new {
	unsigned int __state;
} __attribute__((preserve_access_index));

/* 5.14 renamed task_struct::state to __state. */
static __always_inline long task_state(struct task_struct *task)
{
	struct task_struct___new *t = (void *)task;

	if (bpf_core_field_exists(t->__state))
		return BPF_CORE_READ(t, __state);
	return BPF_CORE_READ(task, state);
}

static __always_inline void stat_inc(u32 stat)
{
	u64 *counter = bpf_map_lookup_elem(&offcpu_stats, &stat);

	if (counter)
		(*counter)++;
}

static __always_inline u32 cpu_cgroup_ino(void)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	int cpu_id = bpf_core_enum_value(enum cgroup_subsys_id, cpu_cgrp_id);
	struct kernfs_node *kn;
	u32 ino = 0;

	kn = BPF_CORE_READ(task, cgroups, subsys[cpu_id], cgroup, kn);
	bpf_core_read(&ino, sizeof(ino), &kn->id);
	return ino;
}

/* The current task (sched_switch runs in prev's context) is selected. */
static __always_inline int current_selected(u64 pid_tgid)
{
	if (filter_tgid && (pid_tgid >> 32) != filter_tgid)
		return 0;
	if (!filter_cgroup_ino)
		return 1;
	if (filter_cgroup_v2)
		return bpf_get_current_cgroup_id() == filter_cgroup_ino;
	return cpu_cgroup_ino() == (u32)filter_cgroup_ino;
}

static __always_inline int kind_selected(u32 kind)
{
	if (filter_phase == PHASE_ALL)
		return 1;
	if (filter_phase == PHASE_BLOCKED)
		return kind == OFFCPU_KIND_BLOCKED;
	return kind != OFFCPU_KIND_BLOCKED;
}

static __always_inline void account(struct offcpu_state *state, u64 end_ns, u32 kind)
{
	struct offcpu_value zero = {}, *value;
	struct offcpu_key key;
	u64 duration;

	if (!kind_selected(kind) || end_ns <= state->phase_start_ns)
		return;
	duration = end_ns - state->phase_start_ns;
	if (duration < filter_min_duration_ns)
		return;

	key	 = state->key;
	key.kind = kind;
	value	 = bpf_map_lookup_elem(&offcpu_counts, &key);
	if (!value) {
		if (bpf_map_update_elem(&offcpu_counts, &key, &zero, COMPAT_BPF_NOEXIST) &&
		    !bpf_map_lookup_elem(&offcpu_counts, &key)) {
			stat_inc(OFFCPU_STAT_COUNTS_FULL);
			return;
		}
		value = bpf_map_lookup_elem(&offcpu_counts, &key);
		if (!value)
			return;
	}
	__sync_fetch_and_add(&value->total_ns, duration);
	__sync_fetch_and_add(&value->count, 1);
}

static __always_inline void sched_out(struct bpf_raw_tracepoint_args *ctx, struct task_struct *prev,
				      u64 now)
{
	struct offcpu_state state;
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u64 task_key = (u64)prev;
	int preempted, runnable;

	if (!task_key || !pid_tgid || !current_selected(pid_tgid))
		return;
	preempted = ctx->args[0] != 0;
	runnable  = preempted || task_state(prev) == 0 /* TASK_RUNNING */;
	if (runnable && filter_phase == PHASE_BLOCKED)
		return;

	__builtin_memset(&state, 0, sizeof(state));
	state.phase_start_ns  = now;
	state.key.pid	      = pid_tgid >> 32;
	state.key.kind	      = runnable ? (preempted ? OFFCPU_KIND_RUNQUEUE_PREEMPTED : OFFCPU_KIND_RUNQUEUE_YIELDED)
					 : OFFCPU_KIND_BLOCKED;
	state.key.kernel_stack_id = bpf_get_stackid(ctx, &offcpu_stacks, 0);
	state.key.user_stack_id	  = bpf_get_stackid(ctx, &offcpu_stacks, COMPAT_BPF_F_USER_STACK);
	if (state.key.kernel_stack_id < 0 && state.key.user_stack_id < 0)
		stat_inc(OFFCPU_STAT_STACK_FAILURE);
	bpf_get_current_comm(state.key.comm, sizeof(state.key.comm));
	if (bpf_map_update_elem(&offcpu_states, &task_key, &state, COMPAT_BPF_ANY))
		stat_inc(OFFCPU_STAT_STATE_FULL);
}

static __always_inline void sched_in(struct task_struct *next, u64 now)
{
	u64 task_key = (u64)next;
	struct offcpu_state *state;
	u32 kind;

	if (!task_key)
		return;
	state = bpf_map_lookup_elem(&offcpu_states, &task_key);
	if (!state)
		return;
	kind = state->key.kind;
	if (kind == OFFCPU_KIND_BLOCKED) {
		kind = OFFCPU_KIND_RUNQUEUE_MISSED_WAKEUP;
		stat_inc(OFFCPU_STAT_MISSED_WAKEUP);
	}
	account(state, now, kind);
	bpf_map_delete_elem(&offcpu_states, &task_key);
}

/* sched_switch(bool preempt, prev, next[, prev_state]) */
SEC("raw_tp/sched_switch")
int offcpu_sched_switch(struct bpf_raw_tracepoint_args *ctx)
{
	u64 now = bpf_ktime_get_ns();

	sched_in((void *)ctx->args[2], now);
	sched_out(ctx, (void *)ctx->args[1], now);
	return 0;
}

static __always_inline int wakeup(struct task_struct *task)
{
	u64 task_key = (u64)task;
	struct offcpu_state *state;
	u64 now;

	if (!task_key)
		return 0;
	state = bpf_map_lookup_elem(&offcpu_states, &task_key);
	if (!state || state->key.kind != OFFCPU_KIND_BLOCKED)
		return 0;
	now = bpf_ktime_get_ns();
	account(state, now, OFFCPU_KIND_BLOCKED);
	if (filter_phase == PHASE_BLOCKED) {
		bpf_map_delete_elem(&offcpu_states, &task_key);
		return 0;
	}
	/* Keep the stacks, measure the scheduler delay from here. */
	state->key.kind	      = OFFCPU_KIND_RUNQUEUE;
	state->phase_start_ns = now;
	return 0;
}

SEC("raw_tp/sched_wakeup")
int offcpu_sched_wakeup(struct bpf_raw_tracepoint_args *ctx)
{
	return wakeup((void *)ctx->args[0]);
}

SEC("raw_tp/sched_wakeup_new")
int offcpu_sched_wakeup_new(struct bpf_raw_tracepoint_args *ctx)
{
	return wakeup((void *)ctx->args[0]);
}

/* Exit is the last reliable boundary of a pending interval; free only
 * cleans stale state. */
SEC("raw_tp/sched_process_exit")
int offcpu_process_exit(struct bpf_raw_tracepoint_args *ctx)
{
	u64 task_key = ctx->args[0];
	struct offcpu_state *state = bpf_map_lookup_elem(&offcpu_states, &task_key);

	if (state) {
		account(state, bpf_ktime_get_ns(), state->key.kind);
		bpf_map_delete_elem(&offcpu_states, &task_key);
	}
	return 0;
}

SEC("raw_tp/sched_process_free")
int offcpu_process_free(struct bpf_raw_tracepoint_args *ctx)
{
	u64 task_key = ctx->args[0];

	bpf_map_delete_elem(&offcpu_states, &task_key);
	return 0;
}
