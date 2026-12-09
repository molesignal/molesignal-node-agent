// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// The css-address -> container infrastructure.
// Kernel events carry cgroup subsystem-state addresses (a task's memcg
// css, an skb socket's memcg css, ...); userspace maps those addresses to
// containers from the records emitted here:
//   - raw_tracepoint cgroup_mkdir / cgroup_rmdir: container cgroup
//     lifecycle (upsert / remove);
//   - kprobe on a cgroup file read handler (cgroup v1
//     `cgroup_clone_children_read`, cgroup v2 `memory_current_read`):
//     startup / on-demand sync — userspace reads that file in every known
//     container cgroup and the handler reports the cgroup's css set.
//
// Both paths live in one object; css addresses are named slots read
// through CO-RE enum relocations (see abi/cgroup_css_types.h).

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/cgroup_css_types.h"

/* Compile-time ABI lock (mirrors abi-layout.json). */
_Static_assert(sizeof(struct cgroup_css_event) == 152,
	       "cgroup_css_event must be 152 bytes");

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} cgroup_css_events SEC(".maps");

/* css address of one controller on this cgroup; 0 when the running kernel
 * has no such controller. The subsys index is a CO-RE enum relocation. */
#define CSS_OF(cgrp, id)                                                       \
	({                                                                     \
		u64 __css = 0;                                                 \
		if (bpf_core_enum_value_exists(enum cgroup_subsys_id, id)) {   \
			struct cgroup_subsys_state *__p = NULL;                \
			bpf_core_read(                                         \
			    &__p, sizeof(__p),                                 \
			    &(cgrp)->subsys[bpf_core_enum_value(               \
				enum cgroup_subsys_id, id)]);                  \
			__css = (u64)__p;                                      \
		}                                                              \
		__css;                                                         \
	})

static __always_inline int emit_cgroup(void *ctx, struct cgroup *cgrp,
				       u32 ops_type)
{
	struct cgroup_css_event data = {};
	int knode_len;

	if (!cgrp)
		return 0;

	knode_len = bpf_probe_read_kernel_str(&data.knode_name,
					      sizeof(data.knode_name),
					      BPF_CORE_READ(cgrp, kn, name));
	/* Only container-shaped knode names (minimum length). */
	if (knode_len < CGROUP_CSS_KNODE_NAME_MINLEN + 1)
		return 0;

	data.cgroup = (u64)cgrp;
	data.ops_type = ops_type;
	data.ktime_ns = bpf_ktime_get_ns();
	data.cgroup_root = BPF_CORE_READ(cgrp, root, hierarchy_id);
	data.cgroup_level = BPF_CORE_READ(cgrp, level);
	data.css_cpu = CSS_OF(cgrp, cpu_cgrp_id);
	data.css_cpuacct = CSS_OF(cgrp, cpuacct_cgrp_id);
	data.css_io = CSS_OF(cgrp, io_cgrp_id);
	data.css_memory = CSS_OF(cgrp, memory_cgrp_id);

	bpf_perf_event_output(ctx, &cgroup_css_events, COMPAT_BPF_F_CURRENT_CPU,
			      &data, sizeof(data));
	return 0;
}

/* TP_PROTO(struct cgroup *cgrp, const char *path) */
SEC("raw_tracepoint/cgroup_mkdir")
int cgroup_mkdir_prog(struct bpf_raw_tracepoint_args *ctx)
{
	return emit_cgroup(ctx, (struct cgroup *)ctx->args[0],
			   CGROUP_CSS_OPS_UPSERT);
}

SEC("raw_tracepoint/cgroup_rmdir")
int cgroup_rmdir_prog(struct bpf_raw_tracepoint_args *ctx)
{
	return emit_cgroup(ctx, (struct cgroup *)ctx->args[0],
			   CGROUP_CSS_OPS_REMOVE);
}

/* Attached by userspace to `cgroup_clone_children_read` (v1) and/or
 * `memory_current_read` (v2); both take the file's css as the first
 * argument. */
SEC("kprobe/cgroup_css_sync")
int cgroup_css_sync_prog(struct pt_regs *ctx)
{
	struct cgroup_subsys_state *css =
	    (struct cgroup_subsys_state *)PT_REGS_PARM1_CORE(ctx);

	return emit_cgroup(ctx, BPF_CORE_READ(css, cgroup),
			   CGROUP_CSS_OPS_UPSERT);
}

char __license[] SEC("license") = "Dual MIT/GPL";
