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

#ifndef __BPF_ABI_CGROUP_CSS_H__
#define __BPF_ABI_CGROUP_CSS_H__

#include "bpf_abi.h"

/* Container cgroup knode names: a 64-hex runtime id, optionally wrapped
 * (`docker-<id>.scope`, `cri-containerd-<id>.scope`, ...). The minimum
 * length filters out non-container cgroups in BPF. */
#define CGROUP_CSS_KNODE_NAME_MINLEN 64
#define CGROUP_CSS_KNODE_NAME_LEN 88

/* ops_type values. */
#define CGROUP_CSS_OPS_UPSERT 0 /* mkdir, or a sync read of a known cgroup */
#define CGROUP_CSS_OPS_REMOVE 1 /* rmdir */

/* cgroup subsystem-state (css) addresses of one cgroup, as produced by
 * bpf/cgroup_css.bpf.c. The css addresses are named slots resolved through
 * CO-RE enum relocations (`enum cgroup_subsys_id`), so the layout depends
 * neither on the build kernel's CGROUP_SUBSYS_COUNT nor on /proc/cgroups order.
 * A slot is 0 when the controller is absent or not enabled on the cgroup. */
struct cgroup_css_event {
	u64 cgroup;
	u64 css_cpu;
	u64 css_cpuacct;
	u64 css_io;
	u64 css_memory;
	s32 cgroup_root;
	s32 cgroup_level;
	u32 ops_type;
	u32 _pad;
	u8 knode_name[CGROUP_CSS_KNODE_NAME_LEN];
	/* bpf_ktime_get_ns() of the lifecycle change: userspace attributes an
	 * event to the container that owned a css address at the event's own
	 * kernel time, so a drain after the cgroup is gone (or its address is
	 * reused) still resolves correctly. */
	u64 ktime_ns;
};

BPF_ABI_EXPORT(cgroup_css_event);

#endif /* __BPF_ABI_CGROUP_CSS_H__ */
