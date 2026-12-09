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

#ifndef __BPF_ABI_IOTRACING_H__
#define __BPF_ABI_IOTRACING_H__

#include "bpf_abi.h"

/* Fallbacks keep the host-target ABI layout generator self-contained
 * (bpf_common.h defines both in BPF compilations). */
#ifndef COMPAT_TASK_COMM_LEN
#define COMPAT_TASK_COMM_LEN 16
#endif
#ifndef PERF_MIN_STACK_DEPTH
#define PERF_MIN_STACK_DEPTH 16
#endif

#define IOTRACING_FILEPATH_DEPTH 8
#define IOTRACING_DNAME_LEN 32
#define IOTRACING_FILTER_DEVS 16

/* An io_schedule()/io_schedule_timeout() sleep longer than the patched
 * threshold, with the kernel stack captured at entry (perf buffer
 * `iodelay_perf_events`). Layout locked by abi-layout.json. */
struct iotracing_schedule_delay_event {
	u64 stack[PERF_MIN_STACK_DEPTH];
	u64 ts;
	u64 cost;
	s32 stack_size;
	u32 pid;
	u32 tid;
	u32 cpu;
	u8 comm[COMPAT_TASK_COMM_LEN];
};

BPF_ABI_EXPORT(iotracing_schedule_delay_event);

/* Block-layer latency aggregate of one io_source_map entry, ns. */
struct iotracing_latency {
	u64 cnt;
	u64 max_d2c;
	u64 sum_d2c;
	u64 max_q2c;
	u64 sum_q2c;
};

/* Value of `io_source_map` (key: struct iotracing_io_key): per-file (inode)
 * or, for direct IO without an inode, per-process IO totals over the
 * trace window, dumped by userspace after detach. `pid` is the tgid,
 * `tgid` the thread id (historical naming); `filepath` holds the dentry
 * names leaf first. */
struct iotracing_io_data {
	u32 tgid;
	u32 pid;
	u32 dev;
	u32 flag;
	u64 fs_write_bytes;
	u64 fs_read_bytes;
	u64 block_write_bytes;
	u64 block_read_bytes;
	u64 inode;
	u64 blkcg_gq;
	struct iotracing_latency latency;
	u8 comm[COMPAT_TASK_COMM_LEN];
	u8 filepath[IOTRACING_FILEPATH_DEPTH][IOTRACING_DNAME_LEN];
};

BPF_ABI_EXPORT(iotracing_io_data);

struct iotracing_io_key {
	u32 pid;
	u32 dev;
	u64 inode;
};

BPF_ABI_EXPORT(iotracing_io_key);

#endif /* __BPF_ABI_IOTRACING_H__ */
