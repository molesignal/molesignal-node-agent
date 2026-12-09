// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2026 The MoleSignal Authors

#ifndef __BPF_ABI_MEMORY_FREE_H__
#define __BPF_ABI_MEMORY_FREE_H__

#include "bpf_abi.h"

/* Host-level memory-compaction and direct-reclaim stall latencies, in
 * nanoseconds, accumulated under a single HASH map key. The collector
 * divides by 1e6 to emit milliseconds. */
struct mm_free_compact_entry {
	u64 compaction_stat;
	u64 allocstall_stat;
};

BPF_ABI_EXPORT(mm_free_compact_entry);

#endif /* __BPF_ABI_MEMORY_FREE_H__ */
