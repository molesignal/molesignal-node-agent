// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Native memory profiling. One object, three
// programs; the loader attaches those of the selected mode:
//
// - virtual_alloc: kprobe do_mmap, anonymous mappings only, `amount` +=
//   the mapping length in bytes;
// - physical_alloc: kprobe on the new-anonymous-page rmap hook
//   (folio_add_new_anon_rmap, else page_add_new_anon_rmap), sampled with
//   `filter_probability` percent, `amount` += its base pages (v6.8+
//   folios; one page before);
// - physical_usage: the alloc hook remembers the allocating key per page
//   (`memprof_pages`), the rmap removal hook (folio_remove_rmap_ptes, else
//   page_remove_rmap) subtracts the pages of a remembered page from that
//   key, so `amount` is what is still mapped at the end of the window. With
//   `count_folio_pages` (v6.8+ folio_remove_rmap_ptes) large folios count
//   their base pages and may be unmapped in several batches, and a
//   PMD-mapped transparent huge page is unmapped through
//   folio_remove_rmap_pmd (without that hook THP usage would never go
//   down).
//
// Sums are kept per (pid, user stack, kernel stack) in `memprof_counts`,
// dumped by userspace after detaching (no per-event ring-buffer traffic).
//
// Filters (patched rodata): tgid and cgroup (v2 cgroup id / v1
// cpu-controller kernfs id vs the target cgroup directory inode, as
// bpf/perf.bpf.c).

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/memprof_types.h"

char __license[] SEC("license") = "Dual MIT/GPL";

_Static_assert(sizeof(struct memprof_key) == 28, "memprof_key must be 28 bytes");
_Static_assert(sizeof(struct memprof_value) == 16, "memprof_value must be 16 bytes");

#define STACK_ENTRIES 16384
#define COUNT_ENTRIES 16384
#define PAGE_ENTRIES 262144
#define COMPAT_PG_HEAD_BIT 6

volatile const u64 filter_cgroup_ino = 0;
volatile const u32 filter_cgroup_v2  = 0;
volatile const u32 filter_tgid	     = 0;
/* Percent of new anonymous pages sampled (physical modes), 1..100. */
volatile const u32 filter_probability = 100;
/* v6.8+ folio layout: count the base pages of a folio, and the removal
 * hook (folio_remove_rmap_ptes) passes a page count. */
volatile const u32 count_folio_pages = 0;

enum memprof_stat {
	MEMPROF_STAT_STACK_FAILURE = 0,
	MEMPROF_STAT_COUNTS_FULL,
	MEMPROF_STAT_PAGES_FULL,
	MEMPROF_STAT_MAX,
};

/* A remembered page: who allocated it and how many base pages remain. */
struct memprof_page {
	struct memprof_key key;
	u32 _pad;
	s64 pages;
};

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, STACK_ENTRIES);
	__uint(key_size, sizeof(u32));
	__uint(value_size, PERF_MAX_STACK_DEPTH * sizeof(u64));
} memprof_stacks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, COUNT_ENTRIES);
	__type(key, struct memprof_key);
	__type(value, struct memprof_value);
} memprof_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, PAGE_ENTRIES);
	__type(key, u64);
	__type(value, struct memprof_page);
} memprof_pages SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MEMPROF_STAT_MAX);
	__type(key, u32);
	__type(value, u64);
} memprof_stats SEC(".maps");

struct folio___compat {
	unsigned long _flags_1;
	unsigned int _folio_nr_pages;
	unsigned int _nr_pages;
} __attribute__((preserve_access_index));

static __always_inline void stat_inc(u32 stat)
{
	u64 *counter = bpf_map_lookup_elem(&memprof_stats, &stat);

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

static __always_inline int current_selected(u64 pid_tgid)
{
	if (!pid_tgid)
		return 0;
	if (filter_tgid && (pid_tgid >> 32) != filter_tgid)
		return 0;
	if (!filter_cgroup_ino)
		return 1;
	if (filter_cgroup_v2)
		return bpf_get_current_cgroup_id() == filter_cgroup_ino;
	return cpu_cgroup_ino() == (u32)filter_cgroup_ino;
}

static __always_inline int sampled(void)
{
	return filter_probability >= 100 || bpf_get_prandom_u32() % 100 < filter_probability;
}

static __always_inline void current_key(void *ctx, u64 pid_tgid, struct memprof_key *key)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->pid	     = pid_tgid >> 32;
	key->kernel_stack_id = bpf_get_stackid(ctx, &memprof_stacks, 0);
	key->user_stack_id   = bpf_get_stackid(ctx, &memprof_stacks, COMPAT_BPF_F_USER_STACK);
	if (key->kernel_stack_id < 0 && key->user_stack_id < 0)
		stat_inc(MEMPROF_STAT_STACK_FAILURE);
	bpf_get_current_comm(key->comm, sizeof(key->comm));
}

static __always_inline void account(struct memprof_key *key, s64 amount)
{
	struct memprof_value zero = {}, *value;

	value = bpf_map_lookup_elem(&memprof_counts, key);
	if (!value) {
		if (bpf_map_update_elem(&memprof_counts, key, &zero, COMPAT_BPF_NOEXIST) &&
		    !bpf_map_lookup_elem(&memprof_counts, key)) {
			stat_inc(MEMPROF_STAT_COUNTS_FULL);
			return;
		}
		value = bpf_map_lookup_elem(&memprof_counts, key);
		if (!value)
			return;
	}
	__sync_fetch_and_add(&value->amount, amount);
	__sync_fetch_and_add(&value->events, 1);
}

/* Base pages of a v6.8+ folio. */
static __always_inline s64 folio_nr_pages(struct folio___compat *folio)
{
	unsigned long flags;

	/* Every v6.8+ layout keeps flags at offset 0. */
	if (bpf_probe_read_kernel(&flags, sizeof(flags), folio))
		return 0;
	if (!(flags & (1UL << COMPAT_PG_HEAD_BIT)))
		return 1;
	if (bpf_core_field_exists(folio->_nr_pages))
		return BPF_CORE_READ(folio, _nr_pages);
	if (bpf_core_field_exists(folio->_folio_nr_pages))
		return BPF_CORE_READ(folio, _folio_nr_pages);
	if (bpf_core_field_exists(folio->_flags_1))
		return 1LL << (BPF_CORE_READ(folio, _flags_1) & 0xff);
	return 0;
}

SEC("kprobe/do_mmap")
int BPF_KPROBE(memprof_mmap, struct file *file, unsigned long addr, unsigned long len)
{
	struct memprof_key key;
	u64 pid_tgid = bpf_get_current_pid_tgid();

	if (file || !len || !current_selected(pid_tgid))
		return 0;
	current_key(ctx, pid_tgid, &key);
	account(&key, (s64)len);
	return 0;
}

/* physical_alloc: count a sampled new anonymous page. */
SEC("kprobe/folio_add_new_anon_rmap")
int BPF_KPROBE(memprof_page_alloc, void *page_or_folio)
{
	struct memprof_key key;
	u64 pid_tgid = bpf_get_current_pid_tgid();

	s64 pages;

	if (!current_selected(pid_tgid) || !sampled())
		return 0;
	pages = count_folio_pages ? folio_nr_pages(page_or_folio) : 1;
	if (pages <= 0)
		return 0;
	current_key(ctx, pid_tgid, &key);
	account(&key, pages);
	return 0;
}

/* physical_usage: count a sampled new anonymous page and remember it. */
SEC("kprobe/folio_add_new_anon_rmap")
int BPF_KPROBE(memprof_usage_alloc, void *page_or_folio)
{
	struct memprof_page page = {};
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u64 addr     = (u64)page_or_folio;

	if (!addr || !current_selected(pid_tgid) || !sampled())
		return 0;
	page.pages = count_folio_pages ? folio_nr_pages(page_or_folio) : 1;
	if (page.pages <= 0)
		return 0;
	current_key(ctx, pid_tgid, &page.key);
	if (bpf_map_update_elem(&memprof_pages, &addr, &page, COMPAT_BPF_ANY)) {
		/* Not trackable: counting it would never be balanced by a free. */
		stat_inc(MEMPROF_STAT_PAGES_FULL);
		return 0;
	}
	account(&page.key, page.pages);
	return 0;
}

/* physical_usage: an anonymous mapping of a remembered page went away.
 * Not filtered by the current task: the unmapping task may differ (exit,
 * reclaim); the page was selected when it was allocated. */
SEC("kprobe/folio_remove_rmap_ptes")
int BPF_KPROBE(memprof_usage_free, void *page_or_folio)
{
	struct memprof_page *page;
	u64 addr = (u64)page_or_folio;
	s64 nr	 = 1;

	page = bpf_map_lookup_elem(&memprof_pages, &addr);
	if (!page)
		return 0;
	if (count_folio_pages) {
		nr = (s32)PT_REGS_PARM3(ctx);
		if (nr <= 0)
			return 0;
		if (nr > page->pages)
			nr = page->pages;
	}
	account(&page->key, -nr);
	/* A large folio may be unmapped in several PTE batches (no atomic
	 * fetch before 5.12: batches of one folio do not race in practice). */
	page->pages -= nr;
	if (page->pages <= 0)
		bpf_map_delete_elem(&memprof_pages, &addr);
	return 0;
}

/* physical_usage (v6.8+): a PMD-mapped transparent huge page went away
 * whole. */
SEC("kprobe/folio_remove_rmap_pmd")
int BPF_KPROBE(memprof_usage_free_pmd, void *folio)
{
	struct memprof_page *page;
	u64 addr = (u64)folio;

	page = bpf_map_lookup_elem(&memprof_pages, &addr);
	if (!page)
		return 0;
	if (page->pages > 0)
		account(&page->key, -page->pages);
	bpf_map_delete_elem(&memprof_pages, &addr);
	return 0;
}
