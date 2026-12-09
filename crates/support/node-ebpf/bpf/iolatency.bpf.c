// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The HuaTuo Authors
//
// Queue-to-complete
// (q2c) and dispatch-to-complete (d2c) latency are bucketed into the six
// latency zones (latencies below 20 ms are ignored) per disk and per
// (blkcg, disk); userspace attributes blkcg (= io cgroup css address) to
// containers. Entries are created on first sight per device in an LRU map,
// so userspace does not pre-register cgroups and each (blkcg, disk) pair
// keeps its own counts. The freeze counter —
// whose kprobe target `blk_mq_freeze_queue` was renamed on kernel 6.x — is
// deferred.

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "bpf_blkio.h"
#include "abi/iolatency_types.h"

#define LATENCY_20MS_NS 20000000
#define LATENCY_30MS_NS 30000000
#define LATENCY_50MS_NS 50000000
#define LATENCY_100MS_NS 100000000
#define LATENCY_200MS_NS 200000000
#define LATENCY_400MS_NS 400000000

/* Compile-time ABI lock on the BPF side (mirrors abi-layout.json). */
_Static_assert(sizeof(struct iolatency_disk) == 104, "iolatency_disk must be 104 bytes");
_Static_assert(sizeof(struct iolatency_cg_key) == 16, "iolatency_cg_key must be 16 bytes");

char __license[] SEC("license") = "Dual MIT/GPL";

/* key: gendisk pointer; value: per-disk q2c/d2c zone counters. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u64);
	__type(value, struct iolatency_disk);
	__uint(max_entries, 128);
} blkdisk_map SEC(".maps");

/* key: (blkcg, device); value: per-cgroup q2c/d2c zone counters. LRU so
 * entries of removed cgroups age out instead of filling the map. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct iolatency_cg_key);
	__type(value, struct iolatency_disk);
	__uint(max_entries, 4096);
} blkcg_map SEC(".maps");

/* key: bio pointer; value: dispatch start timestamp (ns, masked). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u64);
	__type(value, u64);
	__uint(max_entries, 10240);
} bio_start_time SEC(".maps");

static int zone_index(u64 delta)
{
	if (delta < LATENCY_20MS_NS)
		return -1;
	if (delta <= LATENCY_30MS_NS)
		return 0;
	if (delta <= LATENCY_50MS_NS)
		return 1;
	if (delta <= LATENCY_100MS_NS)
		return 2;
	if (delta <= LATENCY_200MS_NS)
		return 3;
	if (delta <= LATENCY_400MS_NS)
		return 4;
	return 5;
}

SEC("kprobe/blk_mq_start_request")
int kprobe_start_request(struct pt_regs *ctx)
{
	struct request *req = (struct request *)PT_REGS_PARM1(ctx);
	struct bio *bio = BPF_CORE_READ(req, bio);
	u64 now = ktime_ns_mask();

	for (int i = 0; i < 64 && bio; i++) {
		u64 bio_addr = (u64)bio;

		bpf_map_update_elem(&bio_start_time, &bio_addr, &now, COMPAT_BPF_ANY);
		bio = BPF_CORE_READ(bio, bi_next);
	}

	return 0;
}

/* q2c: bio issue time -> completion. bio::bi_issue packs a 51-bit timestamp. */
static __always_inline int q2c_latency_index(struct bio *bio, u64 now)
{
	u64 bi_issue;

	if (bpf_probe_read(&bi_issue, sizeof(bi_issue), &bio->bi_issue))
		return -1;

	bi_issue &= TIMESTAMP_MASK;
	return zone_index(now - bi_issue);
}

/* d2c: dispatch (blk_mq_start_request) -> completion. */
static __always_inline int d2c_latency_index(struct bio *bio, u64 now)
{
	u64 bio_addr = (u64)bio;
	u64 *start_time;

	start_time = bpf_map_lookup_elem(&bio_start_time, &bio_addr);
	if (!start_time)
		return -1;

	bpf_map_delete_elem(&bio_start_time, &bio_addr);
	return zone_index(now - *start_time);
}

static __always_inline void
blkdisk_latency_account(struct bio *bio, int q2c_index, int d2c_index)
{
	struct gendisk *disk = bio_disk(bio);
	struct iolatency_disk *entry;
	u32 disk_dev[2];

	entry = bpf_map_lookup_elem(&blkdisk_map, &disk);
	if (entry) {
		__sync_fetch_and_add(&entry->q2c_zone[q2c_index], 1);
		__sync_fetch_and_add(&entry->d2c_zone[d2c_index], 1);
		return;
	}

	/* First sighting of this gendisk: create the entry; the triggering
	 * bio's latency is not counted. */
	bio_major_minor_numbers(bio, disk_dev);
	struct iolatency_disk new_entry = {
		.major = disk_dev[0],
		.minor = disk_dev[1],
		.q2c_zone = {},
		.d2c_zone = {},
	};
	bpf_map_update_elem(&blkdisk_map, &disk, &new_entry, COMPAT_BPF_ANY);
}

static __always_inline void
blkcg_latency_account(struct bio *bio, int q2c_index, int d2c_index)
{
	struct iolatency_cg_key key = {};
	struct iolatency_disk *entry;
	u32 disk_dev[2];

	key.blkcg = (u64)BPF_CORE_READ(bio, bi_blkg, blkcg);
	if (!key.blkcg)
		return;
	bio_major_minor_numbers(bio, disk_dev);
	key.major = disk_dev[0];
	key.minor = disk_dev[1];

	entry = bpf_map_lookup_elem(&blkcg_map, &key);
	if (!entry) {
		struct iolatency_disk zero = {
			.major = disk_dev[0],
			.minor = disk_dev[1],
		};
		bpf_map_update_elem(&blkcg_map, &key, &zero, COMPAT_BPF_NOEXIST);
		entry = bpf_map_lookup_elem(&blkcg_map, &key);
		if (!entry)
			return;
	}
	__sync_fetch_and_add(&entry->q2c_zone[q2c_index], 1);
	__sync_fetch_and_add(&entry->d2c_zone[d2c_index], 1);
}

SEC("kprobe/__rq_qos_done_bio")
int kprobe_done_bio(struct pt_regs *ctx)
{
	/* __rq_qos_done_bio(struct rq_qos *rqos, struct bio *bio) */
	struct bio *bio = (struct bio *)PT_REGS_PARM2(ctx);
	int q2c_index, d2c_index;
	u64 now = ktime_ns_mask();

	d2c_index = d2c_latency_index(bio, now);
	q2c_index = q2c_latency_index(bio, now);

	if (q2c_index < 0 || d2c_index < 0)
		return 0;

	blkdisk_latency_account(bio, q2c_index, d2c_index);
	blkcg_latency_account(bio, q2c_index, d2c_index);
	return 0;
}
