// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Per-process / per-file IO
// attribution for the on-demand `iotracing` tool and the AutoTracing rule.
//
//   - block IO bytes and q2c / d2c latency per file (inode) or, for
//     direct IO, per process: from the block_rq_issue / block_rq_complete
//     raw tracepoints on 5.11+ (fire for every blk-mq request), or the
//     rq_qos_issue / rq_qos_done kprobes on older kernels (those run only
//     on queues with an rq_qos policy such as wbt, so they miss the block
//     IO of NVMe queues without wbt);
//   - <fs>_file_read_iter / <fs>_file_write_iter / <fs>_page_mkwrite and
//     filemap_fault: page-cache level read / write bytes per file plus the
//     dentry path;
//   - io_schedule[_timeout] kprobe + kretprobe: sleeps longer than
//     `filter_event_timeout` are reported with the entry stack.
//
// Userspace attaches the fs programs (SEC("kprobe") without a target) to
// the symbols of the filesystems the host has, and dumps io_source_map
// after detaching. Design notes: the read/write direction of
// the iter hooks comes from which hook fired (iov_iter direction fields
// differ across kernels; the low bit of 6.x `iter_type` is not a
// direction); d2c is measured from our own issue timestamp
// (io_start_time_ns is only set when queue stats are enabled); on 5.11+
// the device is the request's partition bd_dev itself (adding the low
// byte of bd_dev to the disk's first minor would be wrong for extended
// dev_t such as NVMe partitions).

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "bpf_common.h"
#include "abi/iotracing_types.h"

char __license[] SEC("license") = "Dual MIT/GPL";

_Static_assert(sizeof(struct iotracing_schedule_delay_event) == 176,
	       "iotracing_schedule_delay_event must be 176 bytes");
_Static_assert(sizeof(struct iotracing_io_data) == 376,
	       "iotracing_io_data must be 376 bytes");

#define PAGE_SIZE_BYTES 4096
#define DEV_MINOR_BITS 20
#define DEV_MINOR_MASK ((1U << DEV_MINOR_BITS) - 1)
#define REQ_OP_BITS 8
#define REQ_OP_MASK ((1 << REQ_OP_BITS) - 1)

/* Patched by userspace. */
volatile const u32 filter_dev_ids[IOTRACING_FILTER_DEVS] = {};
volatile const u32 filter_dev_count			   = 0;
volatile const u64 filter_event_timeout			   = 100000000;

static __always_inline int should_process_device(u32 dev)
{
	if (filter_dev_count == 0)
		return 1;
	for (int i = 0; i < IOTRACING_FILTER_DEVS; i++) {
		if (i >= filter_dev_count)
			break;
		if (filter_dev_ids[i] == dev)
			return 1;
	}
	return 0;
}

static __always_inline u32 encode_dev(u32 major, u32 minor)
{
	return (major & 0xfff) << DEV_MINOR_BITS | (minor & DEV_MINOR_MASK);
}

struct sector_key {
	dev_t dev;
	u32 _pad;
	sector_t sector;
};

struct io_start_info {
	u64 inode;
	u32 pid;
	u32 dev;
	u64 data_len;
	u64 blkg;
	u64 issue_ns;
	char comm[COMPAT_TASK_COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 512);
	__type(key, struct iotracing_io_key);
	__type(value, struct iotracing_io_data);
} io_source_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct sector_key);
	__type(value, struct io_start_info);
} start_info_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, u32);
	__type(value, struct iotracing_schedule_delay_event);
} io_schedule_stack SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} iodelay_perf_events SEC(".maps");

/* Kernel-version flavours (CO-RE matches them by the name before ___). */
struct request___old {
	struct gendisk *rq_disk;
} __attribute__((preserve_access_index));

struct request_queue___5_14 {
	struct gendisk *disk;
} __attribute__((preserve_access_index));

struct request___7_0 {
	struct block_device *part;
} __attribute__((preserve_access_index));

struct block_device___7_0 {
	struct gendisk *bd_disk;
} __attribute__((preserve_access_index));

struct hd_struct___old {
	int partno;
} __attribute__((preserve_access_index));

struct block_device___5_11 {
	dev_t bd_dev;
} __attribute__((preserve_access_index));

/*
 * The request's disk:
 *   pre-5.17:   request->rq_disk
 *   5.17 ~ 6.x: request->q->disk
 *   7.0+:       request->part->bd_disk
 */
static __always_inline struct gendisk *request_disk(struct request *req)
{
	struct request___old *old	  = (void *)req;
	struct request_queue___5_14 *q514 = NULL;

	if (bpf_core_field_exists(old->rq_disk))
		return BPF_CORE_READ(old, rq_disk);
	if (bpf_core_field_exists(q514->disk)) {
		q514 = (void *)BPF_CORE_READ(req, q);
		return BPF_CORE_READ(q514, disk);
	}
	{
		struct request___7_0 *req7 = (void *)req;
		struct block_device___7_0 *bdev7;

		bdev7 = (void *)BPF_CORE_READ(req7, part);
		return BPF_CORE_READ(bdev7, bd_disk);
	}
}

/* pre-5.11: request->part is an hd_struct with partno; 5.11+: a
 * block_device whose bd_dev low byte is the partition index. */
static __always_inline int request_partno(struct request *req)
{
	void *part		     = BPF_CORE_READ(req, part);
	struct hd_struct___old *old  = part;
	struct block_device___5_11 *bdev = part;

	if (bpf_core_field_exists(old->partno))
		return BPF_CORE_READ(old, partno);
	return BPF_CORE_READ(bdev, bd_dev) & 0xff;
}

static __always_inline u32 request_dev(struct request *req)
{
	struct block_device___5_11 *bdev = (void *)BPF_CORE_READ(req, part);
	struct hd_struct___old *old	 = (void *)bdev;
	struct gendisk *disk;
	u32 major, first_minor;

	/* 5.11+: the partition's dev_t (kernel encoding == ours). */
	if (!bpf_core_field_exists(old->partno) && bdev)
		return BPF_CORE_READ(bdev, bd_dev);

	disk	    = request_disk(req);
	major	    = BPF_CORE_READ(disk, major);
	first_minor = BPF_CORE_READ(disk, first_minor);
	return encode_dev(major, first_minor + request_partno(req));
}

static __always_inline int io_rq_issue(struct request *req)
{
	struct sector_key key	  = {};
	struct io_start_info info = {};
	struct address_space *mapping;
	struct inode *inode;
	struct bio *bio;
	u64 cmd_flags;

	cmd_flags = BPF_CORE_READ(req, cmd_flags);
	if (cmd_flags & (1ULL << __REQ_META))
		return 0;

	key.dev	   = request_dev(req);
	key.sector = BPF_CORE_READ(req, __sector);
	if (!should_process_device(key.dev))
		return 0;

	bio	= BPF_CORE_READ(req, bio);
	mapping = BPF_CORE_READ(bio, bi_io_vec, bv_page, mapping);
	/* Anonymous / KSM pages (direct IO into user memory) tag the low
	 * bits of page->mapping; only a real address_space has an inode. */
	if (mapping && !((u64)mapping & 0x3)) {
		inode	   = BPF_CORE_READ(mapping, host);
		info.inode = BPF_CORE_READ(inode, i_ino);
	}
	if (info.inode == 0)
		info.dev = key.dev;
	else
		info.dev = BPF_CORE_READ(inode, i_sb, s_dev);

	info.issue_ns = bpf_ktime_get_ns();
	info.pid      = bpf_get_current_pid_tgid() >> 32;
	info.blkg     = (u64)BPF_CORE_READ(bio, bi_blkg);
	info.data_len = BPF_CORE_READ(req, __data_len);
	bpf_get_current_comm(info.comm, sizeof(info.comm));
	bpf_map_update_elem(&start_info_map, &key, &info, COMPAT_BPF_ANY);
	return 0;
}

static __always_inline int io_rq_done(struct request *req)
{
	struct sector_key skey		= {};
	struct iotracing_io_key io_key	= {};
	struct iotracing_io_data data	= {};
	struct iotracing_io_data *entry;
	struct io_start_info *info;
	u64 cmd_flags, now, q2c, d2c;

	skey.dev    = request_dev(req);
	skey.sector = BPF_CORE_READ(req, __sector);
	if (!should_process_device(skey.dev))
		return 0;

	info = bpf_map_lookup_elem(&start_info_map, &skey);
	if (!info)
		return 0;

	io_key.dev   = info->dev;
	io_key.inode = info->inode;
	/* Direct IO without an address_space: account per process. */
	if (io_key.inode == 0)
		io_key.pid = info->pid;

	entry = bpf_map_lookup_elem(&io_source_map, &io_key);
	if (!entry)
		entry = &data;

	cmd_flags = BPF_CORE_READ(req, cmd_flags);
	if ((cmd_flags & REQ_OP_MASK) == REQ_OP_WRITE) {
		entry->block_write_bytes += info->data_len;
	} else if ((cmd_flags & REQ_OP_MASK) == REQ_OP_READ) {
		entry->block_read_bytes += info->data_len;
	} else {
		bpf_map_delete_elem(&start_info_map, &skey);
		return 0;
	}

	now = bpf_ktime_get_ns();
	d2c = now - info->issue_ns;
	q2c = BPF_CORE_READ(req, start_time_ns);
	q2c = q2c ? now - q2c : d2c;
	entry->latency.sum_q2c += q2c;
	entry->latency.sum_d2c += d2c;
	if (q2c > entry->latency.max_q2c)
		entry->latency.max_q2c = q2c;
	if (d2c > entry->latency.max_d2c)
		entry->latency.max_d2c = d2c;
	entry->latency.cnt++;

	if (entry == &data) {
		data.blkcg_gq = info->blkg;
		data.pid      = info->pid;
		data.dev      = info->dev;
		data.inode    = info->inode;
		__builtin_memcpy(data.comm, info->comm, sizeof(data.comm));
		bpf_map_update_elem(&io_source_map, &io_key, &data,
				    COMPAT_BPF_ANY);
	}
	bpf_map_delete_elem(&start_info_map, &skey);
	return 0;
}

/* 5.11+: block_rq_issue(struct request *),
 * block_rq_complete(struct request *, blk_status_t, unsigned int). */
SEC("raw_tp")
int iotracing_block_rq_issue(struct bpf_raw_tracepoint_args *ctx)
{
	return io_rq_issue((struct request *)ctx->args[0]);
}

SEC("raw_tp")
int iotracing_block_rq_complete(struct bpf_raw_tracepoint_args *ctx)
{
	return io_rq_done((struct request *)ctx->args[0]);
}

/* Older kernels: rq_qos_issue(struct request_queue *, struct request *)
 * or __rq_qos_issue(struct rq_qos *, struct request *). */
SEC("kprobe")
int iotracing_rq_qos_issue(struct pt_regs *ctx)
{
	return io_rq_issue((struct request *)PT_REGS_PARM2(ctx));
}

SEC("kprobe")
int iotracing_rq_qos_done(struct pt_regs *ctx)
{
	return io_rq_done((struct request *)PT_REGS_PARM2(ctx));
}

static __always_inline void init_io_data(struct iotracing_io_data *entry,
					 struct dentry *dentry)
{
	u64 id = bpf_get_current_pid_tgid();

	entry->pid  = id >> 32;
	entry->tgid = (u32)id;
	bpf_get_current_comm(entry->comm, sizeof(entry->comm));
	for (int i = 0; i < IOTRACING_FILEPATH_DEPTH; i++) {
		if (!dentry)
			break;
		entry->filepath[i][0] = 0;
		bpf_probe_read_kernel_str(entry->filepath[i], IOTRACING_DNAME_LEN,
					  BPF_CORE_READ(dentry, d_name.name));
		if (entry->filepath[i][0] == 0)
			break;
		/* Truncated name: mark it with "...". */
		if (entry->filepath[i][IOTRACING_DNAME_LEN - 2] != 0) {
			entry->filepath[i][IOTRACING_DNAME_LEN - 2] = '.';
			entry->filepath[i][IOTRACING_DNAME_LEN - 3] = '.';
			entry->filepath[i][IOTRACING_DNAME_LEN - 4] = '.';
		}
		dentry = BPF_CORE_READ(dentry, d_parent);
	}
}

/* Find or start the entry of a file; NULL when filtered out. `data` is
 * the caller's zeroed scratch value. */
static __always_inline struct iotracing_io_data *
file_entry(struct file *file, struct iotracing_io_key *key,
	   struct iotracing_io_data *data)
{
	struct iotracing_io_data *entry;
	struct inode *inode = BPF_CORE_READ(file, f_inode);

	key->inode = BPF_CORE_READ(inode, i_ino);
	key->dev   = BPF_CORE_READ(inode, i_sb, s_dev);
	if (!should_process_device(key->dev))
		return NULL;

	entry = bpf_map_lookup_elem(&io_source_map, key);
	if (!entry)
		entry = data;
	if (entry->tgid == 0) {
		init_io_data(entry, BPF_CORE_READ(file, f_path.dentry));
		entry->dev   = key->dev;
		entry->inode = key->inode;
	}
	return entry;
}

static __always_inline int file_iter(struct pt_regs *ctx, int is_write)
{
	struct kiocb *iocb		= (struct kiocb *)PT_REGS_PARM1(ctx);
	struct iov_iter *iter		= (struct iov_iter *)PT_REGS_PARM2(ctx);
	struct iotracing_io_key key	= {};
	struct iotracing_io_data data	= {};
	struct iotracing_io_data *entry;
	u64 count;

	entry = file_entry(BPF_CORE_READ(iocb, ki_filp), &key, &data);
	if (!entry)
		return 0;

	count = BPF_CORE_READ(iter, count);
	if (is_write)
		entry->fs_write_bytes += count;
	else
		entry->fs_read_bytes += count;
	entry->flag = BPF_CORE_READ(iocb, ki_flags);
	if (entry == &data)
		bpf_map_update_elem(&io_source_map, &key, &data, COMPAT_BPF_ANY);
	return 0;
}

static __always_inline int fault_page(struct pt_regs *ctx, int is_write)
{
	struct vm_fault *vmf		= (struct vm_fault *)PT_REGS_PARM1(ctx);
	struct iotracing_io_key key	= {};
	struct iotracing_io_data data	= {};
	struct iotracing_io_data *entry;

	entry = file_entry(BPF_CORE_READ(vmf, vma, vm_file), &key, &data);
	if (!entry)
		return 0;

	if (is_write)
		entry->fs_write_bytes += PAGE_SIZE_BYTES;
	else
		entry->fs_read_bytes += PAGE_SIZE_BYTES;
	if (entry == &data)
		bpf_map_update_elem(&io_source_map, &key, &data, COMPAT_BPF_ANY);
	return 0;
}

/* <fs>_file_read_iter(struct kiocb *, struct iov_iter *) */
SEC("kprobe")
int iotracing_file_read_iter(struct pt_regs *ctx)
{
	return file_iter(ctx, 0);
}

/* <fs>_file_write_iter(struct kiocb *, struct iov_iter *) */
SEC("kprobe")
int iotracing_file_write_iter(struct pt_regs *ctx)
{
	return file_iter(ctx, 1);
}

/* <fs>_page_mkwrite(struct vm_fault *) */
SEC("kprobe")
int iotracing_page_mkwrite(struct pt_regs *ctx)
{
	return fault_page(ctx, 1);
}

SEC("kprobe/filemap_fault")
int iotracing_filemap_fault(struct pt_regs *ctx)
{
	return fault_page(ctx, 0);
}

static __always_inline int io_schedule_enter(struct pt_regs *ctx)
{
	struct iotracing_schedule_delay_event entry = {};
	u32 tid = (u32)bpf_get_current_pid_tgid();

	entry.ts = bpf_ktime_get_ns();
	bpf_get_current_comm(entry.comm, sizeof(entry.comm));
	entry.stack_size = bpf_get_stack(ctx, entry.stack, sizeof(entry.stack), 0);
	bpf_map_update_elem(&io_schedule_stack, &tid, &entry, COMPAT_BPF_ANY);
	return 0;
}

static __always_inline int io_schedule_exit(struct pt_regs *ctx)
{
	struct iotracing_schedule_delay_event *entry;
	u64 id	= bpf_get_current_pid_tgid();
	u32 tid = (u32)id;
	u64 now = bpf_ktime_get_ns();

	entry = bpf_map_lookup_elem(&io_schedule_stack, &tid);
	if (!entry)
		return 0;
	if (now - entry->ts > filter_event_timeout) {
		entry->pid  = id >> 32;
		entry->tid  = tid;
		entry->cpu  = bpf_get_smp_processor_id();
		entry->cost = now - entry->ts;
		bpf_perf_event_output(ctx, &iodelay_perf_events,
				      COMPAT_BPF_F_CURRENT_CPU, entry,
				      sizeof(*entry));
	}
	bpf_map_delete_elem(&io_schedule_stack, &tid);
	return 0;
}

SEC("kprobe/io_schedule")
int iotracing_io_schedule(struct pt_regs *ctx)
{
	return io_schedule_enter(ctx);
}

SEC("kprobe/io_schedule_timeout")
int iotracing_io_schedule_timeout(struct pt_regs *ctx)
{
	return io_schedule_enter(ctx);
}

SEC("kretprobe/io_schedule")
int iotracing_io_schedule_ret(struct pt_regs *ctx)
{
	return io_schedule_exit(ctx);
}

SEC("kretprobe/io_schedule_timeout")
int iotracing_io_schedule_timeout_ret(struct pt_regs *ctx)
{
	return io_schedule_exit(ctx);
}
