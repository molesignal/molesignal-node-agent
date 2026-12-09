// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The MoleSignal Authors
//
// Deliver RAS hardware-error tracepoints
// (MCE, EDAC mc_event, ACPI non-standard, PCIe AER, MCE threshold, ARM
// GHES) to user space as a tagged `struct ras_event` carrying the raw
// tracepoint payload; all per-type decoding happens in userspace.
//
// The per-CPU scratch map keeps the 528-byte event off the BPF stack, and
// event_init zeroes the whole slot so fields not set by a given probe
// never carry stale values from a previous invocation on the same CPU.

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

#include "bpf_common.h"
#include "abi/ras_types.h"

/* Compile-time ABI lock (mirrors abi-layout.json). */
_Static_assert(sizeof(struct ras_event) == 528, "ras_event must be 528 bytes");

/* Union tag values — must stay in sync with the userspace decoder. */
#define HW_ERR_MCE	    0
#define HW_ERR_EDAC	    1
#define HW_ERR_NON_STANDARD 2
#define HW_ERR_AER_EVENT    3
#define HW_ERR_THR	    4
#define HW_ERR_ARM_GHES	    5

char __license[] SEC("license") = "Dual MIT/GPL";

/* Per-CPU scratch buffer for building events without consuming stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct ras_event));
	__uint(max_entries, 1);
} event_data_map SEC(".maps");

/* Perf-event array for delivering RAS events to userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(int));
	__uint(value_size, sizeof(u32));
} ras_event_map SEC(".maps");

static __always_inline void event_init(struct ras_event *event, u32 type)
{
	__builtin_memset(event, 0, sizeof(*event));
	event->timestamp = bpf_ktime_get_ns();
	event->type = type;
}

/*
 * event_size - byte size of a tracepoint's dynamic payload.
 *
 * A __data_loc field encodes the absolute byte offset of the dynamic data
 * in the low 16 bits and its length in the high 16 bits; the total span
 * (offset + length) is the number of bytes to read from the tracepoint
 * context, clamped to the 512-byte info area.
 */
static __always_inline u32 event_size(u32 data_loc)
{
	u32 size = (data_loc & 0xffff) + ((data_loc >> 16) & 0xffff);
	return size > RAS_EVENT_INFO_SIZE ? RAS_EVENT_INFO_SIZE : size;
}

#ifdef __TARGET_ARCH_x86

SEC("tracepoint/mce/mce_record")
int probe_mce_record(struct trace_event_raw_mce_record *ctx)
{
	int key = 0;
	struct ras_event *event = bpf_map_lookup_elem(&event_data_map, &key);

	if (!event)
		return 0;

	event_init(event, HW_ERR_MCE);
	bpf_probe_read(event->info, sizeof(struct trace_event_raw_mce_record),
		       ctx);

	bpf_perf_event_output(ctx, &ras_event_map, COMPAT_BPF_F_CURRENT_CPU,
			      event, sizeof(struct ras_event));
	return 0;
}

/*
 * thr_apic_ctx mirrors DECLARE_EVENT_CLASS(vector_apic): trace_entry (8
 * bytes) + int vector. Defined locally because vmlinux.h does not include
 * the shared trace_event_raw_vector_apic class struct.
 */
struct thr_apic_ctx {
	struct trace_entry ent;
	int vector;
};

SEC("tracepoint/irq_vectors/threshold_apic_entry")
int probe_thr_apic(struct thr_apic_ctx *ctx)
{
	int key = 0;
	struct ras_event *event = bpf_map_lookup_elem(&event_data_map, &key);

	if (!event)
		return 0;

	event_init(event, HW_ERR_THR);

	struct ras_thr_info thr = {
		.vector = (u32)ctx->vector,
		.cpu = bpf_get_smp_processor_id(),
	};
	bpf_probe_read(event->info, sizeof(thr), &thr);

	bpf_perf_event_output(ctx, &ras_event_map, COMPAT_BPF_F_CURRENT_CPU,
			      event, sizeof(struct ras_event));
	return 0;
}

#endif /* __TARGET_ARCH_x86 */

#ifdef __TARGET_ARCH_arm64

SEC("tracepoint/ras/arm_event")
int probe_arm_event(struct trace_event_raw_arm_event *ctx)
{
	int key = 0;
	struct ras_event *event = bpf_map_lookup_elem(&event_data_map, &key);

	if (!event)
		return 0;

	event_init(event, HW_ERR_ARM_GHES);

	/*
	 * arm_event does not carry GHES severity; the GHES driver drops it
	 * before calling trace_arm_event(). Userspace reports unknown.
	 */
	bpf_probe_read(event->info, sizeof(struct trace_event_raw_arm_event),
		       ctx);

	bpf_perf_event_output(ctx, &ras_event_map, COMPAT_BPF_F_CURRENT_CPU,
			      event, sizeof(struct ras_event));
	return 0;
}

#endif /* __TARGET_ARCH_arm64 */

SEC("tracepoint/ras/mc_event")
int probe_ras_mc_event(struct trace_event_raw_mc_event *ctx)
{
	int key = 0;
	struct ras_event *event = bpf_map_lookup_elem(&event_data_map, &key);

	if (!event)
		return 0;

	event_init(event, HW_ERR_EDAC);
	bpf_probe_read(event->info, event_size(ctx->__data_loc_driver_detail),
		       ctx);

	bpf_perf_event_output(ctx, &ras_event_map, COMPAT_BPF_F_CURRENT_CPU,
			      event, sizeof(struct ras_event));
	return 0;
}

SEC("tracepoint/ras/non_standard_event")
int probe_ras_non_standard(struct trace_event_raw_non_standard_event *ctx)
{
	int key = 0;
	struct ras_event *event = bpf_map_lookup_elem(&event_data_map, &key);

	if (!event)
		return 0;

	event_init(event, HW_ERR_NON_STANDARD);
	/* Severity is embedded in the payload; userspace derives the type. */
	bpf_probe_read(event->info, event_size(ctx->__data_loc_buf), ctx);

	bpf_perf_event_output(ctx, &ras_event_map, COMPAT_BPF_F_CURRENT_CPU,
			      event, sizeof(struct ras_event));
	return 0;
}

SEC("tracepoint/ras/aer_event")
int probe_ras_aer_event(struct trace_event_raw_aer_event *ctx)
{
	int key = 0;
	struct ras_event *event = bpf_map_lookup_elem(&event_data_map, &key);

	if (!event)
		return 0;

	event_init(event, HW_ERR_AER_EVENT);
	/* AER severity is embedded in the payload; userspace derives it. */
	bpf_probe_read(event->info, event_size(ctx->__data_loc_dev_name), ctx);

	bpf_perf_event_output(ctx, &ras_event_map, COMPAT_BPF_F_CURRENT_CPU,
			      event, sizeof(struct ras_event));
	return 0;
}
