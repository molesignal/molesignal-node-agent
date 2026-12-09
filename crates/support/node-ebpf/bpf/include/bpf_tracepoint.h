// SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause
//
// Copyright 2026 The MoleSignal Authors
//
// CO-RE compat flavors
// for trace-event structs the kernel BTF names differently across
// versions.

#ifndef __BPF_TRACEPOINT_H__
#define __BPF_TRACEPOINT_H__

/* tcp:trace_tcp_retransmit_skb hands over (skbaddr, skaddr) through a
 * struct the kernel does not export a stable name for; declared locally
 * (a trace_entry followed by the two pointers matches every version). */
struct trace_event_raw_tcp_event_sk_skb_compat {
	struct trace_entry ent;
	const void *skbaddr;
	const void *skaddr;
};

/*
 * hungtask: trace_event_raw_sched_process_hang::comm changed from a
 * fixed-size __array to a __data_loc string on 7.0+.
 */
struct trace_event_raw_sched_process_hang___7_0_compat {
	struct trace_entry ent;
	u32 __data_loc_comm;
	pid_t pid;
} __attribute__((preserve_access_index));

static __always_inline char *__data_loc_address(char *ctx, u32 __data_loc)
{
	return ((char *)ctx + (__data_loc & 0xffff));
}

#endif /* __BPF_TRACEPOINT_H__ */
