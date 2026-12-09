// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// Copyright 2026 The HuaTuo Authors
//
// Attach feasibility probes for the four representative probe categories the
// collectors need:
//
//   kprobe                  -> oom (bpf/oom.bpf.c)
//   tracepoint/sched/*      -> runqlat
//   tracepoint/skb/*        -> dropwatch
//   perf_event software     -> native on-CPU profile
//
// Each section is deliberately minimal: it only proves that the kernel
// accepts the attach. The real collectors attach the same categories and
// read event data; load/attach diagnostics live in the Rust loader.

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

char __license[] SEC("license") = "Dual MIT/GPL";

SEC("kprobe/oom_kill_process")
int probe_kprobe(void *ctx)
{
	return 0;
}

SEC("tracepoint/sched/sched_wakeup_new")
int probe_tp_sched_wakeup_new(void *ctx)
{
	return 0;
}

SEC("tracepoint/skb/kfree_skb")
int probe_tp_kfree_skb(void *ctx)
{
	return 0;
}

// libbpf 1.7 only recognizes the bare "perf_event" section name; the event
// type/config comes from perf_event_attr at attach time (attach_perf_event).
SEC("perf_event")
int probe_perf_cpu_clock(void *ctx)
{
	return 0;
}
