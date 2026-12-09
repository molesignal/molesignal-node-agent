// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2026 The MoleSignal Authors
//
// Prints the C compiler's view of the BPF ABI layout as flat JSON:
//
//   "oom_event.size": 72,
//   "oom_event.align": 8,
//   "oom_event.<field>": <offsetof>,
//
// `scripts/gen-abi-layout.sh` runs this and writes abi-layout.json, which
// build.rs turns into Rust consts that src/abi.rs asserts against at compile
// time. The C header is the single source of truth; this program is how the
// truth is measured.

#include <stddef.h>
#include <stdio.h>

/* Minimal typedefs mirroring vmlinux.h, so this host-target layout program
 * does not pull the 2MB kernel-type dump (with its BPF-only CO-RE
 * attributes and __ksym sections) into a build. The event structs only use
 * fixed-width integers, whose layout is identical on host and BPF targets.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef long long s64;
typedef int s32;
typedef unsigned int u32;
typedef unsigned long long u64;
#define COMPAT_TASK_COMM_LEN 16

#include "abi/cgroup_css_types.h"
#include "abi/dropwatch_types.h"
#include "abi/iolatency_types.h"
#include "abi/memory_free_types.h"
#include "abi/memory_reclaim_types.h"
#include "abi/iotracing_types.h"
#include "abi/perf_types.h"
#include "abi/offcpu_types.h"
#include "abi/memprof_types.h"
#include "abi/netdev_types.h"
#include "abi/net_rx_latency_types.h"
#include "abi/oom_types.h"
#include "abi/ras_types.h"
#include "abi/sched_types.h"
#include "abi/runqlat_types.h"
#include "abi/softirq_tracing_types.h"
#include "abi/tcp_retransmit_types.h"
#include "abi/softirq_types.h"

#define PRINT_OFFSET(prefix, type, field) \
	printf("\"%s.%s\": %zu,\n", prefix, #field, offsetof(type, field))

int main(void)
{
	printf("{\n");
	printf("\"oom_event.size\": %zu,\n", sizeof(struct oom_event));
	printf("\"oom_event.align\": %zu,\n", _Alignof(struct oom_event));
	PRINT_OFFSET("oom_event", struct oom_event, trigger_comm);
	PRINT_OFFSET("oom_event", struct oom_event, victim_comm);
	PRINT_OFFSET("oom_event", struct oom_event, trigger_pid);
	PRINT_OFFSET("oom_event", struct oom_event, victim_pid);
	PRINT_OFFSET("oom_event", struct oom_event, trigger_memcg_css);
	PRINT_OFFSET("oom_event", struct oom_event, victim_memcg_css);
	PRINT_OFFSET("oom_event", struct oom_event, mem_limit_pages);
	PRINT_OFFSET("oom_event", struct oom_event, mem_usage_pages);
	PRINT_OFFSET("oom_event", struct oom_event, occurrence_ns);

	printf("\"softirq_lat.size\": %zu,\n", sizeof(struct softirq_lat));
	printf("\"softirq_lat.align\": %zu,\n", _Alignof(struct softirq_lat));
	PRINT_OFFSET("softirq_lat", struct softirq_lat, enable);
	PRINT_OFFSET("softirq_lat", struct softirq_lat, timestamp);
	PRINT_OFFSET("softirq_lat", struct softirq_lat, total_latency);

	printf("\"runqlat_stat.size\": %zu,\n", sizeof(struct runqlat_stat));
	printf("\"runqlat_stat.align\": %zu,\n", _Alignof(struct runqlat_stat));
	PRINT_OFFSET("runqlat_stat", struct runqlat_stat, zones);

	printf("\"iolatency_disk.size\": %zu,\n", sizeof(struct iolatency_disk));
	printf("\"iolatency_disk.align\": %zu,\n", _Alignof(struct iolatency_disk));
	PRINT_OFFSET("iolatency_disk", struct iolatency_disk, major);
	PRINT_OFFSET("iolatency_disk", struct iolatency_disk, minor);
	PRINT_OFFSET("iolatency_disk", struct iolatency_disk, q2c_zone);
	printf("\"iolatency_disk.d2c_zone\": %zu,\n",
	       offsetof(struct iolatency_disk, d2c_zone));

	printf("\"iolatency_cg_key.size\": %zu,\n", sizeof(struct iolatency_cg_key));
	printf("\"iolatency_cg_key.align\": %zu,\n", _Alignof(struct iolatency_cg_key));
	PRINT_OFFSET("iolatency_cg_key", struct iolatency_cg_key, blkcg);
	PRINT_OFFSET("iolatency_cg_key", struct iolatency_cg_key, major);
	PRINT_OFFSET("iolatency_cg_key", struct iolatency_cg_key, minor);

	printf("\"mm_free_compact_entry.size\": %zu,\n",
	       sizeof(struct mm_free_compact_entry));
	printf("\"mm_free_compact_entry.align\": %zu,\n",
	       _Alignof(struct mm_free_compact_entry));
	PRINT_OFFSET("mm_free_compact_entry", struct mm_free_compact_entry,
		     compaction_stat);
	PRINT_OFFSET("mm_free_compact_entry", struct mm_free_compact_entry,
		     allocstall_stat);

	printf("\"netdev_txqueue_timeout_event.size\": %zu,\n",
	       sizeof(struct netdev_txqueue_timeout_event));
	printf("\"netdev_txqueue_timeout_event.align\": %zu,\n",
	       _Alignof(struct netdev_txqueue_timeout_event));
	PRINT_OFFSET("netdev_txqueue_timeout_event",
		     struct netdev_txqueue_timeout_event, queue_index);
	PRINT_OFFSET("netdev_txqueue_timeout_event",
		     struct netdev_txqueue_timeout_event, name);
	PRINT_OFFSET("netdev_txqueue_timeout_event",
		     struct netdev_txqueue_timeout_event, driver);
	PRINT_OFFSET("netdev_txqueue_timeout_event",
		     struct netdev_txqueue_timeout_event, ktime_ns);

	printf("\"netdev_bonding_lacp_event.size\": %zu,\n",
	       sizeof(struct netdev_bonding_lacp_event));
	printf("\"netdev_bonding_lacp_event.align\": %zu,\n",
	       _Alignof(struct netdev_bonding_lacp_event));
	PRINT_OFFSET("netdev_bonding_lacp_event",
		     struct netdev_bonding_lacp_event, ktime_ns);

	printf("\"hungtask_event.size\": %zu,\n", sizeof(struct hungtask_event));
	printf("\"hungtask_event.align\": %zu,\n", _Alignof(struct hungtask_event));
	PRINT_OFFSET("hungtask_event", struct hungtask_event, pid);
	PRINT_OFFSET("hungtask_event", struct hungtask_event, comm);
	PRINT_OFFSET("hungtask_event", struct hungtask_event, ktime_ns);
	PRINT_OFFSET("hungtask_event", struct hungtask_event, timeout_secs);

	printf("\"softlockup_event.size\": %zu,\n",
	       sizeof(struct softlockup_event));
	printf("\"softlockup_event.align\": %zu,\n",
	       _Alignof(struct softlockup_event));
	PRINT_OFFSET("softlockup_event", struct softlockup_event, cpu);
	PRINT_OFFSET("softlockup_event", struct softlockup_event, pid);
	PRINT_OFFSET("softlockup_event", struct softlockup_event, comm);
	PRINT_OFFSET("softlockup_event", struct softlockup_event, ktime_ns);

	printf("\"ras_event.size\": %zu,\n", sizeof(struct ras_event));
	printf("\"ras_event.align\": %zu,\n", _Alignof(struct ras_event));
	PRINT_OFFSET("ras_event", struct ras_event, type);
	PRINT_OFFSET("ras_event", struct ras_event, pad0);
	PRINT_OFFSET("ras_event", struct ras_event, timestamp);
	PRINT_OFFSET("ras_event", struct ras_event, info);

	printf("\"softirq_tracing_event.size\": %zu,\n",
	       sizeof(struct softirq_tracing_event));
	printf("\"softirq_tracing_event.align\": %zu,\n",
	       _Alignof(struct softirq_tracing_event));
	PRINT_OFFSET("softirq_tracing_event", struct softirq_tracing_event,
		     stack);
	PRINT_OFFSET("softirq_tracing_event", struct softirq_tracing_event,
		     stack_size);
	PRINT_OFFSET("softirq_tracing_event", struct softirq_tracing_event, now);
	PRINT_OFFSET("softirq_tracing_event", struct softirq_tracing_event,
		     stall_time);
	PRINT_OFFSET("softirq_tracing_event", struct softirq_tracing_event, comm);
	PRINT_OFFSET("softirq_tracing_event", struct softirq_tracing_event, pid);
	PRINT_OFFSET("softirq_tracing_event", struct softirq_tracing_event, cpu);

	printf("\"dropwatch_packet_meta.size\": %zu,\n",
	       sizeof(struct dropwatch_packet_meta));
	printf("\"dropwatch_packet_meta.align\": %zu,\n",
	       _Alignof(struct dropwatch_packet_meta));
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     ktime_ns);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     tgid_pid);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     netns_cookie);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     skb_addr);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     drop_location);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     memcg_css_addr);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     ifindex);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     dev_flags);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     queue_mapping);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     drop_reason);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     netns_inum);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     drop_source);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     dev_name);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     comm);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     trap_name);
	PRINT_OFFSET("dropwatch_packet_meta", struct dropwatch_packet_meta,
		     trap_group_name);

	printf("\"dropwatch_packet_raw.size\": %zu,\n",
	       sizeof(struct dropwatch_packet_raw));
	printf("\"dropwatch_packet_raw.align\": %zu,\n",
	       _Alignof(struct dropwatch_packet_raw));
	PRINT_OFFSET("dropwatch_packet_raw", struct dropwatch_packet_raw,
		     eth_proto);
	PRINT_OFFSET("dropwatch_packet_raw", struct dropwatch_packet_raw,
		     raw_len);
	PRINT_OFFSET("dropwatch_packet_raw", struct dropwatch_packet_raw,
		     has_eth_hdr);
	PRINT_OFFSET("dropwatch_packet_raw", struct dropwatch_packet_raw, pad);
	PRINT_OFFSET("dropwatch_packet_raw", struct dropwatch_packet_raw,
		     pkt_len);
	PRINT_OFFSET("dropwatch_packet_raw", struct dropwatch_packet_raw,
		     sk_state);
	PRINT_OFFSET("dropwatch_packet_raw", struct dropwatch_packet_raw, raw);

	printf("\"dropwatch_packet_event.size\": %zu,\n",
	       sizeof(struct dropwatch_packet_event));
	printf("\"dropwatch_packet_event.align\": %zu,\n",
	       _Alignof(struct dropwatch_packet_event));
	PRINT_OFFSET("dropwatch_packet_event", struct dropwatch_packet_event,
		     meta);
	PRINT_OFFSET("dropwatch_packet_event", struct dropwatch_packet_event,
		     pkt_hdr);
	PRINT_OFFSET("dropwatch_packet_event", struct dropwatch_packet_event,
		     stack_size);
	printf("\"dropwatch_packet_event.stack\": %zu,\n",
	       offsetof(struct dropwatch_packet_event, stack));

	printf("\"tcp_retransmit_event.size\": %zu,\n",
	       sizeof(struct tcp_retransmit_event));
	printf("\"tcp_retransmit_event.align\": %zu,\n",
	       _Alignof(struct tcp_retransmit_event));
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     ktime_ns);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     tgid_pid);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     memcg_css_addr);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     skb_addr);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     netns_cookie);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     netns_inum);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event, state);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     reord_seen);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     dsack_dups);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     tcp_seq);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     tcp_ack);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     tcp_end_seq);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event, sport);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event, dport);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event, family);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     ca_state);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     icsk_retransmits);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     event_type);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     icsk_pending);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event,
		     tcp_flags);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event, saddr);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event, daddr);
	PRINT_OFFSET("tcp_retransmit_event", struct tcp_retransmit_event, comm);
	/* Last field: no trailing comma, keeps the output valid JSON. */
	printf("\"tcp_retransmit_event._pad\": %zu,\n",
	       offsetof(struct tcp_retransmit_event, _pad));

	printf("\"net_rx_latency_event.size\": %zu,\n",
	       sizeof(struct net_rx_latency_event));
	printf("\"net_rx_latency_event.align\": %zu,\n",
	       _Alignof(struct net_rx_latency_event));
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event, comm);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event, latency);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event, tgid_pid);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event, pkt_len);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     tcp_sport);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     tcp_dport);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     tcp_saddr);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     tcp_daddr);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event, tcp_seq);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     tcp_ack_seq);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     tcp_state);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     lat_stage);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event, pad);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     netdev_name);
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     netns_inum);
	printf("\"net_rx_latency_event.netns_cookie\": %zu,\n",
	       offsetof(struct net_rx_latency_event, netns_cookie));
	PRINT_OFFSET("net_rx_latency_event", struct net_rx_latency_event,
		     ktime_ns);

	printf("\"cgroup_css_event.size\": %zu,\n",
	       sizeof(struct cgroup_css_event));
	printf("\"cgroup_css_event.align\": %zu,\n",
	       _Alignof(struct cgroup_css_event));
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, cgroup);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, css_cpu);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, css_cpuacct);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, css_io);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, css_memory);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, cgroup_root);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, cgroup_level);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, ops_type);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, _pad);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, knode_name);
	PRINT_OFFSET("cgroup_css_event", struct cgroup_css_event, ktime_ns);

	printf("\"offcpu_key.size\": %zu,\n", sizeof(struct offcpu_key));
	printf("\"offcpu_key.align\": %zu,\n", _Alignof(struct offcpu_key));
	PRINT_OFFSET("offcpu_key", struct offcpu_key, pid);
	PRINT_OFFSET("offcpu_key", struct offcpu_key, kind);
	PRINT_OFFSET("offcpu_key", struct offcpu_key, user_stack_id);
	PRINT_OFFSET("offcpu_key", struct offcpu_key, kernel_stack_id);
	PRINT_OFFSET("offcpu_key", struct offcpu_key, comm);
	printf("\"offcpu_value.size\": %zu,\n", sizeof(struct offcpu_value));
	PRINT_OFFSET("offcpu_value", struct offcpu_value, total_ns);
	PRINT_OFFSET("offcpu_value", struct offcpu_value, count);

	printf("\"memprof_key.size\": %zu,\n", sizeof(struct memprof_key));
	printf("\"memprof_key.align\": %zu,\n", _Alignof(struct memprof_key));
	PRINT_OFFSET("memprof_key", struct memprof_key, pid);
	PRINT_OFFSET("memprof_key", struct memprof_key, user_stack_id);
	PRINT_OFFSET("memprof_key", struct memprof_key, kernel_stack_id);
	PRINT_OFFSET("memprof_key", struct memprof_key, comm);
	printf("\"memprof_value.size\": %zu,\n", sizeof(struct memprof_value));
	PRINT_OFFSET("memprof_value", struct memprof_value, amount);
	PRINT_OFFSET("memprof_value", struct memprof_value, events);

	printf("\"perf_stack_key.size\": %zu,\n", sizeof(struct perf_stack_key));
	printf("\"perf_stack_key.align\": %zu,\n", _Alignof(struct perf_stack_key));
	PRINT_OFFSET("perf_stack_key", struct perf_stack_key, ustack);
	PRINT_OFFSET("perf_stack_key", struct perf_stack_key, kstack);
	PRINT_OFFSET("perf_stack_key", struct perf_stack_key, ustack_size);
	PRINT_OFFSET("perf_stack_key", struct perf_stack_key, kstack_size);
	PRINT_OFFSET("perf_stack_key", struct perf_stack_key, pid);
	PRINT_OFFSET("perf_stack_key", struct perf_stack_key, comm);
	PRINT_OFFSET("perf_stack_key", struct perf_stack_key, _pad);

	printf("\"iotracing_schedule_delay_event.size\": %zu,\n",
	       sizeof(struct iotracing_schedule_delay_event));
	printf("\"iotracing_schedule_delay_event.align\": %zu,\n",
	       _Alignof(struct iotracing_schedule_delay_event));
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, stack);
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, ts);
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, cost);
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, stack_size);
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, pid);
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, tid);
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, cpu);
	PRINT_OFFSET("iotracing_schedule_delay_event",
		     struct iotracing_schedule_delay_event, comm);

	printf("\"iotracing_io_data.size\": %zu,\n",
	       sizeof(struct iotracing_io_data));
	printf("\"iotracing_io_data.align\": %zu,\n",
	       _Alignof(struct iotracing_io_data));
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, tgid);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, pid);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, dev);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, flag);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data,
		     fs_write_bytes);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data,
		     fs_read_bytes);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data,
		     block_write_bytes);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data,
		     block_read_bytes);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, inode);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, blkcg_gq);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, latency);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, comm);
	PRINT_OFFSET("iotracing_io_data", struct iotracing_io_data, filepath);

	printf("\"iotracing_latency.size\": %zu,\n",
	       sizeof(struct iotracing_latency));
	PRINT_OFFSET("iotracing_latency", struct iotracing_latency, cnt);
	PRINT_OFFSET("iotracing_latency", struct iotracing_latency, max_d2c);
	PRINT_OFFSET("iotracing_latency", struct iotracing_latency, sum_d2c);
	PRINT_OFFSET("iotracing_latency", struct iotracing_latency, max_q2c);
	PRINT_OFFSET("iotracing_latency", struct iotracing_latency, sum_q2c);

	printf("\"memory_reclaim_event.size\": %zu,\n",
	       sizeof(struct memory_reclaim_event));
	printf("\"memory_reclaim_event.align\": %zu,\n",
	       _Alignof(struct memory_reclaim_event));
	PRINT_OFFSET("memory_reclaim_event", struct memory_reclaim_event, comm);
	PRINT_OFFSET("memory_reclaim_event", struct memory_reclaim_event,
		     delta_time);
	PRINT_OFFSET("memory_reclaim_event", struct memory_reclaim_event, css);
	PRINT_OFFSET("memory_reclaim_event", struct memory_reclaim_event, pid);
	PRINT_OFFSET("memory_reclaim_event", struct memory_reclaim_event,
		     ktime_ns);

	printf("\"memory_reclaim_stat.size\": %zu,\n",
	       sizeof(struct memory_reclaim_stat));
	printf("\"memory_reclaim_stat.align\": %zu,\n",
	       _Alignof(struct memory_reclaim_stat));
	/* Last field: no trailing comma, keeps the output valid JSON. */
	printf("\"memory_reclaim_stat.directstall_count\": %zu\n",
	       offsetof(struct memory_reclaim_stat, directstall_count));
	printf("}\n");
	return 0;
}
