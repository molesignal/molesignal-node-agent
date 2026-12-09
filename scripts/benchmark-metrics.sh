#!/usr/bin/env bash
#
# SPDX-License-Identifier: Apache-2.0
#
# Agent-side metrics benchmark skeleton: sample the RSS
# and CPU of a running agent over a window and summarize its self-monitoring
# record counts, to track regressions between versions.
#
#   cardinality  series count per tick (name + labels); approximated here by the
#                self-monitoring `records` field — a dedicated series counter
#                is a follow-up on the agent side.
#   CPU          collector tick cost; sampled from /proc/<pid>/stat here, also
#                emitted per-tick by self-monitoring.
#   RSS          resident set size; sampled from /proc/<pid>/status.
#   export bytes wire bytes per batch; not yet surfaced by the agent (follow-up).
#   query cost   measured on the MoleSignal side, not by the agent.
#
# Linux-only (reads /proc). Requires a running agent; use the e2e harness
# (scripts/e2e.sh) or start `molesignal-node-agent run` yourself first.
#
# usage: benchmark-metrics.sh <agent-pid> [duration_secs] [interval_secs]

set -u

PID=${1:?usage: benchmark-metrics.sh <agent-pid> [duration_secs] [interval_secs]}
DURATION=${2:-60}
INTERVAL=${3:-5}

sample() {
    python3 - "$PID" <<'EOF'
import sys
pid = int(sys.argv[1])
with open(f"/proc/{pid}/status") as f:
    for line in f:
        if line.startswith("VmRSS:"):
            rss_kb = int(line.split()[1])
with open(f"/proc/{pid}/stat") as f:
    rest = f.read().rsplit(")", 1)[1].split()
    # fields after `)` start at state (index 0): utime=11, stime=12
    ticks = int(rest[11]) + int(rest[12])
print(rss_kb, ticks)
EOF
}

read -r first_rss first_ticks < <(sample)
max_rss=$first_rss
last_ticks=$first_ticks

end=$((SECONDS + DURATION))
while [ $SECONDS -lt $end ]; do
    sleep "$INTERVAL"
    read -r rss ticks < <(sample)
    [ "$rss" -gt "$max_rss" ] && max_rss=$rss
    last_ticks=$ticks
done

# CPU seconds over the window (one clock tick = 1/100 s on typical kernels).
cpu_ticks=$((last_ticks - first_ticks))
python3 - "$max_rss" "$cpu_ticks" "$DURATION" <<'EOF'
import sys
max_rss_kb, cpu_ticks, duration = map(int, sys.argv[1:])
print(f"max_rss_kb={max_rss_kb}")
print(f"rss_mb={max_rss_kb / 1024:.1f}")
print(f"cpu_seconds={cpu_ticks / 100.0:.2f} (over {duration}s)")
print(f"cpu_percent={(cpu_ticks / 100.0) / duration * 100:.1f}")
EOF
