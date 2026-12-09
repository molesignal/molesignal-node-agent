#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Soak test orchestrator: run the agent for hours against
# the fake intake while injecting, every cycle,
#   1/6  server rate limiting (429 window)
#   2/6  network outage (intake stopped: connection refused)
#   3/6  config reload: live bearer-token rotation (old+new accepted for a
#        grace window, then only the new one)
#   4/6  agent restart (SIGTERM, bounded drain, start again)
#   5/6  agent restart with a changed config (collector deny list toggled)
# (restarts only every --restart-every cycles, default 6, so each agent
# process lives for hours and leaks stay visible) and sampling the agent
# (RSS, CPU, FDs, threads, WAL backlog, readiness).
#
#   soak.py run --agent BIN --out DIR [--hours 24] [--cycle-minutes 60]
#               [--restart-every 6]
#   soak.py report DIR            # summary + PASS/FAIL (also run at the end)
#
# Linux-only (reads /proc). Token values never reach any log or report.

import argparse
import json
import os
import secrets
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SHUTDOWN_TIMEOUT_S = 10
TOKEN_GRACE_S = 130  # > 2 token re-read periods (4 ticks x 15 s)
DENY_VARIANTS = ["", "netstat,sockstat"]
TICK_S = 15  # agent collection interval: one host-metrics batch per tick


def batch_created(batch_id):
    """Creation time (s) of a UUIDv7 batch id, or None."""
    try:
        return int(batch_id.replace("-", "")[:12], 16) / 1000
    except (AttributeError, ValueError):
        return None


class Soak:
    def __init__(self, args):
        self.args = args
        self.out = os.path.abspath(args.out)
        os.makedirs(os.path.join(self.out, "state"), exist_ok=True)
        self.events = open(os.path.join(self.out, "events.jsonl"), "a", buffering=1)
        self.token_path = os.path.join(self.out, "agent.token")
        self.control_path = os.path.join(self.out, "control.json")
        self.tokens = [self.new_token()]
        self.mode = "ok"
        self.deny = 0
        self.agent = None
        self.intake = None
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.planned_exit = False

    @staticmethod
    def new_token():
        return "mspat-soak-" + secrets.token_hex(12)

    def event(self, kind, **fields):
        self.events.write(json.dumps({"ts": time.time(), "event": kind, **fields}) + "\n")

    def write_atomic(self, path, content, mode=0o600):
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)

    def write_control(self):
        self.write_atomic(self.control_path, json.dumps({"mode": self.mode, "tokens": self.tokens}))

    # --- processes ---
    def start_intake(self):
        self.write_control()
        self.intake = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "fake_intake.py"), str(self.args.port),
             self.control_path, os.path.join(self.out, "requests.jsonl")]
            + ([self.args.dump_health] if self.args.dump_health else []),
            stdout=subprocess.DEVNULL, stderr=open(os.path.join(self.out, "intake.err"), "a"))
        time.sleep(0.5)

    def stop_intake(self):
        if self.intake:
            self.intake.terminate()
            self.intake.wait(10)
            self.intake = None

    def start_agent(self):
        env = dict(os.environ,
                   MS_ENDPOINT=f"http://127.0.0.1:{self.args.port}",
                   MS_TOKEN_PATH=self.token_path,
                   MS_STATE_DIR=os.path.join(self.out, "state"),
                   MS_HEALTH_ADDR=f"127.0.0.1:{self.args.health_port}",
                   MS_SHUTDOWN_TIMEOUT_MS=str(SHUTDOWN_TIMEOUT_S * 1000),
                   MS_COLLECTORS_DENY=DENY_VARIANTS[self.deny])
        log = open(os.path.join(self.out, "agent.log"), "a")
        with self.lock:
            self.agent = subprocess.Popen([self.args.agent, "run"], env=env, stdout=log, stderr=log)
        self.event("agent_start", pid=self.agent.pid, deny=DENY_VARIANTS[self.deny])

    def restart_agent(self, reason):
        with self.lock:
            self.planned_exit = True
            agent = self.agent
        started = time.time()
        agent.send_signal(signal.SIGTERM)
        try:
            code = agent.wait(SHUTDOWN_TIMEOUT_S + 5)
            self.event("agent_stop", reason=reason, exit=code, seconds=round(time.time() - started, 2))
        except subprocess.TimeoutExpired:
            agent.kill()
            agent.wait()
            self.event("restart_timeout", reason=reason)
        with self.lock:
            self.planned_exit = False
        self.start_agent()

    def watchdog(self):
        """Restart an agent that died unplanned (recorded as a crash), with
        exponential backoff so a crash loop cannot spin."""
        backoff = 2
        while not self.stop.wait(backoff):
            with self.lock:
                agent, planned = self.agent, self.planned_exit
            if agent and not planned and agent.poll() is not None:
                self.event("agent_crash", exit=agent.returncode)
                backoff = min(backoff * 2, 300)
                self.start_agent()
            elif agent and agent.poll() is None:
                backoff = 2

    def shutdown(self):
        """Stop the agent and the intake (also on SIGTERM/SIGINT)."""
        self.stop.set()
        with self.lock:
            self.planned_exit = True
            agent = self.agent
        if agent and agent.poll() is None:
            agent.send_signal(signal.SIGTERM)
            try:
                agent.wait(SHUTDOWN_TIMEOUT_S + 5)
            except subprocess.TimeoutExpired:
                agent.kill()
        self.stop_intake()

    def preflight(self):
        for port in (self.args.port, self.args.health_port):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    sys.exit(f"port {port} is already in use: a previous run is still alive?")

    # --- sampling ---
    def wal_backlog(self):
        spool = os.path.join(self.out, "state", "spool")
        try:
            size = os.path.getsize(os.path.join(spool, "wal.log"))
        except OSError:
            return 0, 0
        try:
            with open(os.path.join(spool, "wal.cursor")) as f:
                acked = int(f.read().strip() or 0)
        except (OSError, ValueError):
            acked = 0
        return size, max(size - acked, 0)

    def sample(self, writer):
        with self.lock:
            pid = self.agent.pid if self.agent else None
        row = {"ts": round(time.time(), 1), "pid": pid}
        try:
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith(("VmRSS:", "Threads:")):
                        key, value = line.split(":")
                        row[key.lower()] = int(value.split()[0])
            with open(f"/proc/{pid}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
                row["cpu_ticks"] = int(fields[11]) + int(fields[12])
            row["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
        except (OSError, TypeError, ValueError):
            row["alive"] = False
        row["wal_size"], row["wal_pending"] = self.wal_backlog()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.args.health_port}/readyz", timeout=2) as r:
                row["ready"] = r.status == 200
        except Exception:
            row["ready"] = False
        writer.write(json.dumps(row) + "\n")

    def sampler(self):
        with open(os.path.join(self.out, "samples.jsonl"), "a", buffering=1) as writer:
            while not self.stop.wait(self.args.sample_seconds):
                self.sample(writer)

    # --- chaos schedule ---
    def sleep_until(self, deadline):
        while not self.stop.is_set() and time.time() < deadline:
            time.sleep(min(1.0, max(deadline - time.time(), 0)))

    def cycle(self, index, start, length):
        at = lambda frac: start + frac * length
        window = max(length / 12, 30)

        self.sleep_until(at(1 / 6))
        self.mode = "ratelimit"
        self.write_control()
        self.event("ratelimit_start", cycle=index)
        self.sleep_until(at(1 / 6) + window)
        self.mode = "ok"
        self.write_control()
        self.event("ratelimit_end", cycle=index)

        self.sleep_until(at(2 / 6))
        self.stop_intake()
        self.event("outage_start", cycle=index)
        self.sleep_until(at(2 / 6) + window)
        self.start_intake()
        self.event("outage_end", cycle=index)

        self.sleep_until(at(3 / 6))
        new = self.new_token()
        self.tokens = [self.tokens[-1], new]
        self.write_control()
        self.write_atomic(self.token_path, new + "\n")
        self.event("rotation_start", cycle=index)
        self.sleep_until(at(3 / 6) + TOKEN_GRACE_S)
        self.tokens = [new]
        self.write_control()
        self.event("rotation_end", cycle=index)

        if (index + 1) % self.args.restart_every == 0:
            self.sleep_until(at(4 / 6))
            self.restart_agent("restart")

            self.sleep_until(at(5 / 6))
            self.deny = 1 - self.deny
            self.restart_agent("config_change")

        self.sleep_until(start + length)

    def run(self):
        self.preflight()
        # Control handle for operators: `kill -TERM $(cat DIR/soak.pid)`.
        with open(os.path.join(self.out, "soak.pid"), "w") as f:
            f.write(f"{os.getpid()}\n")

        def on_signal(signum, _frame):
            self.event("soak_aborted", signal=signum)
            self.shutdown()
            sys.exit(128 + signum)

        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGINT, on_signal)
        self.write_atomic(self.token_path, self.tokens[0] + "\n")
        self.start_intake()
        self.start_agent()
        threads = [threading.Thread(target=t, daemon=True) for t in (self.sampler, self.watchdog)]
        for t in threads:
            t.start()
        length = self.args.cycle_minutes * 60
        end = time.time() + self.args.hours * 3600
        self.event("soak_start", hours=self.args.hours, cycle_seconds=length)
        index = 0
        while time.time() + length <= end + 1:
            self.cycle(index, time.time(), length)
            self.event("cycle_end", cycle=index)
            index += 1
        # Final settle: let the WAL drain under normal conditions.
        self.sleep_until(time.time() + 120)
        self.shutdown()
        self.event("soak_end", cycles=index)
        report(self.out)


def load(path):
    try:
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]
    except OSError:
        return []


def slope_per_hour(points):
    """Least-squares slope of (ts, value) in value units per hour."""
    if len(points) < 2:
        return 0.0
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    return 0.0 if den == 0 else sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den * 3600


def report(out):
    events = load(os.path.join(out, "events.jsonl"))
    samples = [s for s in load(os.path.join(out, "samples.jsonl")) if "vmrss" in s]
    requests = load(os.path.join(out, "requests.jsonl"))
    with open(os.path.join(out, "agent.log"), errors="replace") as f:
        log = f.read()

    kinds = lambda k: [e for e in events if e["event"] == k]
    status = {}
    for r in requests:
        status[str(r["status"])] = status.get(str(r["status"]), 0) + 1
    delivered = {}
    metric_batches = set()
    for r in requests:
        if r["status"] == 200 and r["batch"]:
            delivered[r["batch"]] = delivered.get(r["batch"], 0) + 1
            if r.get("stream") == "host-metrics":
                metric_batches.add(r["batch"])
    health = {}
    for r in requests:
        if r["status"] == 200:
            for h in r.get("health", []):
                health[h] = health.get(h, 0) + 1

    # WAL drain after each disruption window.
    drains = []
    for end in kinds("ratelimit_end") + kinds("outage_end"):
        after = [s for s in samples if s["ts"] >= end["ts"]]
        drained = next((s for s in after if s["wal_pending"] == 0), None)
        drains.append(None if drained is None else round(drained["ts"] - end["ts"], 1))

    # Batches created during each window must still be delivered (replayed
    # from the WAL afterwards): a backlog dropped instead of replayed also
    # empties the WAL, so the drain check alone cannot see it. The metrics
    # stream carries at least one batch per tick.
    created = sorted(t for b in delivered
                     if (t := batch_created(b)) is not None and b in metric_batches)
    windows = []
    for kind in ("ratelimit", "outage"):
        ends = {e["cycle"]: e["ts"] for e in kinds(kind + "_end")}
        for start in kinds(kind + "_start"):
            end = ends.get(start["cycle"])
            if end is None:
                continue
            got = sum(1 for t in created if start["ts"] <= t < end)
            windows.append({"window": kind, "cycle": start["cycle"], "delivered": got,
                            "expected_min": max(int((end - start["ts"]) / TICK_S) - 1, 0)})
    short = [w for w in windows if w["delivered"] < w["expected_min"]]

    # Resources per agent process, steady state only (startup excluded:
    # restarts reset RSS/FDs, which is not growth).
    warmup, hour = 600, 3600
    rss = [(s["ts"], s["vmrss"] / 1024) for s in samples]
    by_pid = {}
    for s in samples:
        by_pid.setdefault(s["pid"], []).append(s)
    steady = {pid: [s for s in runs if s["ts"] >= runs[0]["ts"] + warmup] for pid, runs in by_pid.items()}
    processes = []
    for pid, runs in steady.items():
        if not runs:
            continue
        life = runs[-1]["ts"] - runs[0]["ts"]
        processes.append({
            "pid": pid,
            "steady_hours": round(life / 3600, 2),
            "rss_mb_start": round(runs[0]["vmrss"] / 1024, 1),
            "rss_mb_end": round(runs[-1]["vmrss"] / 1024, 1),
            "rss_slope_mb_per_hour": round(slope_per_hour([(s["ts"], s["vmrss"] / 1024) for s in runs]), 2),
            "fds_min": min(s["fds"] for s in runs),
            "fds_max": max(s["fds"] for s in runs),
        })
    # The RSS slope is judged only on processes with >= 1 h of steady
    # state: a few minutes of samples (short drills, restart-every-1)
    # turn startup allocation and WAL backlog buffers into a bogus slope.
    long_lived = [p for p in processes if p["steady_hours"] >= 1]
    first = [s["vmrss"] / 1024 for runs in steady.values() for s in runs if s["ts"] < samples[0]["ts"] + warmup + hour] if samples else []
    last = [s["vmrss"] / 1024 for runs in steady.values() for s in runs if s["ts"] > samples[-1]["ts"] - hour] if samples else []
    fd_spread = max((p["fds_max"] - p["fds_min"] for p in processes), default=0)
    cpu = []
    for runs in by_pid.values():
        for a, b in zip(runs, runs[1:]):
            if b["ts"] > a["ts"]:
                cpu.append((b["cpu_ticks"] - a["cpu_ticks"]) / os.sysconf("SC_CLK_TCK") / (b["ts"] - a["ts"]) * 100)

    starts = [e["ts"] for e in kinds("soak_start")]
    duration_h = (samples[-1]["ts"] - samples[0]["ts"]) / 3600 if samples else 0
    summary = {
        "duration_hours": round(duration_h, 2),
        "cycles": len(kinds("cycle_end")),
        "disruptions": {k: len(kinds(k)) for k in ("ratelimit_start", "outage_start", "rotation_start", "agent_stop")},
        "agent": {
            "crashes": len(kinds("agent_crash")),
            "restart_timeouts": len(kinds("restart_timeout")),
            "max_shutdown_seconds": max([e["seconds"] for e in kinds("agent_stop")], default=0),
            "panics": log.count("panicked"),
            "starts_by_deny": {d: sum(1 for e in kinds("agent_start") if e["deny"] == d) for d in DENY_VARIANTS},
        },
        "requests": {"by_status": status, "unique_batches_delivered": len(delivered),
                     "duplicate_deliveries": sum(n - 1 for n in delivered.values()),
                     "windows_short_of_batches": short},
        "health_events": health,
        "wal": {"max_pending_bytes": max([s["wal_pending"] for s in samples], default=0),
                "pending_at_end": samples[-1]["wal_pending"] if samples else None,
                "drain_seconds_after_windows": drains},
        "resources": {
            "rss_mb_first_hour_median": round(statistics.median(first), 1) if first else None,
            "rss_mb_last_hour_median": round(statistics.median(last), 1) if last else None,
            "rss_mb_max": round(max(v for _, v in rss), 1) if rss else None,
            "max_steady_rss_slope_mb_per_hour": max((p["rss_slope_mb_per_hour"] for p in long_lived), default=0),
            "rss_slope_judged_processes": len(long_lived),
            "max_steady_fd_spread": fd_spread,
            "processes": processes,
            "threads_max": max((s["threads"] for s in samples), default=0),
            "cpu_percent_mean": round(statistics.fmean(cpu), 2) if cpu else None,
            "cpu_percent_p99": round(sorted(cpu)[int(len(cpu) * 0.99)], 2) if cpu else None,
        },
        "started_at": starts[0] if starts else None,
    }
    checks = {
        "no unplanned agent exit": summary["agent"]["crashes"] == 0,
        "no panic": summary["agent"]["panics"] == 0,
        "every restart within the drain bound": summary["agent"]["restart_timeouts"] == 0,
        "token rotation without a rejected request": status.get("401", 0) == 0,
        "no spool drop": health.get("agent.spool_drop", 0) == 0,
        "WAL drained after every window (< 5 min)": all(d is not None and d < 300 for d in drains),
        "WAL empty at end": summary["wal"]["pending_at_end"] == 0,
        "batches created during every window delivered": not short,
        "steady RSS growth < 2 MB/h per process": summary["resources"]["max_steady_rss_slope_mb_per_hour"] < 2,
        "steady FD count bounded (spread <= 16 per process)": fd_spread <= 16,
        "config change took effect": all(summary["agent"]["starts_by_deny"][d] > 0 for d in DENY_VARIANTS) or summary["cycles"] == 0,
    }
    summary["checks"] = checks
    summary["verdict"] = "PASS" if all(checks.values()) else "FAIL"
    with open(os.path.join(out, "report.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps(summary, indent=2))
    return summary["verdict"] == "PASS"


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("--agent", required=True)
    run.add_argument("--out", required=True)
    run.add_argument("--hours", type=float, default=24)
    run.add_argument("--cycle-minutes", type=float, default=60)
    run.add_argument("--sample-seconds", type=float, default=30)
    run.add_argument("--restart-every", type=int, default=6)
    run.add_argument("--dump-health", help="save logs bodies carrying health events here")
    run.add_argument("--port", type=int, default=18500)
    run.add_argument("--health-port", type=int, default=19900)
    rep = sub.add_parser("report")
    rep.add_argument("out")
    args = parser.parse_args()
    if args.cmd == "run":
        Soak(args).run()
    else:
        sys.exit(0 if report(args.out) else 1)


if __name__ == "__main__":
    main()
