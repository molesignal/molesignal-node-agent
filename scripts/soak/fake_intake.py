#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Fake OTLP/HTTP intake for the soak test.
#
# Serves the agent's HTTP export paths (/api/v1/metrics, /api/v1/logs) and
# behaves according to a control file the orchestrator rewrites atomically:
#
#   {"mode": "ok" | "ratelimit", "tokens": ["<accepted bearer>", ...]}
#
#   ok         -> 200 for an accepted bearer, 401 otherwise
#   ratelimit  -> 429 for every request
#
# Network outages are produced by the orchestrator stopping this process
# (real connection refused), not simulated here. gRPC is not served: the
# agent's gRPC handshake fails and the HTTP fallback carries every batch.
#
# One JSON line per request goes to the request log. Token *values* are
# never logged — only the index of the matching accepted token (-1: none).
#
# usage: fake_intake.py <port> <control.json> <requests.jsonl> [dump-dir]
#
# With a dump dir, the raw body of every logs request carrying an agent
# health event is saved there (debugging which collector reports what).

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
CONTROL = sys.argv[2]
LOG = open(sys.argv[3], "a", buffering=1)
DUMP = sys.argv[4] if len(sys.argv) > 4 else None

HEALTH_EVENTS = (b"agent.spool_drop", b"agent.event_throttled", b"agent.bpf_lost_samples")


def control():
    try:
        with open(CONTROL) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"mode": "ok", "tokens": []}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        state = control()
        auth = self.headers.get("Authorization", "")
        bearer = auth[len("Bearer "):] if auth.startswith("Bearer ") else None
        tokens = state.get("tokens", [])
        token_idx = tokens.index(bearer) if bearer in tokens else -1

        if state.get("mode") == "ratelimit":
            status = 429
        elif token_idx < 0:
            status = 401
        else:
            status = 200

        record = {
            "ts": time.time(),
            "path": self.path,
            "stream": self.headers.get("stream-name"),
            "batch": self.headers.get("molesignal-batch-id"),
            "token": token_idx,
            "status": status,
            "bytes": len(body),
        }
        if self.path.endswith("/logs"):
            found = [h.decode() for h in HEALTH_EVENTS if h in body]
            if found:
                record["health"] = found
                if DUMP:
                    with open(f"{DUMP}/{record['ts']:.3f}.bin", "wb") as f:
                        f.write(body)
        LOG.write(json.dumps(record) + "\n")

        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", "1")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


ThreadingHTTPServer.allow_reuse_address = True
ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
