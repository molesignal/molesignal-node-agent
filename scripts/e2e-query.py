#!/usr/bin/env python3
#
# SPDX-License-Identifier: Apache-2.0
#
# Submit one async SQL query to the MoleSignal intake and wait for its job to
# reach a terminal state. The whole submit+wait cycle is retried for up to
# `timeout_secs` (default 60) so a query issued just before the agent's next
# export still succeeds once the data lands. Exit 0 when a job returns at
# least one row, non-zero otherwise.
#
# usage: e2e-query.py <query_addr> <token> <org_id> <stream> <stream_type> <sql> [timeout_secs]

import json
import sys
import time
import urllib.request

addr, token, org_id, stream, stype, sql = sys.argv[1:7]
timeout_secs = int(sys.argv[7]) if len(sys.argv) > 7 else 60


def call(url, body=None, method=None):
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    return json.loads(urllib.request.urlopen(req, timeout=30).read())


body = json.dumps({
    "orgId": org_id,
    "language": "sql",
    "statement": sql,
    "timeRange": {"start": 0, "end": 4102444800000000},
    "stream": {"name": stream, "streamType": stype},
}).encode()

deadline = time.time() + timeout_secs
last_error = None
while time.time() < deadline:
    job = call(f"{addr}/api/v1/query", body, "POST")
    job_id = job.get("jobId")
    if not job_id:
        print(f"no jobId in response: {job}", file=sys.stderr)
        sys.exit(1)

    for _ in range(120):
        time.sleep(0.5)
        state = call(f"{addr}/api/v1/query/jobs/{job_id}")
        st = state.get("state")
        if st == "failed":
            last_error = state.get("error")
            break  # retry the whole submit+wait cycle
        if st == "done":
            rows = state.get("resultRows") or 0
            if rows > 0:
                print(f"{rows} row(s)")
                sys.exit(0)
            last_error = "query returned no rows"
            break  # no data yet: retry after a beat
    time.sleep(1)

print(f"query never returned data: {last_error}", file=sys.stderr)
sys.exit(1)
