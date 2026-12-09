#!/bin/bash
#
# SPDX-License-Identifier: Apache-2.0
#
# End-to-end harness: start MoleSignal, run the agent, trigger a real OOM,
# query the metric and the event, archive evidence.
#
# One command replays the whole loop:
#
#   ./scripts/e2e.sh            # uses defaults from the env below
#
# Environment:
#   MOLESIGNAL_REPO   path to the molesignal repo (default ../molesignal)
#   MOLESIGNAL_BIN    prebuilt intake binary (skips building it)
#   MOLESIGNAL_CONFIG intake config (default conf/e2e.toml inside the repo)
#   EVIDENCE_DIR      where evidence is archived (default ./target/e2e-evidence)
#   TOKEN_FILE        an existing API token file for the running intake
#                     (default: the script mints "test-token-e2e" and expects
#                     that token to exist in the intake's api_tokens table)
#   ORG_ID            org the API token belongs to (required for /api/v1/query)
#   SKIP_OOM          set to 1 to skip the OOM trigger (e.g. containers)
#
# Each stage prints PASS/FAIL and the final evidence is a directory with:
#   stage-*.log       per-stage output
#   result.json       stage results + query outputs
# Failures name the failing stage (agent / intake / storage / query).

set -u

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
MOLESIGNAL_REPO=${MOLESIGNAL_REPO:-"$ROOT_DIR/../molesignal"}
MOLESIGNAL_BIN=${MOLESIGNAL_BIN:-""}
MOLESIGNAL_CONFIG=${MOLESIGNAL_CONFIG:-"$MOLESIGNAL_REPO/conf/e2e.toml"}
EVIDENCE_DIR=${EVIDENCE_DIR:-"$ROOT_DIR/target/e2e-evidence"}
AGENT_BIN=${AGENT_BIN:-"$ROOT_DIR/target/debug/molesignal-node-agent"}
INTAKE_GRPC_ADDR=${INTAKE_GRPC_ADDR:-"127.0.0.1:4317"}
QUERY_ADDR=${QUERY_ADDR:-"http://127.0.0.1:8080"}
TOKEN_FILE=${TOKEN_FILE:-"$EVIDENCE_DIR/agent-token"}
ORG_ID=${ORG_ID:-""}
mkdir -p "$EVIDENCE_DIR"

RESULT="$EVIDENCE_DIR/result.json"
echo '{"stages":{}}' > "$RESULT"

stage() { # stage name cmd...
    local name="$1"; shift
    echo "=== stage: $name ==="
    if "$@" > "$EVIDENCE_DIR/stage-$name.log" 2>&1; then
        echo "PASS $name"
        python3 - "$RESULT" "$name" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1])); r["stages"][sys.argv[2]] = "pass"
json.dump(r, open(sys.argv[1], "w"))
EOF
    else
        echo "FAIL $name (see stage-$name.log)" >&2
        python3 - "$RESULT" "$name" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1])); r["stages"][sys.argv[2]] = "fail"
json.dump(r, open(sys.argv[1], "w"))
EOF
        exit 1
    fi
}

# --- stage 1: intake -------------------------------------------------------
if [ ! -f "$TOKEN_FILE" ]; then
    echo -n "test-token-e2e" > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
    echo "note: minted token file $TOKEN_FILE; ensure the intake has this API token"
fi
TOKEN=$(tr -d '\n' < "$TOKEN_FILE")
if [ -z "$ORG_ID" ]; then
    echo "error: ORG_ID is required for /api/v1/query (the API token's org)" >&2
    exit 1
fi

# By default the intake is assumed to be already running (the common case:
# the operator starts MoleSignal outside the harness). INTAKE_START=1 makes
# the harness build and start its own intake from MOLESIGNAL_REPO.
INTAKE_PID=""
if [ "${INTAKE_START:-0}" = "1" ]; then
    stage build-intake cargo build --manifest-path "$MOLESIGNAL_REPO/Cargo.toml" --bin molesignal
    MOLESIGNAL_BIN="$MOLESIGNAL_REPO/target/debug/molesignal"
    "$MOLESIGNAL_BIN" --config "$MOLESIGNAL_CONFIG" \
        > "$EVIDENCE_DIR/intake.log" 2>&1 &
    INTAKE_PID=$!
    sleep 5
    stage intake-up kill -0 "$INTAKE_PID"
else
    echo "assuming the intake is already running at $INTAKE_GRPC_ADDR (INTAKE_START=1 to self-start)"
fi

# --- stage 2: agent --------------------------------------------------------
AGENT_PID=""
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p node-agent \
    > "$EVIDENCE_DIR/build-agent.log" 2>&1 || {
    echo "FAIL build-agent"; exit 1
}

MS_ENDPOINT="http://$INTAKE_GRPC_ADDR" \
MS_TOKEN_PATH="$TOKEN_FILE" \
MS_STATE_DIR="$EVIDENCE_DIR/agent-state" \
MS_HEALTH_ADDR="127.0.0.1:59102" \
"$AGENT_BIN" run > "$EVIDENCE_DIR/agent.log" 2>&1 &
AGENT_PID=$!

for _ in $(seq 1 50); do
    if curl -sf http://127.0.0.1:59102/readyz > /dev/null 2>&1; then break; fi
    sleep 0.2
done
stage agent-ready curl -sf http://127.0.0.1:59102/readyz

# --- stage 3: loadavg metric (agent ticks every 15s) -----------------------
# The query endpoint is async: submit, poll the job, require a non-empty
# result. Table names carry a hyphen and need quoting in DataFusion SQL.
stage metric-collected python3 "$ROOT_DIR/scripts/e2e-query.py" \
    "$QUERY_ADDR" "$TOKEN" "$ORG_ID" host-metrics metrics \
    "SELECT * FROM \"host-metrics\" WHERE metric_name = 'molesignal_host_loadavg_load1' LIMIT 1"

# --- stage 4: real OOM -----------------------------------------------------
if [ "${SKIP_OOM:-0}" = "1" ]; then
    echo "SKIP oom (SKIP_OOM=1)"
else
    stage trigger-oom bash -c '
        dir="/sys/fs/cgroup/molesignal-e2e-$$"
        mkdir -p "$dir" && echo 1M > "$dir/memory.max" || exit 1
        # Join the cgroup from a subshell ($BASHPID is the subshell pid, not
        # the outer bash), then allocate real pages there so only the hog is
        # OOM-killed, never the stage shell itself.
        (
            echo $BASHPID > "$dir/cgroup.procs" || exit 1
            python3 -c "import time; s = bytearray(128*1024*1024); time.sleep(60)"
        ) &
        sleep 5
        exit 0'
fi

# --- stage 5: oom event query ----------------------------------------------
stage event-queried python3 "$ROOT_DIR/scripts/e2e-query.py" \
    "$QUERY_ADDR" "$TOKEN" "$ORG_ID" host-events logs \
    "SELECT * FROM \"host-events\" WHERE \"event.name\" = 'oom' LIMIT 1"

# --- stage 6: evidence -----------------------------------------------------
python3 - "$RESULT" "$QUERY_ADDR" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
r["evidence"] = {
    "intake_log": "intake.log",
    "agent_log": "agent.log",
    "query_addr": sys.argv[2],
}
json.dump(r, open(sys.argv[1], "w"), indent=2)
EOF

echo "=== teardown ==="
[ -n "${AGENT_PID:-}" ] && kill -TERM "$AGENT_PID" 2>/dev/null
[ -n "${INTAKE_PID:-}" ] && kill -TERM "$INTAKE_PID" 2>/dev/null
wait 2>/dev/null
echo "evidence: $EVIDENCE_DIR"
cat "$RESULT"
echo "ALL STAGES PASSED"
