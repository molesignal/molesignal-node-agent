#!/bin/sh
#
# SPDX-License-Identifier: Apache-2.0
#
# Exercise install.sh end to end in a scratch root with fake agent binaries
# and a systemctl stub (no root, no systemd needed):
#   install -> healthy upgrade -> rollback -> unhealthy upgrade (automatic
#   rollback) -> upgrade refused by validate-config -> release pruning ->
#   uninstall (keeps WAL/identity/config) -> uninstall --purge.
#
#   sh deploy/systemd/test-install.sh

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export MSNA_ROOT="$WORK/root"
export SYSTEMCTL="$WORK/systemctl"
FAKE="$WORK/fake"
mkdir -p "$MSNA_ROOT" "$FAKE"

cat > "$SYSTEMCTL" <<EOF
#!/bin/sh
echo "\$*" >> "$WORK/systemctl.log"
EOF
chmod +x "$SYSTEMCTL"

# fake_binary <version>: answers version / validate-config / health-check;
# touch $FAKE/invalid-<v> or $FAKE/unhealthy-<v> to make it fail.
fake_binary() {
    cat > "$FAKE/agent-$1" <<EOF
#!/bin/sh
case "\$1" in
    version) echo "molesignal-node-agent $1" ;;
    validate-config) [ ! -f "$FAKE/invalid-$1" ] ;;
    health-check) [ ! -f "$FAKE/unhealthy-$1" ] ;;
    *) exit 2 ;;
esac
EOF
    chmod +x "$FAKE/agent-$1"
    echo "$FAKE/agent-$1"
}

LIB=$MSNA_ROOT/usr/lib/molesignal-node-agent
current() { basename "$(readlink "$LIB/current")" | cut -d- -f1; }
previous() { basename "$(readlink "$LIB/previous")" | cut -d- -f1; }
fail() { echo "FAIL: $*" >&2; exit 1; }
check() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; echo "ok   $3"; }
run() { sh "$HERE/install.sh" "$@"; }

run install "$(fake_binary 0.1.0)" --no-start >/dev/null
check "$(current)" 0.1.0 "install points current at the release"
[ -f "$MSNA_ROOT/etc/molesignal-node-agent/agent.env" ] || fail "agent.env written"
[ -f "$MSNA_ROOT/etc/systemd/system/molesignal-node-agent.service" ] || fail "unit installed"
grep -q "enable molesignal-node-agent.service" "$WORK/systemctl.log" || fail "unit enabled"
echo "ok   env, unit and enable"
echo "MS_ENDPOINT=https://operator.example" > "$MSNA_ROOT/etc/molesignal-node-agent/agent.env"
run install "$(fake_binary 0.1.1)" >/dev/null 2>&1 && fail "second install must be refused"
echo "ok   a second install is refused"

run upgrade "$(fake_binary 0.2.0)" --health-timeout 4 >/dev/null
check "$(current)" 0.2.0 "healthy upgrade switches current"
check "$(previous)" 0.1.0 "previous keeps the old release"
grep -q "operator.example" "$MSNA_ROOT/etc/molesignal-node-agent/agent.env" || fail "agent.env preserved"
echo "ok   operator config preserved across upgrade"

run rollback --health-timeout 4 >/dev/null
check "$(current)" 0.1.0 "rollback restores the previous release"
check "$(previous)" 0.2.0 "rollback keeps the rolled-back release"

bad=$(fake_binary 0.3.0)
touch "$FAKE/unhealthy-0.3.0"
run upgrade "$bad" --health-timeout 2 >/dev/null 2>&1 && fail "unhealthy upgrade must fail"
check "$(current)" 0.1.0 "unhealthy upgrade rolls back automatically"
check "$(previous)" 0.2.0 "automatic rollback restores the previous link"

invalid=$(fake_binary 0.4.0)
touch "$FAKE/invalid-0.4.0"
run upgrade "$invalid" >/dev/null 2>&1 && fail "invalid config must refuse the upgrade"
check "$(current)" 0.1.0 "config rejected by the new release: nothing changed"

for v in 0.5.0 0.6.0 0.7.0 0.8.0; do
    run upgrade "$(fake_binary $v)" --health-timeout 4 >/dev/null
done
check "$(current)" 0.8.0 "consecutive upgrades"
releases=$(ls -1 "$LIB/releases" | wc -l | tr -d ' ')
[ "$releases" -le 4 ] || fail "releases pruned (have $releases)"
echo "ok   old releases pruned ($releases kept)"

mkdir -p "$MSNA_ROOT/var/lib/molesignal-node-agent/spool"
echo wal > "$MSNA_ROOT/var/lib/molesignal-node-agent/spool/wal.log"
echo host-id > "$MSNA_ROOT/var/lib/molesignal-node-agent/host_id"
echo token > "$MSNA_ROOT/etc/molesignal-node-agent/token"
run uninstall >/dev/null
[ ! -e "$LIB" ] || fail "program removed"
[ -f "$MSNA_ROOT/var/lib/molesignal-node-agent/spool/wal.log" ] || fail "WAL kept"
[ -f "$MSNA_ROOT/var/lib/molesignal-node-agent/host_id" ] || fail "identity kept"
[ -f "$MSNA_ROOT/etc/molesignal-node-agent/token" ] || fail "token kept"
echo "ok   uninstall keeps WAL, identity, config and token"

run install "$(fake_binary 0.9.0)" --no-start >/dev/null
run uninstall --purge >/dev/null
[ ! -e "$MSNA_ROOT/var/lib/molesignal-node-agent" ] || fail "purge removes state"
[ ! -e "$MSNA_ROOT/etc/molesignal-node-agent" ] || fail "purge removes config"
echo "ok   uninstall --purge removes state and config"
echo "PASS"
