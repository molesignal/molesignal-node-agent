#!/bin/sh
#
# SPDX-License-Identifier: Apache-2.0
#
# Install / upgrade / roll back / uninstall molesignal-node-agent as a
# systemd service.
#
#   install.sh install   <binary> [--no-start]
#   install.sh upgrade   <binary> [--health-timeout SECS]
#   install.sh rollback  [--health-timeout SECS]
#   install.sh uninstall [--purge]
#   install.sh status
#
# Layout:
#   /usr/lib/molesignal-node-agent/releases/<version>-<sha12>/molesignal-node-agent
#   /usr/lib/molesignal-node-agent/{current,previous} -> releases/...
#   /usr/local/bin/molesignal-node-agent -> .../current/molesignal-node-agent
#   /etc/molesignal-node-agent/agent.env   (0640, never overwritten)
#   /etc/molesignal-node-agent/token       (0600, provided by the operator)
#   /var/lib/molesignal-node-agent         (WAL, identity, cooldowns)
#
# `upgrade` validates the config with the new binary, switches `current`,
# restarts and waits for `health-check readyz`; on failure it switches back
# and restarts the previous release. `uninstall` keeps /etc and /var/lib
# (config, token, WAL, host identity) unless --purge is given.
#
# Testing hooks: MSNA_ROOT prefixes every path, SYSTEMCTL replaces systemctl.

set -eu

ROOT=${MSNA_ROOT:-}
SYSTEMCTL=${SYSTEMCTL:-systemctl}
NAME=molesignal-node-agent
LIB=$ROOT/usr/lib/$NAME
BIN_LINK=$ROOT/usr/local/bin/$NAME
ETC=$ROOT/etc/$NAME
STATE=$ROOT/var/lib/$NAME
UNIT_DIR=$ROOT/etc/systemd/system
UNIT=$UNIT_DIR/$NAME.service
HERE=$(cd "$(dirname "$0")" && pwd)
KEEP_RELEASES=3

die() {
    echo "error: $*" >&2
    exit 1
}

log() {
    echo "==> $*"
}

require_root() {
    if [ -z "$ROOT" ] && [ "$(id -u)" != 0 ]; then
        die "run as root"
    fi
}

# Point symlink $2 at $1: atomically with GNU `mv -T` (rename over the old
# link); elsewhere `ln -sfn` (BSD mv would move the new link *into* the
# directory the old link points at).
link() {
    if mv --version 2>/dev/null | grep -q GNU; then
        ln -sfn "$1" "$2.tmp.$$"
        mv -fT "$2.tmp.$$" "$2"
    else
        ln -sfn "$1" "$2"
    fi
}

release_id() {
    version=$("$1" version 2>/dev/null | awk '{print $NF}')
    [ -n "$version" ] || die "$1 does not report a version"
    sum=$(sha256sum "$1" 2>/dev/null || shasum -a 256 "$1")
    echo "$version-$(echo "$sum" | cut -c1-12)"
}

stage_release() {
    binary=$1
    [ -x "$binary" ] || die "$binary is not an executable"
    id=$(release_id "$binary")
    mkdir -p "$LIB/releases/$id"
    install -m 0755 "$binary" "$LIB/releases/$id/$NAME"
    echo "$id"
}

current_release() {
    [ -L "$LIB/current" ] && basename "$(readlink "$LIB/current")" || true
}

# Run the agent binary of a release with the operator's env file.
with_env() {
    (
        set -a
        # shellcheck disable=SC1090
        [ -f "$ETC/agent.env" ] && . "$ETC/agent.env"
        set +a
        "$@"
    )
}

wait_ready() {
    timeout=$1
    elapsed=0
    while [ "$elapsed" -lt "$timeout" ]; do
        if with_env "$LIB/current/$NAME" health-check --endpoint readyz >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    return 1
}

prune_releases() {
    keep_current=$(current_release)
    keep_previous=$([ -L "$LIB/previous" ] && basename "$(readlink "$LIB/previous")" || true)
    # Oldest first; keep the newest $KEEP_RELEASES plus current/previous.
    ls -1t "$LIB/releases" | tail -n +$((KEEP_RELEASES + 1)) | while read -r old; do
        if [ "$old" != "$keep_current" ] && [ "$old" != "$keep_previous" ]; then
            rm -rf "${LIB:?}/releases/$old"
        fi
    done
}

install_unit() {
    mkdir -p "$UNIT_DIR"
    install -m 0644 "$HERE/$NAME.service" "$UNIT"
    "$SYSTEMCTL" daemon-reload
}

cmd_install() {
    binary=${1:?usage: install.sh install <binary> [--no-start]}
    start=yes
    [ "${2:-}" = "--no-start" ] && start=no
    require_root
    [ -L "$LIB/current" ] && die "already installed ($(current_release)); use upgrade"

    id=$(stage_release "$binary")
    link "releases/$id" "$LIB/current"
    mkdir -p "$(dirname "$BIN_LINK")"
    link "/usr/lib/$NAME/current/$NAME" "$BIN_LINK"
    [ -n "$ROOT" ] && link "$LIB/current/$NAME" "$BIN_LINK"

    mkdir -p "$ETC" "$STATE"
    chmod 0750 "$ETC" "$STATE"
    if [ ! -f "$ETC/agent.env" ]; then
        install -m 0640 "$HERE/agent.env.example" "$ETC/agent.env"
        log "wrote $ETC/agent.env from the example: set MS_ENDPOINT"
    fi
    install_unit
    "$SYSTEMCTL" enable "$NAME.service"
    log "installed release $id"

    if [ "$start" = no ]; then
        log "not started (--no-start)"
    elif [ ! -f "$ETC/token" ]; then
        log "not started: put the bearer token in $ETC/token (mode 0600), then: systemctl start $NAME"
    else
        "$SYSTEMCTL" start "$NAME.service"
        log "started"
    fi
}

cmd_upgrade() {
    binary=${1:?usage: install.sh upgrade <binary> [--health-timeout SECS]}
    timeout=60
    [ "${2:-}" = "--health-timeout" ] && timeout=${3:?missing seconds}
    require_root
    old=$(current_release)
    [ -n "$old" ] || die "not installed; use install"

    id=$(stage_release "$binary")
    [ "$id" = "$old" ] && die "release $id is already current"
    if ! with_env "$LIB/releases/$id/$NAME" validate-config >/dev/null; then
        die "the new release rejects the current config; nothing changed"
    fi

    # Restored on an automatic rollback, so `rollback` still reaches the
    # release before $old.
    old_previous=$([ -L "$LIB/previous" ] && readlink "$LIB/previous" || true)
    link "releases/$old" "$LIB/previous"
    link "releases/$id" "$LIB/current"
    install_unit
    "$SYSTEMCTL" restart "$NAME.service"
    if wait_ready "$timeout"; then
        prune_releases
        log "upgraded $old -> $id"
        return 0
    fi
    log "release $id not ready within ${timeout}s: rolling back to $old"
    link "releases/$old" "$LIB/current"
    if [ -n "$old_previous" ]; then
        link "$old_previous" "$LIB/previous"
    else
        rm -f "$LIB/previous"
    fi
    "$SYSTEMCTL" restart "$NAME.service"
    wait_ready "$timeout" || die "rollback to $old is not ready either; check journalctl -u $NAME"
    die "upgrade failed; rolled back to $old"
}

cmd_rollback() {
    timeout=60
    [ "${1:-}" = "--health-timeout" ] && timeout=${2:?missing seconds}
    require_root
    [ -L "$LIB/previous" ] || die "no previous release to roll back to"
    cur=$(current_release)
    prev=$(basename "$(readlink "$LIB/previous")")
    link "releases/$prev" "$LIB/current"
    link "releases/$cur" "$LIB/previous"
    "$SYSTEMCTL" restart "$NAME.service"
    wait_ready "$timeout" || die "release $prev is not ready; check journalctl -u $NAME"
    log "rolled back $cur -> $prev"
}

cmd_uninstall() {
    require_root
    "$SYSTEMCTL" disable --now "$NAME.service" 2>/dev/null || true
    rm -f "$UNIT" "$BIN_LINK"
    "$SYSTEMCTL" daemon-reload
    rm -rf "${LIB:?}"
    if [ "${1:-}" = "--purge" ]; then
        rm -rf "${ETC:?}" "${STATE:?}"
        log "uninstalled and purged config, token, WAL and host identity"
    else
        log "uninstalled; kept $ETC (config, token) and $STATE (WAL, identity); --purge removes them"
    fi
}

cmd_status() {
    echo "current:  $(current_release)"
    echo "previous: $([ -L "$LIB/previous" ] && basename "$(readlink "$LIB/previous")" || echo -)"
    echo "releases: $(ls -1 "$LIB/releases" 2>/dev/null | tr '\n' ' ')"
    "$SYSTEMCTL" is-active "$NAME.service" 2>/dev/null || true
}

command=${1:-}
[ $# -gt 0 ] && shift
case "$command" in
    install) cmd_install "$@" ;;
    upgrade) cmd_upgrade "$@" ;;
    rollback) cmd_rollback "$@" ;;
    uninstall) cmd_uninstall "$@" ;;
    status) cmd_status ;;
    *) die "usage: install.sh install|upgrade|rollback|uninstall|status ..." ;;
esac
