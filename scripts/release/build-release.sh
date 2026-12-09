#!/bin/sh
#
# SPDX-License-Identifier: Apache-2.0
#
# Build a release archive of molesignal-node-agent for one target:
#
#   dist/molesignal-node-agent-v<version>-<arch>-linux.tar.gz
#     molesignal-node-agent-v<version>-<arch>-linux/
#       bin/molesignal-node-agent
#       deploy/systemd/   deploy/kubernetes/
#       README.md  LICENSE (when present)  THIRD_PARTY_NOTICES
#       sbom.cdx.json  bpf-provenance.json  BUILDINFO
#   dist/SHA256SUMS (appended per archive; verify offline: sha256sum -c SHA256SUMS)
#
#   scripts/release/build-release.sh [target-triple]
#
# Default target: the host's glibc triple (x86_64 or aarch64). Cross
# building BPF skeletons needs clang + bpftool for the target arch; build
# aarch64 on an arm64 host, or use deploy/docker/Dockerfile (`--target
# artifact`), which builds both architectures in an AlmaLinux 8 builder
# (glibc 2.28 baseline).
# Version: PRODUCT_VERSION (the MoleSignal release passes its product version,
# e.g. 26.5.0.0), otherwise the crate version from Cargo.toml.
# Reproducibility: SOURCE_DATE_EPOCH (default: the last commit time) fixes
# archive mtimes and the SBOM timestamp; BUILDINFO records the inputs.

set -eu

cd "$(dirname "$0")/../.."
TARGET=${1:-$(uname -m)-unknown-linux-gnu}
case "$TARGET" in
    x86_64-unknown-linux-gnu) ARCH=x86_64 ;;
    aarch64-unknown-linux-gnu) ARCH=aarch64 ;;
    *) echo "unsupported target $TARGET" >&2; exit 1 ;;
esac
CRATE_VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
VERSION=${PRODUCT_VERSION:-$CRATE_VERSION}
export PRODUCT_VERSION=$VERSION
# A container build passes SOURCE_DATE_EPOCH (0 means unset).
if [ "${SOURCE_DATE_EPOCH:-0}" = 0 ]; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || date +%s)
fi
export SOURCE_DATE_EPOCH
NAME=molesignal-node-agent-v$VERSION-$ARCH-linux
DIST=dist
STAGE=$DIST/$NAME

echo "==> building $NAME"
cargo build --release --locked -p node-agent --target "$TARGET"

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/deploy"
install -m 0755 "target/$TARGET/release/molesignal-node-agent" "$STAGE/bin/"
cp -R deploy/systemd deploy/kubernetes "$STAGE/deploy/"
rm -f "$STAGE/deploy/systemd/test-install.sh"
# The manifest in the archive runs the image of the same release.
sed -i "s#image: .*molesignal-node-agent:.*#image: ghcr.io/molesignal/molesignal-node-agent:$VERSION#" \
    "$STAGE/deploy/kubernetes/node-agent.yaml"
cp README.md "$STAGE/"
if [ -f LICENSE ]; then
    cp LICENSE "$STAGE/"
else
    echo "warning: no LICENSE file in the repository; the archive carries THIRD_PARTY_NOTICES only" >&2
fi
python3 scripts/release/sbom.py "$STAGE" "$TARGET"

{
    echo "name: $NAME"
    echo "version: $VERSION"
    echo "crate_version: $CRATE_VERSION"
    echo "source_date_epoch: $SOURCE_DATE_EPOCH"
    echo "git_commit: ${GIT_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
    echo "git_dirty: ${GIT_DIRTY:-$(git status --porcelain 2>/dev/null | grep -q . && echo yes || echo no)}"
    echo "glibc_baseline: $(ldd --version 2>/dev/null | head -1 | awk '{print $NF}')"
    echo "rustc: $(rustc --version)"
    echo "cargo_lock_sha256: $( (sha256sum Cargo.lock 2>/dev/null || shasum -a 256 Cargo.lock) | cut -d' ' -f1)"
    echo "binary_sha256: $( (sha256sum "$STAGE/bin/molesignal-node-agent" 2>/dev/null || shasum -a 256 "$STAGE/bin/molesignal-node-agent") | cut -d' ' -f1)"
} > "$STAGE/BUILDINFO"

# Deterministic archive: sorted entries, fixed owner and mtime.
tar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$SOURCE_DATE_EPOCH" -C "$DIST" -cf - "$NAME" | gzip -n > "$DIST/$NAME.tar.gz"
rm -rf "$STAGE"
(cd "$DIST" && sha256sum "$NAME.tar.gz" >> SHA256SUMS)
echo "==> $DIST/$NAME.tar.gz"
