#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Build the release archives and the multi-arch container image of
# molesignal-node-agent with docker buildx (deploy/docker/Dockerfile).
#
#   scripts/release/build-image.sh [--push]
#
#   PLATFORMS  default linux/amd64,linux/arm64 (arm64 on an amd64 host needs
#              qemu binfmt, e.g. `docker run --privileged --rm
#              tonistiigi/binfmt --install arm64`)
#   IMAGE      default ghcr.io/molesignal/molesignal-node-agent
#   PRODUCT_VERSION  version of the archives and the image tag (default: the crate version)
#
# Outputs:
#   dist/molesignal-node-agent-v<version>-<arch>-linux.tar.gz + dist/SHA256SUMS
#   dist/molesignal-node-agent-<version>.oci.tar   (multi-arch OCI layout,
#                                                   unless --push)
# --push publishes <image>:<version> to the registry instead of writing
# the OCI archive.

set -eu
cd "$(dirname "$0")/../.."

PLATFORMS=${PLATFORMS:-linux/amd64,linux/arm64}
IMAGE=${IMAGE:-ghcr.io/molesignal/molesignal-node-agent}
VERSION=${PRODUCT_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
GIT_COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown)
GIT_DIRTY=$(git status --porcelain 2>/dev/null | grep -q . && echo yes || echo no)
ARGS="--file deploy/docker/Dockerfile \
  --build-arg SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH \
  --build-arg GIT_COMMIT=$GIT_COMMIT \
  --build-arg GIT_DIRTY=$GIT_DIRTY \
  --build-arg PRODUCT_VERSION=$VERSION \
  --build-arg VERSION=$VERSION"
mkdir -p dist

# Release archives, one platform at a time (each appends its own line).
OLD_IFS=$IFS
IFS=,
for platform in $PLATFORMS; do
    IFS=$OLD_IFS
    out=$(mktemp -d)
    echo "==> archive for $platform"
    # shellcheck disable=SC2086
    docker buildx build $ARGS --platform "$platform" --target artifact --output "type=local,dest=$out" .
    cp "$out"/*.tar.gz dist/
    cat "$out/SHA256SUMS" >> dist/SHA256SUMS
    rm -rf "$out"
    IFS=,
done
IFS=$OLD_IFS

echo "==> image $IMAGE:$VERSION ($PLATFORMS)"
if [ "${1:-}" = "--push" ]; then
    # shellcheck disable=SC2086
    docker buildx build $ARGS --platform "$PLATFORMS" --target runtime -t "$IMAGE:$VERSION" --push .
else
    # shellcheck disable=SC2086
    docker buildx build $ARGS --platform "$PLATFORMS" --target runtime -t "$IMAGE:$VERSION" \
        --output "type=oci,dest=dist/molesignal-node-agent-$VERSION.oci.tar" .
fi
(cd dist && sha256sum -c SHA256SUMS)
