# SPDX-License-Identifier: Apache-2.0
#
# molesignal-node-agent: release archive and container image, built natively
# per platform (linux/amd64, linux/arm64) with docker buildx.
#
#   # image (multi-arch); see scripts/release/build-image.sh
#   docker buildx build -f deploy/docker/Dockerfile \
#       --platform linux/amd64,linux/arm64 -t ghcr.io/molesignal/molesignal-node-agent:0.1.0 .
#   # release archive of one platform into dist/
#   docker buildx build -f deploy/docker/Dockerfile --target artifact \
#       --platform linux/arm64 --output type=local,dest=dist .
#
# The builder is AlmaLinux 8 so the binary needs only glibc >= 2.28 (EL8,
# Debian 11, Ubuntu 20.04 and newer); at runtime it links libelf, zlib and
# libzstd (libbpf), which the runtime image carries. TLS is rustls (no
# OpenSSL). BPF programs are compiled by clang during the cargo build
# (CO-RE: one binary per architecture runs on every BTF kernel). Uses the
# BuildKit built-in frontend (no `# syntax=` image to fetch).

ARG BUILDER_IMAGE=almalinux:8
ARG RUNTIME_IMAGE=almalinux:9-minimal

FROM ${BUILDER_IMAGE} AS builder
RUN dnf -y install --setopt=install_weak_deps=False \
        clang llvm bpftool elfutils-libelf-devel zlib-devel libzstd-devel \
        gcc make git tar gzip findutils python3.11 \
    && dnf clean all \
    && alternatives --set python3 /usr/bin/python3.11
# The toolchain comes from rust-toolchain.toml (channel + components).
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain none

FROM builder AS build
ARG TARGETARCH
WORKDIR /src
COPY . .
# Reproducibility inputs (the context has no .git).
ARG SOURCE_DATE_EPOCH=0
ARG GIT_COMMIT=unknown
ARG GIT_DIRTY=unknown
# The MoleSignal product version of a release build; empty means the crate version.
ARG PRODUCT_VERSION=
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} GIT_COMMIT=${GIT_COMMIT} GIT_DIRTY=${GIT_DIRTY} \
    PRODUCT_VERSION=${PRODUCT_VERSION}
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=node-agent-target-${TARGETARCH} \
    sh scripts/release/build-release.sh \
    && mkdir -p /out/bin \
    && cp "target/$(uname -m)-unknown-linux-gnu/release/molesignal-node-agent" /out/bin/ \
    && mv dist /out/dist

# `--target artifact --output type=local,dest=dist`: the release archive,
# its SHA256SUMS line and nothing else.
FROM scratch AS artifact
COPY --from=build /out/dist/ /

FROM ${RUNTIME_IMAGE} AS runtime
ARG VERSION=0.1.0
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.title="molesignal-node-agent" \
      org.opencontainers.image.description="MoleSignal Linux node agent: host/container metrics, eBPF kernel events, AutoTracing and on-demand tools" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/molesignal/molesignal-node-agent"
RUN microdnf -y install --setopt=install_weak_deps=0 elfutils-libelf zlib libzstd ca-certificates \
    && microdnf clean all
COPY --from=build /out/bin/molesignal-node-agent /usr/local/bin/molesignal-node-agent
COPY LICENSE README.md /usr/share/doc/molesignal-node-agent/
COPY --from=build /out/dist/ /usr/share/doc/molesignal-node-agent/release/
# Runs as root: eBPF, perf events and /proc of other processes need the
# capabilities the DaemonSet grants (see deploy/kubernetes/README.md).
ENTRYPOINT ["/usr/local/bin/molesignal-node-agent"]
CMD ["run"]
