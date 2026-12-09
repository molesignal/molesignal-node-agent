# Multi-stage runtime image for molesignal-node-agent (Debian / glibc).
#
# glibc instead of Alpine/musl: Alpine 3.11+ dropped libz.a/libelf.a from the
# -dev packages, and the musl targets link native libs statically by default,
# so libbpf-sys cannot link there. On glibc everything links dynamically and
# the runtime stage only carries the shared libs.
#
# The agent loads CO-RE BPF programs at runtime from the embedded skeletons,
# so the image carries only the binary plus its dynamic deps. Tests run in
# CI, not here.
#
# Build and run:
#
#   docker build -t molesignal-node-agent .
#   docker run --rm --privileged --pid=host molesignal-node-agent run
#
# --privileged / --pid=host: BPF load/attach needs CAP_SYS_ADMIN /
# CAP_PERFMON, and the agent reads host /sys (BTF, cgroup2, tracefs) and
# reports kernel/global pids.

# ---- Stage 1: build -----------------------------------------------------
FROM debian:bookworm-slim AS builder

# CN mirror: docker build --build-arg RUSTUP_DIST_SERVER=https://mirrors.tuna.tsinghua.edu.cn/rustup .
ARG RUSTUP_DIST_SERVER=https://static.rust-lang.org
ENV RUSTUP_DIST_SERVER=${RUSTUP_DIST_SERVER}

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc make libc6-dev linux-libc-dev \
        clang libelf-dev zlib1g-dev \
        pkg-config curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain 1.96

ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /app
COPY . .

# Map the buildkit platform to the matching glibc rust target, then build
# the agent binary (build.rs compiles the BPF C with clang and embeds
# skeletons). On --platform arm64 the host is already aarch64, so this
# stays a native build either way.
ARG TARGETARCH
RUN case "$TARGETARCH" in \
        amd64)  T=x86_64-unknown-linux-gnu  ;; \
        arm64)  T=aarch64-unknown-linux-gnu ;; \
        *) echo "unsupported TARGETARCH=$TARGETARCH"; exit 1 ;; \
    esac \
    && rustup target add "$T" \
    && cargo build --release -p node-agent --target "$T" \
    && mkdir -p /out \
    && cp "target/$T/release/molesignal-node-agent" /out/

# ---- Stage 2: runtime ---------------------------------------------------
FROM debian:bookworm-slim
# Dynamic deps of the binary: libelf.so.1 (libelf1), libz.so.1 (zlib1g),
# libgcc_s.so.1 (libgcc-s1). glibc is in the base image.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libelf1 zlib1g libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/molesignal-node-agent /usr/local/bin/
ENTRYPOINT ["molesignal-node-agent"]
CMD ["run"]
