#!/bin/sh
#
# SPDX-License-Identifier: Apache-2.0
#
# Regenerate crates/support/node-ebpf/abi-layout.json from the C ABI headers.
#
# The C headers under crates/support/node-ebpf/bpf/include are the single
# source of truth for BPF event layouts. Run this after any struct change,
# commit the resulting diff, and the Rust binding asserts in src/abi.rs pick
# the new offsets up on the next build:
#
#   make gen-abi          # regenerate + fail on uncommitted drift
#   ./scripts/gen-abi-layout.sh   # regenerate only
#
# Requires a clang with the bpf target (Linux: `clang`, or LLVM >= 12 via
# your distro package; set CLANG to override).
set -eu

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
EBPF_DIR="$ROOT_DIR/crates/support/node-ebpf"
GEN_SRC="$EBPF_DIR/bpf/tools/abi_layout_gen.c"
INCLUDE="$EBPF_DIR/bpf/include"
OUT="$EBPF_DIR/abi-layout.json"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

CLANG=${CLANG:-clang}

# Layout is architecture-independent for the event structs (no pointers,
# only fixed-width integers), so either arch definition works; default to x86.
# vmlinux_x86.h carries CO-RE attribute pragmas that host-target clang
# ignores; silence those to keep the layout diff readable.
"$CLANG" -Wno-unknown-attributes -O0 -I "$INCLUDE" -D__TARGET_ARCH_x86 \
    -o "$TMP/abi_layout_gen" "$GEN_SRC"
"$TMP/abi_layout_gen" > "$TMP/abi-layout.json"

if command -v python3 >/dev/null 2>&1; then
	python3 -m json.tool --sort-keys "$TMP/abi-layout.json" > "$TMP/sorted.json"
	mv "$TMP/sorted.json" "$TMP/abi-layout.json"
fi

if [ -f "$OUT" ]; then
	diff -u "$OUT" "$TMP/abi-layout.json" || true
fi
cp "$TMP/abi-layout.json" "$OUT"
echo "wrote $OUT"
