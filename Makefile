.PHONY: build test clippy fmt check-deps gen-abi check

build:
	cargo build --workspace

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all -- --check

check-deps:
	python3 scripts/check-dep-graph.py

# Regenerate abi-layout.json from the C ABI headers and fail if the committed
# file drifted (requires clang with the bpf target; Linux CI runs this).
gen-abi:
	./scripts/gen-abi-layout.sh
	git diff --exit-code crates/support/node-ebpf/abi-layout.json

check: fmt clippy test check-deps
