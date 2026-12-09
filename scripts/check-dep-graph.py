#!/usr/bin/env python3
"""Workspace dependency direction check.

Constraints (declared in the root Cargo.toml header comment and README):

- core (host-observe) must not depend on any workspace crate, nor on
  infrastructure crates (tokio/tonic/reqwest, ...);
- transport/support must not depend on modules (node-observe);
- bin/node-agent is the composition root and may depend on everything.

Usage: `python3 scripts/check-dep-graph.py`; exits non-zero on violation.
"""

import json
import subprocess
import sys

# Infrastructure crates: any of these in core is a violation.
INFRA = {"tokio", "tonic", "reqwest", "axum", "hyper", "tower", "prost", "opentelemetry-proto"}

CORE = "host-observe"
MODULES = "node-observe"
# transport/support must not depend on modules.
NO_MODULES_DEP = {"otlp-exporter", "node-platform", "node-ebpf"}


def main() -> int:
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1"], text=True
        )
    )
    members = {p["name"] for p in meta["packages"] if p["id"] in meta["workspace_members"]}

    # Dependency graph between workspace members: name -> {depended-on members}
    internal: dict[str, set[str]] = {name: set() for name in members}
    for pkg in meta["packages"]:
        if pkg["name"] not in members:
            continue
        for dep in pkg["dependencies"]:
            if dep["name"] in internal:
                internal[pkg["name"]].add(dep["name"])

    violations: list[str] = []

    # 1. core must not depend on any workspace crate.
    for dep in sorted(internal[CORE]):
        violations.append(f"{CORE} -> {dep}: core must not depend on any workspace crate")

    # 2. core must not depend on infrastructure crates (all dep kinds).
    core_pkg = next(p for p in meta["packages"] if p["name"] == CORE)
    for dep in core_pkg["dependencies"]:
        if dep["name"] in INFRA:
            violations.append(f"{CORE} -> {dep['name']}: core must not depend on infrastructure")

    # 3. transport/support must not depend on modules.
    for pkg in sorted(NO_MODULES_DEP):
        if MODULES in internal[pkg]:
            violations.append(f"{pkg} -> {MODULES}: transport/support must not depend on modules")

    print("workspace dependency graph:")
    for pkg in sorted(internal):
        targets = sorted(internal[pkg]) or ["(none)"]
        print(f"  {pkg} -> {', '.join(targets)}")

    if violations:
        print("dependency direction violations:")
        for violation in violations:
            print(f"  - {violation}")
        return 1

    print("dependency direction OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
