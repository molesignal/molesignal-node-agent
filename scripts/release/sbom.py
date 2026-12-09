#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Release metadata for molesignal-node-agent, generated from the locked
# dependency graph and the BPF sources:
#
#   sbom.cdx.json          CycloneDX 1.5 SBOM: the agent, every crate in the
#                          `node-agent` build graph (license, purl, checksum
#                          from Cargo.lock) and every embedded BPF program
#                          (source sha256, license from its SEC("license")).
#   THIRD_PARTY_NOTICES    crates grouped by license expression.
#   bpf-provenance.json    BPF sources, their hashes and licenses, and the
#                          toolchain that compiled them (clang, bpftool,
#                          libbpf-sys, target arch).
#
# usage: sbom.py <out-dir> <target-triple>
# Run from the repository root (needs cargo; clang/bpftool are probed only).

import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
import uuid

OUT, TARGET = sys.argv[1], sys.argv[2]
ROOT = os.getcwd()
BPF_DIR = os.path.join(ROOT, "crates/support/node-ebpf/bpf")


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build_graph(metadata):
    """Packages reachable from node-agent through normal/build deps."""
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    packages = {p["id"]: p for p in metadata["packages"]}
    root = next(p["id"] for p in metadata["packages"] if p["name"] == "node-agent")
    seen, stack = set(), [root]
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        for dep in nodes[pid]["deps"]:
            kinds = {k["kind"] for k in dep["dep_kinds"]}
            if kinds & {None, "build"}:
                stack.append(dep["pkg"])
    return [packages[p] for p in sorted(seen) if p != root], packages[root]


def lock_checksums():
    with open(os.path.join(ROOT, "Cargo.lock"), "rb") as f:
        lock = tomllib.load(f)
    return {
        (p["name"], p["version"]): p["checksum"]
        for p in lock.get("package", [])
        if "checksum" in p
    }


def bpf_programs():
    out = []
    for name in sorted(os.listdir(BPF_DIR)):
        if not name.endswith(".bpf.c"):
            continue
        path = os.path.join(BPF_DIR, name)
        with open(path) as f:
            source = f.read()
        lic = re.search(r'SEC\("license"\)\s*=\s*"([^"]+)"', source)
        out.append({
            "name": name[: -len(".bpf.c")],
            "source": os.path.relpath(path, ROOT),
            "sha256": sha256(path),
            "license": lic.group(1) if lic else None,
        })
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    metadata = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked"))
    crates, agent = build_graph(metadata)
    # A release build versions everything after the MoleSignal product version.
    agent = {**agent, "version": os.environ.get("PRODUCT_VERSION") or agent["version"]}
    sums = lock_checksums()
    bpf = bpf_programs()
    libbpf_sys = next((c["version"] for c in crates if c["name"] == "libbpf-sys"), None)

    components = []
    for c in crates:
        comp = {
            "type": "library",
            "name": c["name"],
            "version": c["version"],
            "purl": f"pkg:cargo/{c['name']}@{c['version']}",
            "licenses": [{"expression": c.get("license") or "NOASSERTION"}],
        }
        checksum = sums.get((c["name"], c["version"]))
        if checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components.append(comp)
    for p in bpf:
        components.append({
            "type": "file",
            "name": f"bpf/{p['name']}",
            "hashes": [{"alg": "SHA-256", "content": p["sha256"]}],
            "licenses": [{"expression": (p["license"] or "NOASSERTION").replace("Dual MIT/GPL", "MIT OR GPL-2.0-only")}],
        })
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0")) or int(datetime.datetime.now().timestamp())
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, agent['version'] + TARGET + str(epoch))}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": "molesignal-node-agent",
                "version": agent["version"],
                "licenses": [{"expression": agent.get("license") or "NOASSERTION"}],
                "properties": [{"name": "target", "value": TARGET}],
            },
        },
        "components": components,
    }
    with open(os.path.join(OUT, "sbom.cdx.json"), "w") as f:
        json.dump(sbom, f, indent=2, sort_keys=True)

    by_license = {}
    for c in crates:
        by_license.setdefault(c.get("license") or "NOASSERTION", []).append(f"{c['name']} {c['version']}")
    with open(os.path.join(OUT, "THIRD_PARTY_NOTICES"), "w") as f:
        f.write(f"molesignal-node-agent {agent['version']} ({agent.get('license')})\n")
        f.write("Embedded BPF programs: " + ", ".join(sorted({p["license"] or "?" for p in bpf})) + "\n\n")
        f.write("Rust crates in the build graph (normal and build dependencies), by license:\n")
        for lic in sorted(by_license):
            f.write(f"\n== {lic} ==\n")
            f.writelines(f"{name}\n" for name in sorted(by_license[lic]))

    provenance = {
        "agent_version": agent["version"],
        "target": TARGET,
        "toolchain": {
            "clang": run("clang", "--version").splitlines()[0] if run("clang", "--version") else None,
            "bpftool": run("bpftool", "version").splitlines()[0] if run("bpftool", "version") else None,
            "libbpf_sys": libbpf_sys,
            "rustc": run("rustc", "--version"),
        },
        "cargo_lock_sha256": sha256(os.path.join(ROOT, "Cargo.lock")),
        "programs": bpf,
    }
    with open(os.path.join(OUT, "bpf-provenance.json"), "w") as f:
        json.dump(provenance, f, indent=2, sort_keys=True)
    print(f"{len(crates)} crates, {len(bpf)} BPF programs -> {OUT}")


if __name__ == "__main__":
    main()
