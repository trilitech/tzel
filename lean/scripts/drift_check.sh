#!/usr/bin/env bash
#
# lean/scripts/drift_check.sh — fail if any modeled circuit source file's
# SHA-256 differs from the pin in lean/MANIFEST.toml. CI runs this on every
# change to lean/** or to the leanVM guest / SDK sources.
#
# Drift means the circuit source moved out of sync with its Lean mirror.
# Resolving it requires (a) re-reading the affected Lean Impl mirror(s) and
# updating them (and the proofs) if the change had semantic impact, and
# (b) bumping the SHA in lean/MANIFEST.toml in the same commit.

set -euo pipefail

manifest="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)/../MANIFEST.toml"
repo_root="$(git rev-parse --show-toplevel)"

python3 - "$manifest" "$repo_root" <<'PY'
import hashlib
import sys
import tomllib

manifest_path, repo_root = sys.argv[1:3]
with open(manifest_path, "rb") as f:
    data = tomllib.load(f)

mirrors = data.get("mirror", [])
failures = []
for entry in mirrors:
    rel_path = entry["source"]
    with open(f"{repo_root}/{rel_path}", "rb") as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    if actual != entry["sha256"]:
        failures.append((rel_path, entry["sha256"], actual, entry["lean"]))

if failures:
    print("DRIFT DETECTED — circuit source changed since lean/MANIFEST.toml was last")
    print("updated; the Lean model may no longer reflect the circuit it claims to model.")
    print()
    for src, expected, actual, lean_files in failures:
        print(f"  {src}")
        print(f"    manifest SHA-256: {expected}")
        print(f"    current SHA-256:  {actual}")
        print(f"    Lean mirror(s):   {', '.join(lean_files)}")
    print()
    print("Action: re-read each affected Lean mirror against the new source, update")
    print("it (and the proofs) if the change had semantic impact, and bump the SHA in")
    print("lean/MANIFEST.toml in the same commit.")
    sys.exit(1)

print(f"OK: all {len(mirrors)} circuit source / Lean mirror pins match.")
PY
