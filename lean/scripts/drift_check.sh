#!/usr/bin/env bash
#
# lean/scripts/drift_check.sh — fail if any modeled circuit source file's
# SHA-256 differs from the pin in lean/MANIFEST.toml. CI runs this on every
# change to lean/** or to the leanVM pin.
#
# The circuit sources live in the trilitech/leanVM fork. The script fetches
# the commit named in MANIFEST.toml's [leanvm] table and hashes the files at
# that commit. It also checks that this commit is the leanVM rev pinned in
# the root Cargo.toml, so the Lean model tracks the code TzEL builds.
#
# PENDING MIGRATION ([migration] status = "pending" in MANIFEST.toml): TzEL
# now builds the zkDSL guest circuit/guests/tzel.py, which the Lean model
# does not describe yet. The script then skips the Cargo.toml comparison,
# still checks the old pins (the Lean model's own reference), checks the
# [[pending]] pins of the new circuit sources in this repository, and prints
# a PENDING MIGRATION banner.
#
# Drift means the circuit source moved out of sync with its Lean mirror.
# Resolving it requires (a) re-reading the affected Lean Impl mirror(s) and
# updating them (and the proofs) if the change had semantic impact, and
# (b) bumping the SHA in lean/MANIFEST.toml in the same commit.

set -euo pipefail

manifest="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)/../MANIFEST.toml"
repo_root="$(git rev-parse --show-toplevel)"

checkout="$(mktemp -d)"
trap 'rm -rf -- "$checkout"' EXIT

python3 - "$manifest" "$repo_root" "$checkout" <<'PY'
import hashlib
import subprocess
import sys
import tomllib

manifest_path, repo_root, checkout = sys.argv[1:4]
with open(manifest_path, "rb") as f:
    data = tomllib.load(f)
with open(f"{repo_root}/Cargo.toml", "rb") as f:
    cargo = tomllib.load(f)

repo = data["leanvm"]["repo"]
rev = data["leanvm"]["rev"]
pending = data.get("migration", {}).get("status") == "pending"

pinned = cargo["workspace"]["dependencies"].get("leanvm", {})
if not pending and (pinned.get("git") != repo or pinned.get("rev") != rev):
    print("PIN MISMATCH: lean/MANIFEST.toml [leanvm] does not match the leanvm")
    print("dependency in the root Cargo.toml.")
    print(f"  MANIFEST.toml: {repo} @ {rev}")
    print(f"  Cargo.toml:    {pinned.get('git')} @ {pinned.get('rev')}")
    sys.exit(1)

def git(*args):
    return subprocess.run(
        ["git", "-C", checkout, *args], check=True, capture_output=True
    ).stdout

git("init", "-q")
git("remote", "add", "origin", repo)
git("fetch", "-q", "--depth", "1", "origin", rev)

mirrors = data.get("mirror", [])
failures = []
for entry in mirrors:
    rel_path = entry["source"]
    actual = hashlib.sha256(git("show", f"{rev}:{rel_path}")).hexdigest()
    if actual != entry["sha256"]:
        failures.append((rel_path, entry["sha256"], actual, entry["lean"]))

for entry in data.get("pending", []) if pending else []:
    rel_path = entry["source"]
    with open(f"{repo_root}/{rel_path}", "rb") as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    if actual != entry["sha256"]:
        failures.append((rel_path, entry["sha256"], actual, ["(none yet: migration pending)"]))

if pending:
    print("PENDING MIGRATION: the Lean model describes the RISC-V guest of")
    print(f"{repo} @ {rev[:12]}, not the zkDSL guest TzEL builds")
    print("(circuit/guests/tzel.py, circuit/HASHES.md). Its [Impl] theorems are")
    print("not about the shipped circuit until the mirrors are ported.")
    print()

if failures:
    print("DRIFT DETECTED — circuit source changed since lean/MANIFEST.toml was last")
    print("updated; the Lean model may no longer reflect the circuit it claims to model.")
    print(f"(leanVM {repo} @ {rev})")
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

print(f"OK: all {len(mirrors)} circuit source / Lean mirror pins match (leanVM @ {rev[:12]}).")
if pending:
    print(f"OK: all {len(data.get('pending', []))} pending-migration pins match.")
PY
