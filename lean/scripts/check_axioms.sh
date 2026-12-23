#!/usr/bin/env bash
#
# lean/scripts/check_axioms.sh — fail unless every theorem listed in
# Tzel/Axioms.lean depends only on Lean's standard axioms
# (propext, Classical.choice, Quot.sound). Catches `sorry` (sorryAx) and
# `native_decide` (Lean.ofReduceBool) anywhere in their dependency cone.
# Also fails if any source file mentions sorry / admit / native_decide.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if grep -rnwE 'sorry|admit|native_decide' Tzel Conformance --include=*.lean | grep -v '^\S*:[0-9]*:\s*--' | grep -v 'Axioms.lean'; then
  echo "error: forbidden tactic found in sources" >&2
  exit 1
fi

expected=$(grep -c '^#print axioms' Tzel/Axioms.lean)
out=$(lake env lean Tzel/Axioms.lean 2>&1 | grep -E 'depends on axioms|does not depend on any axioms' || true)
got=$(printf '%s\n' "$out" | grep -c . || true)
printf '%s\n' "$out"
if [[ "$got" -ne "$expected" ]]; then
  echo "error: expected $expected axiom reports, got $got" >&2
  exit 1
fi
bad=$(printf '%s\n' "$out" | grep 'depends on axioms' | sed 's/.*\[//; s/\].*//' | tr ',' '\n' \
  | sed 's/ //g' | grep -v -x -e propext -e Classical.choice -e Quot.sound || true)
if [[ -n "$bad" ]]; then
  echo "error: non-standard axioms used: $bad" >&2
  exit 1
fi
echo "OK: $got theorems, standard axioms only."
