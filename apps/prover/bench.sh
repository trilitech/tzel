#!/bin/bash
set -e

# Usage: ./apps/prover/bench.sh
# Proves each case with `reprove` (zero-knowledge, rate 1/16) and prints
# its prove and verify times, proof size and peak RSS.

cd "$(dirname "$0")/../.."

cargo build --release -p tzel-prover-app --bin reprove 2>&1 | tail -1
cargo build --release -p tzel-services --bin gen-proof-bench-args 2>&1 | tail -1
REPROVE_BIN="target/release/reprove"
GEN_ARGS_BIN="target/release/gen-proof-bench-args"

CASES=(
  "Shield|shield|shield|"
  "Unshield (N=1)|unshield|unshield|1"
  "Unshield (N=5)|unshield|unshield|5"
  "Join (N=2)|transfer|transfer|2"
  "Split (N=1)|transfer|transfer|1"
  "Consolidate (N=5)|transfer|transfer|5"
)

fmt_kb() { echo "$(( $1 / 1024 ))"; }
fmt_gb() { echo "$(( $1 / 1048576 )).$(( ($1 % 1048576) * 10 / 1048576 ))"; }

declare -a PROVES VERIFY_TIMES PROOF_SIZES PEAK_MEMS
for i in "${!CASES[@]}"; do
    IFS="|" read -r label executable kind n_inputs <<<"${CASES[$i]}"
    echo "[$label]"
    args_file=$(mktemp)
    # shellcheck disable=SC2086 # n_inputs is empty for the shield
    "$GEN_ARGS_BIN" "$kind" $n_inputs > "$args_file"
    OUTPUT=$("$REPROVE_BIN" "$executable" --arguments-file "$args_file" 2>&1)
    rm -f "$args_file"
    field() { echo "$OUTPUT" | grep "^$1=" | cut -d= -f2; }
    PROVES[$i]=$(field prove_ms)
    VERIFY_TIMES[$i]=$(field verify_ms)
    PROOF_SIZES[$i]=$(field proof_bytes)
    PEAK_MEMS[$i]=$(field peak_rss_kb)
done

echo ""
printf "  %-18s %10s %8s %10s %10s\n" "Operation" "Prove" "Verify" "Proof" "Peak RSS"
for i in "${!CASES[@]}"; do
    printf "  %-18s %8sms %6sms %7sKB %7sGB\n" \
        "$(echo "${CASES[$i]}" | cut -d'|' -f1)" "${PROVES[$i]}" "${VERIFY_TIMES[$i]}" \
        "$(fmt_kb "${PROOF_SIZES[$i]}")" "$(fmt_gb "${PEAK_MEMS[$i]}")"
done
