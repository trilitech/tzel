#!/usr/bin/env bash
# End-to-end test of proof aggregation on a local Octez sandbox:
#
#   wallets --HTTP--> tzel-operator --aggregate --DAL--> DAL node
#           --L1 pointer--> rollup node --> WASM kernel (feature aggregation)
#
# Two wallets (alice, bob) each deposit and shield at the same time, then each
# sends to the other at the same time. The operator (batches of two) must
# aggregate each pair into one tree proof and publish it as one DAL batch, and
# the kernel must apply both members of each batch.
#
# The kernel is the sandbox build (TZEL_INSECURE_SANDBOX=1): it checks each
# batch's statements and members but not the root's tree proof, which takes
# several times one PVM kernel run until the tree verifier commits to its
# fixed tables (specs/aggregation.md, Go/no-go). The operator still verifies
# every leaf proof and proves a real root, and a lone transaction is verified
# in full by the kernel.
#
# Reuses the sandbox helpers of octez_rollup_sandbox_dal_smoke.sh.
set -Eeuo pipefail
shopt -s inherit_errexit

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export TZEL_OCTEZ_DAL_SANDBOX_DIR="${TZEL_OCTEZ_DAL_SANDBOX_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/tzel-aggregation-e2e.XXXXXX")}"
# shellcheck source=scripts/octez_rollup_sandbox_dal_smoke.sh
source "${ROOT}/scripts/octez_rollup_sandbox_dal_smoke.sh"

OPERATOR_LOG="${LOG_DIR}/tzel-operator.log"
BAKER_LOG="${LOG_DIR}/baker.log"
OPERATOR_TOKEN_FILE="${WORKDIR}/operator-token"
OPERATOR_URL="http://127.0.0.1:${OPERATOR_PORT}"
WALLETS_DIR="${WORKDIR}/wallets"
BIN_DIR="${ROOT}/target/release"
DEPOSIT_MUTEZ="${TZEL_E2E_DEPOSIT_MUTEZ:-10000000}"
SEND_MUTEZ="${TZEL_E2E_SEND_MUTEZ:-1000000}"
DAL_FEE_MUTEZ="${TZEL_E2E_DAL_FEE_MUTEZ:-1000}"
POLLS="${TZEL_E2E_MAX_POLLS:-240}"

aggregation_cleanup() {
  local code=$?
  for pid in "${OPERATOR_PID:-}" "${BAKER_PID:-}"; do
    if [[ -n "${pid}" ]]; then
      kill "${pid}" >/dev/null 2>&1 || true
      wait "${pid}" >/dev/null 2>&1 || true
    fi
  done
  if [[ "${code}" != "0" ]]; then
    echo "--- last operator log lines ---" >&2
    tail -n 40 "${OPERATOR_LOG}" >&2 2>/dev/null || true
    TZEL_OCTEZ_SANDBOX_PRESERVE=1
    PRESERVE=1
  fi
  (exit "${code}")
  cleanup
}

build_e2e_binaries() {
  # The sandbox kernel with aggregation; native helper tools.
  TZEL_INSECURE_SANDBOX=1 TZEL_ROLLUP_KERNEL_CARGO_ARGS="--features aggregation" \
    build_kernel_and_tools
  cargo build -q --release \
    -p tzel-services --bin tzel-operator \
    -p tzel-wallet-app --bin tzel-wallet --bin sp-client \
    -p tzel-prover-app --bin reprove
}

# Bake a block every second, with DAL attestations, until killed: the
# operator and the wallets wait for inclusion and attestation on their own.
start_baker() {
  (
    while true; do
      bake_block with-dal || echo "bake failed" >&2
      sleep 1
    done
  ) >"${BAKER_LOG}" 2>&1 &
  BAKER_PID=$!
}

start_operator() {
  head -c 32 /dev/urandom | xxd -ps -c 0 > "${OPERATOR_TOKEN_FILE}"
  "${BIN_DIR}/tzel-operator" \
    --listen "127.0.0.1:${OPERATOR_PORT}" \
    --source-alias operator \
    --state-dir "${OPERATOR_STATE_DIR}" \
    --octez-client-dir "${CLIENT_DIR}" \
    --octez-node-endpoint "${NODE_ENDPOINT}" \
    --dal-node-endpoint "${DAL_ENDPOINT}" \
    --octez-protocol "${ALPHA_HASH}" \
    --bearer-token-file "${OPERATOR_TOKEN_FILE}" \
    --reconcile-interval-secs 1 \
    --required-dal-fee "${DAL_FEE_MUTEZ}" \
    --dal-fee-view-material "${WALLETS_DIR}/producer.view.json" \
    --dal-fee-address-index "${PRODUCER_ADDRESS_INDEX}" \
    --aggregate \
    --rollup-node-endpoint "${ROLLUP_ENDPOINT}" \
    --aggregate-max-batch 2 \
    --aggregate-max-wait-secs 600 \
    >"${OPERATOR_LOG}" 2>&1 &
  OPERATOR_PID=$!
  wait_for "tzel-operator" 60 curl -fsS "${OPERATOR_URL}/healthz"
}

wallet() {
  local name="$1"
  shift
  "${BIN_DIR}/tzel-wallet" --wallet "${WALLETS_DIR}/${name}.wallet" \
    --reprove-bin "${BIN_DIR}/reprove" "$@"
}

init_wallet() {
  local name="$1"
  local source_alias="$2"
  local rollup_address="$3"
  local ticketer_address="$4"
  wallet "${name}" init >/dev/null
  wallet "${name}" profile init-shadownet \
    --rollup-node-url "${ROLLUP_ENDPOINT}" \
    --rollup-address "${rollup_address}" \
    --bridge-ticketer "${ticketer_address}" \
    --dal-fee "${DAL_FEE_MUTEZ}" \
    --dal-fee-address "${WALLETS_DIR}/producer.address.json" \
    --operator-url "${OPERATOR_URL}" \
    --operator-bearer-token "$(cat "${OPERATOR_TOKEN_FILE}")" \
    --source-alias "${source_alias}" \
    --public-account "${name}" \
    --octez-client-bin "$(command -v octez-client)" \
    --octez-client-dir "${CLIENT_DIR}" \
    --octez-node-endpoint "${NODE_ENDPOINT}" \
    --octez-protocol "${ALPHA_HASH}" >/dev/null
}

poll() {
  local description="$1"
  shift
  local i
  for ((i = 0; i < POLLS; i++)); do
    if "$@"; then
      return 0
    fi
    sleep 1
  done
  echo "timed out: ${description}" >&2
  return 1
}

deposit_balance_at_least() {
  local name="$1" expected="$2" balance
  balance="$(wallet "${name}" balance 2>/dev/null \
    | sed -n 's/^Deposit pools: [0-9][0-9]* funded, total balance \([0-9][0-9]*\) mutez.*$/\1/p' | tail -n1)"
  [[ -n "${balance}" && "${balance}" -ge "${expected}" ]]
}

private_available_at_least() {
  local name="$1" expected="$2" available
  wallet "${name}" sync >/dev/null 2>&1 || return 1
  available="$(wallet "${name}" balance 2>/dev/null | sed -n 's/^Private available: //p' | tail -n1)"
  [[ -n "${available}" && "${available}" =~ ^[0-9]+$ && "${available}" -ge "${expected}" ]]
}

private_available() {
  local name="$1"
  wallet "${name}" sync >/dev/null 2>&1
  wallet "${name}" balance | sed -n 's/^Private available: //p' | tail -n1
}

submission_status() {
  local name="$1" id="$2"
  wallet "${name}" status --submission-id "${id}" 2>/dev/null | sed -n 's/^Status: \([a-z0-9_]*\).*/\1/p' | tail -n1
}

submission_done() {
  local name="$1" id="$2" status
  status="$(submission_status "${name}" "${id}")"
  if [[ "${status}" == "failed" ]]; then
    echo "submission ${id} failed" >&2
    wallet "${name}" status --submission-id "${id}" >&2 || true
    exit 1
  fi
  [[ "${status}" == "submitted_to_l1" ]]
}

submission_id_of() {
  sed -n 's/^Submission id: //p' "$1" | tail -n1
}

# The operator's state: the batch that carries both submissions, published
# as one DAL batch and submitted to L1, and no member published alone.
assert_batched_together() {
  local a="$1" b="$2" label="$3"
  python3 - "${OPERATOR_STATE_DIR}/submissions" "${a}" "${b}" "${label}" <<'PY'
import json, pathlib, sys

state, a, b, label = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
subs = {p.stem: json.loads(p.read_text()) for p in state.glob("*.json")}

def batch_id(member):
    meta = subs[member].get("batch") or {}
    if meta.get("role") != "member" or not meta.get("batch_id"):
        sys.exit(f"{label}: {member} was not batched: {meta} ({subs[member]['submission']['status']})")
    return meta["batch_id"]

ba, bb = batch_id(a), batch_id(b)
if ba != bb:
    sys.exit(f"{label}: {a} and {b} are in different batches {ba}, {bb}")
batch = subs[ba]
sub = batch["submission"]
if sub["kind"] != "batch" or sub["status"] != "submitted_to_l1":
    sys.exit(f"{label}: batch {ba} is {sub['kind']} {sub['status']}")
if sorted(batch["batch"]["members"]) != sorted([a, b]):
    sys.exit(f"{label}: batch {ba} lists {batch['batch']['members']}")
chunks = sub.get("dal_chunks") or []
print(f"{label}: batch {ba}, {sub['payload_len']} bytes over {len(chunks)} DAL slot(s)")
PY
}

main_aggregation() {
  require_commands
  prepare_workdir
  mkdir -p "${WALLETS_DIR}"
  trap on_err ERR
  trap aggregation_cleanup EXIT
  prepare_client_material
  init_node
  start_node
  activate_alpha
  build_e2e_binaries

  local attester_profiles
  attester_profiles="$(printf '%s,%s,%s,%s,%s' \
    "$(bootstrap_public_key_hash bootstrap1)" \
    "$(bootstrap_public_key_hash bootstrap2)" \
    "$(bootstrap_public_key_hash bootstrap3)" \
    "$(bootstrap_public_key_hash bootstrap4)" \
    "$(bootstrap_public_key_hash bootstrap5)")"
  start_dal_node "${attester_profiles}"

  local rollup_address ticketer_address
  rollup_address="$(originate_rollup)"
  ticketer_address="$(originate_ticketer)"
  start_rollup_node "${rollup_address}"

  # Configure the verifier and the bridge, as in the DAL smoke test.
  local fixture_fields
  fixture_fields="$(extract_fixture_fields "$(fixture_metadata)")"
  mapfile -t fixture_lines <<<"${fixture_fields}"
  "${ROOT}/target/debug/octez_kernel_message" raw-configure-verifier \
    "${fixture_lines[0]}" "${fixture_lines[1]}" "${fixture_lines[2]}" "${fixture_lines[3]}" \
    | xxd -r -p > "${WORKDIR}/configure-verifier.bin"
  "${ROOT}/target/debug/octez_kernel_message" raw-configure-bridge "${ticketer_address}" \
    | xxd -r -p > "${WORKDIR}/configure-bridge.bin"
  publish_payload_via_dal_and_inject_pointer "${rollup_address}" configure-verifier "${WORKDIR}/configure-verifier.bin"
  publish_payload_via_dal_and_inject_pointer "${rollup_address}" configure-bridge "${WORKDIR}/configure-bridge.bin"
  await_bridge_ticketer "${ticketer_address}"

  # The DAL fee goes to a third wallet's address; the operator holds its
  # view material to check that each transaction pays it.
  local producer="${WALLETS_DIR}/producer.wallet" receive_out
  "${BIN_DIR}/tzel-wallet" --wallet "${producer}" init >/dev/null
  receive_out="$("${BIN_DIR}/tzel-wallet" --wallet "${producer}" receive)"
  PRODUCER_ADDRESS_INDEX="$(sed -n 's/^Address #\([0-9]*\).*/\1/p' <<<"${receive_out}" | head -n1)"
  tail -n +2 <<<"${receive_out}" > "${WALLETS_DIR}/producer.address.json"
  "${BIN_DIR}/sp-client" --wallet "${producer}" export-view --out "${WALLETS_DIR}/producer.view.json"

  start_baker
  start_operator
  init_wallet alice bootstrap4 "${rollup_address}" "${ticketer_address}"
  init_wallet bob bootstrap5 "${rollup_address}" "${ticketer_address}"

  # Deposits, one after the other (the two sources are distinct accounts).
  local name hashes=()
  for name in alice bob; do
    local out
    out="$(wallet "${name}" deposit --amount "${DEPOSIT_MUTEZ}")"
    hashes+=("$(awk '/Submitted L1 bridge deposit/ {print $NF}' <<<"${out}")")
  done
  for name in alice bob; do
    poll "${name}'s deposit" deposit_balance_at_least "${name}" "${DEPOSIT_MUTEZ}"
  done
  echo "deposits credited"

  # Shields, at the same time: one batch of two.
  local pa pb
  wallet alice shield --pubkey-hash "${hashes[0]}" >"${WORKDIR}/alice-shield.out" 2>&1 &
  pa=$!
  wallet bob shield --pubkey-hash "${hashes[1]}" >"${WORKDIR}/bob-shield.out" 2>&1 &
  pb=$!
  wait "${pa}" || { cat "${WORKDIR}/alice-shield.out" >&2; exit 1; }
  wait "${pb}" || { cat "${WORKDIR}/bob-shield.out" >&2; exit 1; }
  local alice_shield bob_shield
  alice_shield="$(submission_id_of "${WORKDIR}/alice-shield.out")"
  bob_shield="$(submission_id_of "${WORKDIR}/bob-shield.out")"
  poll "alice's shield" submission_done alice "${alice_shield}"
  poll "bob's shield" submission_done bob "${bob_shield}"
  assert_batched_together "${alice_shield}" "${bob_shield}" "shields"
  # Two shields, two notes each (the note and the DAL fee note).
  await_rollup_u64 "/tzel/v1/state/tree/size" 4 "both shields applied"
  poll "alice's shielded note" private_available_at_least alice "${SEND_MUTEZ}"
  poll "bob's shielded note" private_available_at_least bob "${SEND_MUTEZ}"
  echo "shield batch applied"

  # Transfers, at the same time: alice -> bob and bob -> alice.
  wallet alice receive | tail -n +2 > "${WALLETS_DIR}/alice.address.json"
  wallet bob receive | tail -n +2 > "${WALLETS_DIR}/bob.address.json"
  local alice_before bob_before
  alice_before="$(private_available alice)"
  bob_before="$(private_available bob)"
  wallet alice send --to "${WALLETS_DIR}/bob.address.json" --amount "${SEND_MUTEZ}" >"${WORKDIR}/alice-send.out" 2>&1 &
  pa=$!
  wallet bob send --to "${WALLETS_DIR}/alice.address.json" --amount "${SEND_MUTEZ}" >"${WORKDIR}/bob-send.out" 2>&1 &
  pb=$!
  wait "${pa}" || { cat "${WORKDIR}/alice-send.out" >&2; exit 1; }
  wait "${pb}" || { cat "${WORKDIR}/bob-send.out" >&2; exit 1; }
  local alice_send bob_send
  alice_send="$(submission_id_of "${WORKDIR}/alice-send.out")"
  bob_send="$(submission_id_of "${WORKDIR}/bob-send.out")"
  poll "alice's send" submission_done alice "${alice_send}"
  poll "bob's send" submission_done bob "${bob_send}"
  assert_batched_together "${alice_send}" "${bob_send}" "transfers"
  # Two transfers, four outputs each.
  await_rollup_u64 "/tzel/v1/state/tree/size" 12 "both transfers applied"

  # Each paid the other the same amount: each balance drops by its own fees
  # only, and each wallet sees the note it received.
  local alice_after bob_after
  alice_after="$(private_available alice)"
  bob_after="$(private_available bob)"
  echo "alice: ${alice_before} -> ${alice_after}; bob: ${bob_before} -> ${bob_after}"
  for pair in "${alice_before}:${alice_after}" "${bob_before}:${bob_after}"; do
    local before="${pair%%:*}" after="${pair##*:}"
    if (( after >= before || before - after >= SEND_MUTEZ )); then
      echo "unexpected balance change ${before} -> ${after}: the received note is missing" >&2
      exit 1
    fi
  done

  echo "octez rollup sandbox aggregation e2e passed"
  echo "rollup=${rollup_address}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main_aggregation "$@"
fi
