# TzEL rollup kernel MVP

This crate is a Tezos smart-rollup kernel scaffold for TzEL.

Scope:
- raw WASM host-function bindings
- shared-ledger integration through `tzel-core`
- verifier-only proof checks through `tzel-verifier`
- durable storage for inbox accounting plus path-addressed rollup state
- host-mock unit tests for the kernel loop

The kernel consumes Tezos Data Encoding inbox messages and records:
- total inbox message count
- total inbox bytes seen
- last inbox message level/id
- last inbox payload

Supported message kinds:
- L1 internal `Transfer` carrying a bridge ticket (credits the
  per-pool aggregated balance keyed by `(asset_id, pubkey_hash)` where
  `pubkey_hash = H_pubkey(auth_domain, auth_root, auth_pub_seed, blind)`
  is parsed from the ticket's `deposit:<hex(pubkey_hash)>` recipient
  string and `asset_id` is determined by the ticketer KT1 that emitted
  the L1 ticket; multiple tickets from the same ticketer to the same
  recipient aggregate)
- `shield` (debit the asset pool by `v` and, for FA2 shields,
  ALSO debit the user's `(ASSET_TEZ, pubkey_hash)` pool by `fee + producer_fee`;
  for tez shields the same asset pool is debited the full
  `v + fee + producer_fee`. Appends the recipient note plus a
  DAL-producer fee note (always tez). The proof verifies an in-circuit
  LMS signature under the recipient's auth tree, binding the entire
  shield request including `asset_new`.)
- `transfer` (shielded transfer inside the rollup, creating up to 4
  output notes — recipient, up to two change notes (one per asset under
  the multiasset 2-accumulator design), and a DAL-producer fee note —
  while burning the protocol fee)
- `unshield` (consume one or more shielded notes, append up to two change
  notes and a DAL-producer fee note, queue a withdrawal record for
  `(asset_pub, v_pub, recipient)`, and emit an L1 outbox withdrawal
  payload directly via `ticketer_for_asset(asset_pub)` — there is no
  separate transparent-balance step)
- `configure_verifier` / `configure_bridge` (signed administrative
  messages installing the verifier config and bridge ticketer)

These messages are applied through the shared Rust transition logic in `core/`.

The kernel does not keep the full ledger as one serialized blob. It stores:
- note records under append-only per-index paths
- the commitment-tree append frontier and current root
- valid-root membership markers
- nullifier membership markers
- per-pool aggregated deposit balances keyed by `(asset_id, pubkey_hash)`.
  The same `pubkey_hash` may host distinct pools for tez and one or more
  FA2 assets simultaneously (FA2 shields rely on the dual-pool layout to
  fund the producer-fee tez note from the user's tez pool). A pool whose
  balance reaches zero is removed (best-effort delete via empty value).
- queued withdrawals under append-only per-index paths
- the configured bridge ticketer (one-shot; reconfiguration is
  rejected once set)
- the verifier config (`auth_domain`, program hashes); also one-shot.

The current POC kernel uses a simple congestion fee policy for private
transactions:

- floor: `100000` mutez
- first two accepted private transactions per inbox level pay that floor
- each additional accepted private transaction at that same level doubles the
  required burn fee
- the doubling schedule is capped after 6 steps
- when the inbox level advances, the required fee resets to the floor

Durable storage paths:
- `/tzel/v1/stats/raw_input_count`
- `/tzel/v1/stats/raw_input_bytes`
- `/tzel/v1/state/last_input_level`
- `/tzel/v1/state/last_input_id`
- `/tzel/v1/state/last_input_len`
- `/tzel/v1/state/last_input_payload`
- `/tzel/v1/state/fees/*`
- `/tzel/v1/state/auth_domain`
- `/tzel/v1/state/tree/*`
- `/tzel/v1/state/notes/*`
- `/tzel/v1/state/roots/*`
- `/tzel/v1/state/nullifiers/*`
- `/tzel/v1/state/deposits/balance/<hex(pubkey_hash)>` — u64 balance
  for the named pool. Empty value or absent key means "no funds".
- `/tzel/v1/state/shields/applied_cm/<hex(client_cm)>` — single-byte
  marker recording that a shield with this `client_cm` has been
  applied. Replay protection.
- `/tzel/v1/state/withdrawals/*`
- `/tzel/v1/state/bridge/ticketer`
- `/tzel/v1/state/verifier_config.bin`
- `/tzel/v1/state/last_result.bin`

This crate reuses the shared state-transition logic and verifies proofs
in-kernel without linking prover code.

Build the kernel WASM:

```bash
./scripts/build_rollup_kernel_release.sh
```

The resulting kernel is at:

```text
target/wasm32-unknown-unknown/release/tzel_rollup_kernel.wasm
```

That helper also generates or reuses rollup configuration-admin material under
`target/rollup-config-admin/` and bakes the derived public values into the
release kernel build.

For live bridge deposits, originate the rollup with a ticket-bearing parameter
type:

```text
(pair bytes (ticket (pair nat (option bytes))))
```

Originating it as plain `bytes` is sufficient for external messages, but it does
not allow the L1 ticketer contract to deliver ticket transfers into the inbox.
The minimal tez bridge contract validated for this flow lives at
`tezos/tez_bridge_ticketer.tz`.

Local Octez sandbox smokes:

```bash
TZEL_RUN_OCTEZ_ROLLUP_SANDBOX=1 \
  cargo test -p tzel-rollup-kernel --test octez_sandbox -- --ignored --nocapture
```

```bash
TZEL_RUN_OCTEZ_ROLLUP_SANDBOX_DAL=1 \
  cargo test -p tzel-rollup-kernel --test octez_sandbox_dal -- --ignored --nocapture
```

The DAL smoke requires `octez-dal-node` in addition to the normal sandbox
dependencies. It spins up a local node, baker, DAL node, rollup node, and
publishes both the signed config messages and the checked-in verified shield
fixture through DAL pointers, then waits for the rollup durable state to reflect
the configuration and shield.

```bash
TZEL_RUN_OCTEZ_ROLLUP_SANDBOX_AGGREGATION=1 \
  cargo test -p tzel-rollup-kernel --test octez_sandbox_dal octez_sandbox_aggregation_e2e \
  -- --ignored --nocapture
```

The aggregation end-to-end test (`scripts/octez_rollup_sandbox_aggregation_e2e.sh`)
runs the same sandbox plus `tzel-operator --aggregate` and two `tzel-wallet`s.
Both wallets shield at the same time, then send to each other at the same
time. The test checks that the operator published each pair as one DAL batch,
and that the kernel applied both members of each batch. The kernel is the
sandbox build with the `aggregation` feature: it checks each batch's members
and statements but not the root's tree proof, which does not fit one PVM
kernel run yet (`specs/aggregation.md`). The operator verifies every leaf
proof and proves a real root.

You can then strip it and run it with the Octez smart-rollup debugger as
described in the Tezos smart-rollup tutorial.
