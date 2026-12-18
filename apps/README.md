# Apps

This directory contains the thin user-facing shells:

- `wallet/` for:
  - `sp-client`, the developer/test wallet that talks to `sp-ledger`
  - `tzel-wallet`, the wallet of the Tezos X zone
  - `tzel-detect`, the watch-only detection service companion
- `ledger/` for `sp-ledger`
- `prover/` for `reprove`
- `demo/` for the standalone demo binary

The shells are intentionally kept outside the implementation directories so
they stay separate from any particular language. Today they call the shared
Rust service crate directly; if a real alternate backend is added later, the
app surface can be factored around that concrete need rather than a placeholder
adapter layer.

## `tzel-wallet` and the zone

`tzel-wallet` keeps its transport to the zone in `wallet/src/zone.rs`:

- **Reads** go through the `ZoneState` trait. Its implementation reads the
  zone's durable storage (`/tzel/state/...`) with the EVM node's
  `stateValue` and `stateSubkeys` JSON-RPC methods, which a node serves on
  its private endpoint only, so the wallet needs a node its user runs.
  Encrypted notes are not kept in the zone's state: a sync reads the
  receipts (`/common_world_state/tzel/current_receipts`) of every block
  that grew the note tree, so that node must keep the state of past blocks.
- **Submission** publishes the operation's payload on the DAL
  (`PayloadPublisher`; `OctezDalPublisher` uses a DAL node and an
  `octez-client` key) and sends the operation with `tzel_sendRawOperation`
  (`ZoneSubmitter`), retrying while the sequencer waits for the payload's
  attestation.
- **Deposits** are EVM transactions to the runtime gateway. The wallet holds
  no public-account key: `tzel-wallet deposit` saves the pending pool and
  prints the call (a `cast send` command, or JSON with `--json`).

A profile is saved next to the wallet:

```bash
tzel-wallet --wallet alice.json profile init \
  --rpc-url http://127.0.0.1:8545 \
  --state-rpc-url http://127.0.0.1:8546 \
  --producer-fee 1000 --producer-address producer-address.json \
  --dal-node-url http://127.0.0.1:10732 --dal-slot 4 --dal-slot 5 \
  --dal-source-alias publisher --octez-node-endpoint http://127.0.0.1:8732
```

Without the `--dal-*` options the wallet can sync and read balances but not
submit operations.
