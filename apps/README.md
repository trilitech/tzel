# Apps

This directory contains the thin user-facing shells:

- `wallet/` for:
  - `tzel-wallet`, the wallet of the Tezos X zone
  - `tzel-detect`, the watch-only detection service companion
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

### One wallet, one host

A wallet signs with LM-OTS one-time keys: signing twice with one key lets
anyone forge a spend. The wallet records the next key of every address in
the wallet file, in a sidecar next to it (`<wallet>.xmss-floor`), and in a
host-wide floor (`$TZEL_WALLET_STATE_DIR`, else `$XDG_STATE_HOME/tzel`, else
`~/.local/state/tzel`), and signs from the highest. That host-wide directory
also holds a random install ID, which every save writes into the sidecar. A
wallet whose sidecar names another host's ID (its directory restored from a
backup onto another machine, or copied there), or that has signed but has
no host-wide floor here, is treated as restored: every address skips a
random 512 to 2048 keys before it signs again.

**Never share a wallet directory between machines through a sync service**
(Dropbox, Syncthing, a network share). Each switch of machine burns up to
2048 keys of every address (an address has 32,768), and two machines
signing before the folder has synced can still reuse a key. Use the wallet
from one machine; to move it, stop using it on the old one first.

### Pending spends

A submitted transfer or unshield locks its notes until a sync sees it
applied. The zone writes receipts for applied operations only, so an
operation it refused, or one that never reached a block, leaves no trace;
`sync` gives such a spend up, and its notes are selectable again, once its
proof's root has left the zone's root-validity window (172,800 blocks, plus a
margin of 1,000) without the operation being applied, or as soon as another
operation spends one of its notes. `tzel-wallet abandon-pending` lists the
pending spends, and `abandon-pending <N> --yes` gives one up by hand. A spend
given up could still be forced in through the L1 delayed inbox by anyone
holding its bytes; it cannot double-spend (a new spend of the same notes and
the old one share nullifiers, and only the first applied counts), but the
payment it makes may still happen.
