# TzEL

<img src="docs/pq.png" alt="TzEL" width="50%">

**Post-quantum private transactions with STARK proofs.**

> **WARNING: This project is under active development. Neither the cryptographic scheme nor the implementation should be assumed secure. Do not use for real value. See `specs/spec.md` for the protocol definition used by the code in this repository.**

Privacy on blockchains today relies on elliptic curve cryptography that quantum computers will break. TzEL replaces every elliptic curve with post-quantum alternatives — Keccak-256 hashing in the circuits (BLAKE2s client-side), FrodoKEM-976 unstructured-lattice encryption, LMS hash-based one-time spend authorization (RFC 8554 structure) verified inside the STARK, and STARK proofs from leanVM. Proofs are zero-knowledge (leanVM's zk mode, rate 1/16) and about 140 to 162 KiB.

TzEL is deployed as a **zone of Tezos X**: a runtime of the Tezos X kernel (`tezosx-tzel-runtime`, in the Tezos X repository) next to its Michelson and EVM runtimes. Users deposit tez from a public account of either runtime, transact privately inside the zone, and unshield to a Tezos or EVM account. This repository holds the protocol, the circuits, the proof verifier, the shared state-transition library the runtime links (`tzel-core`, `tzel-verifier`), the wallet, and the specs.

### Features

- **Post-quantum end-to-end.** No elliptic curves anywhere. Keccak-256 for commitments, nullifiers and every hash in the circuits (`circuit/HASHES.md`), FrodoKEM-976 for encrypted memos, LMS / LM-OTS one-time signatures (RFC 8554 structure over the Keccak hash layer) for spend authorization (verified inside the STARK), and hash-based STARKs (leanVM) for proofs.
- **~140-162 KiB zero-knowledge STARK proofs from leanVM.** The circuits are one zkDSL guest (`circuit/guests/tzel.py`) compiled for upstream [leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) (pinned by git revision in `Cargo.toml`) into 11 programs, one per operation and input count. The verifier checks each proof against the program compiled into it, with the transaction's sighash as public input. There is a single proof layer; no recursion or wrapping. Proofs are made in leanVM's zk mode, at rate 1/16.
- **Delegated proving with spend-bound authorization.** Outsource proof generation to an untrusted server. Each spend uses a fresh one-time hash-signature key from a Merkle tree, and the signature is verified inside the STARK, so the prover cannot redirect funds by changing outputs.
- **Fuzzy message detection.** FrodoKEM-based detection keys let a lightweight indexer flag likely-incoming transactions without being able to read them.
- **Diversified addresses.** Generate unlimited unlinkable addresses from a single master key.
- **1 KB encrypted memos.** End-to-end encrypted with FrodoKEM-976 + ChaCha20-Poly1305.
- **Flexible N->4 transfers.** Spend up to 5 notes in a single proof and produce a recipient, up to two change notes (one per asset under the multiasset 2-accumulator design), and a DAL-producer fee note without dummy notes.
- **Multiasset.** Notes carry an `asset_id`; the protocol, circuits and state transitions handle any number of assets, with fees always in tez. The on-chain commitment hides which asset a note carries, so rare-asset transactions blend with the common-asset crowd. The zone registers assets under `/tzel/state/asset/`; today only tez can be deposited, and token deposits are future work.
- **Aggregated batches (in progress).** User proofs are zero-knowledge, at rate 1/16; an aggregator folds a batch of them into plain leanVM proofs, one root per program, so the kernel verifies the roots instead of every proof (`specs/aggregation.md`, `aggregator/`). The zone does not take batches yet.

### How it works

A UTXO-based private transaction system where:
- **Deposits** credit an aggregated pool keyed by `(asset_id, pubkey_hash)` where `pubkey_hash = H(auth_domain, auth_root, auth_pub_seed, blind)`. A deposit is a call from a public account to the runtime's gateway (`http://tzel/deposit/<hex(pubkey_hash)>`, carrying tez); several deposits to the same pool add up. `shield` mints a recipient note and a producer-fee note. The burned fee and the producer fee are always tez. A tez shield debits `v + fee + producer_fee` from the `(ASSET_TEZ, pubkey_hash)` pool. A shield of another asset debits `v` from the `(asset_id, pubkey_hash)` pool and `fee + producer_fee` from the user's tez pool at the same `pubkey_hash`. The proof's in-circuit LMS signature, verified under the recipient's auth tree, binds the entire request payload — including the chosen asset — so a delegated prover cannot redirect funds.
- **Transfers** spend 1-5 private notes and create a recipient, up to two change notes, and a producer fee note (always tez)
- **Withdrawals** (unshield) destroy private notes and pay a public account of the zone, `tezos:<tz1|tz2|tz3|tz4|KT1>` or `ethereum:0x<address>`, creating a producer fee note plus optional change notes
- **Every operation burns a fee** priced in EVM gas at the block's base fee (`specs/tezosx-detailed.md` §9), and **creates a private producer-fee note** for whoever published its payload on the DAL (permanently tez, regardless of the transaction's primary asset)
- An operation travels in two parts: its public values go to the sequencer (`tzel_sendRawOperation`), and its **payload** (proof and encrypted notes) is published on the DAL
- Every spend is proven with a **zero-knowledge STARK** that verifies the **LMS signature inside the circuit** — the proof itself proves spend authorization

## Quick start

```bash
# Build everything
cargo build --release -p tzel-wallet-app -p tzel-ledger-app -p tzel-prover-app

# Run the ledger with proof verification (verified mode)
target/release/sp-ledger --port 8080 --reprove-bin target/release/reprove &

# Run the developer/test wallet harness. The shield path is zone-only
# (see `tzel-wallet shield --pubkey-hash <hex> --amount <v>` against a
# configured zone profile); the demo `sp-client` exposes scan, balance,
# transfer, and unshield against the standalone `sp-ledger`.
target/release/sp-client -w alice.json keygen
target/release/sp-client -w producer.json keygen
target/release/sp-client -w producer.json address | sed -n '2,$p' > producer-address.json
target/release/sp-client -w alice.json scan -l http://localhost:8080
target/release/sp-client -w alice.json balance

# Run the STARK proofs
./apps/prover/bench.sh
```

For deployment-oriented installs with standard paths instead of a workspace checkout:

- docs map: `docs/README.md`
- the wallet and its zone profile: `apps/README.md`
- prover layout: `ops/prover/README.md`
- watch-only detection service: `docs/wallet_detection_service.md`
- shared binary installer: `./scripts/install_tzel_binaries.sh --prefix /usr/local`

> **WARNING:** The ledger refuses to start unless you pass either `--reprove-bin` (verified STARK proofs) or `--trust-me-bro` (development only, no cryptographic verification). In verified mode it verifies each proof with the `reprove` binary (the leanVM prover and verifier from `apps/prover`; the binary and flag names predate leanVM) and checks that the proof's output preimage carries the expected `shield` / `transfer` / `unshield` program hash. `--trust-me-bro` is never appropriate for real value.
>
> **REFERENCE IMPLEMENTATION NOTE:** `sp-ledger` is a localhost demo / reference implementation of the proof, nullifier, root, commitment, pubkey_hash binding, deposit-pool, and memo-hash checks. Its `/deposit` endpoint credits an aggregated pool keyed by `pubkey_hash` and `/shield` debits one — both demo-only and unauthenticated, not appropriate for a real public endpoint. The wallet's primary shield path is `tzel-wallet shield --pubkey-hash <hex> --amount <v>` against a configured zone profile.
>
> **DEVELOPER WALLET NOTE:** `sp-client` is a developer/reference CLI used for local testing, demos, and integration flows. It persists plaintext secrets and wallet state in local JSON files and is not intended to be a hardened end-user wallet.

For local testing and fast integration loops, `--trust-me-bro` is useful: `sp-client` skips STARK proving and `sp-ledger` accepts unverified bundles so you can exercise the state-transition checks quickly. Keep that mode on localhost only and switch back to `--reprove-bin` for any path where proof verification actually matters.

## Architecture

```
+---------------------------------------------------------+
| User Wallet                                             |
|                                                         |
| master_sk --> Key Derivation --> Build Transaction      |
|              + LMS sign sighash        |                |
|                     +------------------+--------------+ |
|                     | Delegated Prover (untrusted)    | |
| witness data:       |                                 | |
| nk_spend, d_j, --> | leanVM: TzEL zkDSL program     | |
| v, rseed, paths,    |      |                          | |
| auth_sig            | STARK prover (zk mode)          | |
|                     |      |                          | |
|                     | proof (~140-162 KiB)            | |
|                     | (LMS sig verified in-circuit)   | |
|                     +------+--------------------------+ |
|                            |                            |
|                      proof | (public outputs: auth      |
|                            |  domain/root, nullifiers,  |
|                            |  fees, commitments, memo   |
|                            |  hashes, recipient hashes) |
|                            v                            |
+-----------------------+---+-----------------------------+
                        | operation -> sequencer
                        | payload (proof + notes) -> DAL
                        v
+---------------------------------------------------------+
| Tezos X kernel: the TzEL runtime                        |
|                                                         |
|  * Verify STARK proof (spend auth already proven);      |
|    with aggregation, one proof per batch                |
|  * Check nullifiers not in global NF_set                |
|  * Check root in historical anchor set                  |
|  * Append new commitments to Merkle tree T              |
|  * Credit per-pool balances on gateway deposits         |
|  * Pay unshields to Michelson or EVM accounts           |
+---------------------------------------------------------+
```

## Key hierarchy

```
master_sk
+-- spend_seed
|   +-- nk              -- account nullifier root
|   |   +-- nk_spend_j  -- per-address nullifier key (given to prover)
|   |       +-- nk_tag_j -- public binding tag (in payment address)
|   +-- ask_base
|       +-- ask_j       -- per-address auth secret (never leaves wallet)
|           +-- auth_pub_seed_j
|           +-- auth_root_j -- LMS root of 32768 one-time LM-OTS keys
|
+-- incoming_seed
|   +-- dsk
|   |   +-- d_j         -- per-address diversifier
|   +-- view_root
|   |   +-- seed_v_j    -- per-address FrodoKEM viewing key seed
|   +-- detect_root
|       +-- seed_d_j    -- per-address FrodoKEM detection key seed
|
+-- outgoing_seed       -- sender-side recovery key for created outputs
```

- **nk_spend** given to the prover (can generate proof but not sign)
- **ask** never leaves the wallet (derives one-time LM-OTS signing keys)
- **auth_root** and **auth_pub_seed** are bound into the commitment, stay private on-chain
- **d_j** identifies which address a note was sent to
- **outgoing_seed** decrypts sender-recovery ciphertexts only for outputs this wallet created

## Note structure

```
owner_tag = H_owner(auth_root, auth_pub_seed, nk_tag)
cm = H_commit(d_j, v, rcm, owner_tag)   -- commitment (in Merkle tree)
nf = H_nf(nk_spend, H_nf(cm, pos))      -- nullifier (prevents double-spend)
```

## Project structure

```
docs/                   Site assets
specs/                  Protocol spec and shared test vectors
apps/                   Thin shells (wallet, ledger, prover, demo)
core/                   Shared deterministic Rust protocol/state layer,
                        linked by the zone's runtime
verifier/               Shared Rust proof-verification bridge
services/               Rust libraries used by the shells and tests
  tzel/                 Shell-facing Rust service crate
ocaml/                  Independent OCaml implementation
  protocol/             Pure protocol modules
  services/             Ledger/prover service modules
circuit/                The zkDSL TzEL guest, its hosts and HASHES.md
hashes/                 The Keccak hash layer (tzel-hashes), shared by
                        core and the circuit
lean/                   Lean 4 formal model of the circuits (pending
                        migration: it models the old RISC-V guest)
```

The circuits are in `circuit/`: the zkDSL guest `circuit/guests/tzel.py`, the
hosts that build its witnesses, and the argument-file parser of the prover.
The verifier compiles the guest into its program table at build time
(`verifier/build.rs`). leanVM's crates are pulled from upstream
leanEthereum/leanVM, with the fork's zk patch on top, at the revision pinned
in `Cargo.toml`, which needs Rust 1.97 or later (`rust-toolchain.toml` pins
1.99.0).

## Running benchmarks

```bash
./apps/prover/bench.sh            # depth 48, the only depth the guest supports
```

The script proves and verifies shield, unshield (`N=1`, `N=5`) and transfer
(`N=1`, `N=2`, `N=5`) and prints prove time, verify time, peak RSS and proof
size.

Proving times are in `circuit/BENCH.md` (0.1 to 1 s per proof on an idle
machine; much longer under load).

Known figures for the current stack (zkDSL guest on upstream leanVM, plain proofs):

| Quantity | Value | Source |
| --- | ---: | --- |
| Proof size (zstd-compressed `proof_bytes`, zk, rate 1/16) | about 140 KiB (`N=1`) to 162 KiB (`N=3..5`) | `circuit/BENCH.md` |
| Note data per output | 32,895 bytes | `specs/spec.md`, "On-Chain Note Data" |
| Verification, WASM verifier (wasmtime fuel) | 2.9e8 to 3.2e8 instructions; heap peak 9.5 MB | `specs/tezosx-detailed.md` §9.1 |
| Verification in the WASM PVM | 2.68e9 ticks (transfer `N=1`), 2.83e9 (shield), 3.08e9 (transfer `N=5`) | `specs/tezosx-detailed.md` §9.1 |

## The Tezos X zone

The zone's runtime, `tezosx-tzel-runtime`, lives in the Tezos X repository
and links `tzel-core` (state transitions) and `tzel-verifier` (proof
verification) from this one. Its wire format, durable layout, fees and RPCs
are specified in `specs/tezosx-detailed.md`.

The wallet (`tzel-wallet`, `apps/wallet/src/zone.rs`) speaks to the zone
directly: it publishes an operation's payload on the DAL, sends the
operation to an EVM node with `tzel_sendRawOperation`, and reads the zone's
state with the node's `stateValue` RPC.

The standalone smart-rollup deployment that preceded the zone (its kernel,
operator, bridge contracts and ops scripts) was removed; it is preserved at
the git tag `standalone-rollup-final`.

## Known limitations

See `specs/security.md` for the full security notes and operational caveats. Key items:

- **Active development** -- protocol and implementation are not audited for production use
- **Reference ledger is localhost-only** -- `sp-ledger` is a demo/reference verifier for the protocol checks, not a real authenticated server
- **`sp-client` is a developer/test harness** -- it is useful for local testing and fixtures, not as a hardened end-user wallet
- **One-time key reuse compromises funds** -- unlike multi-use signature schemes, reusing an LM-OTS key lets an attacker forge signatures and steal funds
- **One-time key exhaustion** -- each address has 32768 signing keys; rotate addresses before exhaustion
- **N is not private** -- nullifier count reveals input count
- **Detection is honest-sender** -- malicious sender can bypass detection

## License

MIT License — see [LICENSE](LICENSE).
Copyright (c) 2026 Arthur Breitman.
