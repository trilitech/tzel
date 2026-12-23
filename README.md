# TzEL

<img src="docs/pq.png" alt="TzEL" width="50%">

**Post-quantum private transactions with STARK proofs.**

> **TzEL is now being developed as a zone of Tezos X**, a runtime of the Tezos X kernel, instead of the standalone smart rollup this repository used to ship (kept at the tag `standalone-rollup-final`). This repository holds the protocol, circuits, verifier, aggregator, wallet and specs the zone builds on. Stay tuned.

> **WARNING: This project is under active development. Neither the cryptographic scheme nor the implementation should be assumed secure. Do not use for real value. See `specs/spec.md` for the protocol definition used by the code in this repository.**

Privacy on blockchains today relies on elliptic curve cryptography that quantum computers will break. TzEL replaces every elliptic curve with post-quantum alternatives — Keccak-256 hashing in the circuits (BLAKE2s client-side), FrodoKEM-976 unstructured-lattice encryption, LMS hash-based one-time spend authorization (RFC 8554 structure) verified inside the STARK, and STARK proofs from leanVM. Proofs are zero-knowledge (leanVM's zk mode, rate 1/16) and about 140 to 162 KiB.

TzEL is being built as a **zone of Tezos X**: a runtime of the Tezos X kernel (`tezosx-tzel-runtime`, in the Tezos X repository) next to its Michelson and EVM runtimes. Users deposit tez from a public account of either runtime, or ERC-20 and FA2 tokens through the zone's vaults, transact privately inside the zone, and unshield tez to a Tezos or EVM account, or tokens to a claim the token's vault pays out. This repository holds the protocol, the circuits, the proof verifier, the shared state-transition library the runtime links (`tzel-core`, `tzel-verifier`), the wallet, and the specs.

### Features

- **Post-quantum end-to-end.** No elliptic curves anywhere. Keccak-256 for commitments, nullifiers and every hash in the circuits (`circuit/HASHES.md`), FrodoKEM-976 for encrypted memos, LMS / LM-OTS one-time signatures (RFC 8554 structure over the Keccak hash layer) for spend authorization (verified inside the STARK), and hash-based STARKs (leanVM) for proofs.
- **~140-162 KiB zero-knowledge STARK proofs from leanVM.** The circuits are one zkDSL guest (`circuit/guests/tzel.py`) compiled for upstream [leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) (pinned by git revision in `Cargo.toml`) into 11 programs, one per operation and input count. The verifier checks each proof against the program compiled into it, with the transaction's sighash as public input. A transaction's proof is a single proof, with no recursion or wrapping; the zone takes it under one aggregation layer above the users' proofs (below). Proofs are made in leanVM's zk mode, at rate 1/16.
- **Delegated proving with spend-bound authorization.** Outsource proof generation to an untrusted server. Each spend uses a fresh one-time hash-signature key from a Merkle tree, and the signature is verified inside the STARK, so the prover cannot redirect funds by changing outputs.
- **Fuzzy message detection.** FrodoKEM-based detection keys let a lightweight indexer flag likely-incoming transactions without being able to read them.
- **Diversified addresses.** Generate unlimited unlinkable addresses from a single master key.
- **1 KB encrypted memos.** End-to-end encrypted with FrodoKEM-976 + ChaCha20-Poly1305.
- **Flexible N->4 transfers.** Spend 1 to 5 notes in a single proof and produce four outputs: a recipient, two change notes (one per asset under the multiasset 2-accumulator design; an unused one is a zero-value note), and a DAL-producer fee note. Every transfer publishes all four, so the output count reveals nothing.
- **Multiasset.** Notes carry an `asset_id`; the protocol, circuits and state transitions handle any number of assets, with fees always in tez. The on-chain commitment hides which asset a note carries, so rare-asset transactions blend with the common-asset crowd. Tokens enter through the zone's vaults, one per token runtime: ERC-20 tokens of the EVM runtime and FA2 tokens of the Michelson runtime (`specs/tezosx-detailed.md` §6–7). An asset is a token and an exponent `k`, counted in units of `10^k` base units; the zone registers it under `/tzel/state/asset/`, and a token unshield leaves a claim the token's vault pays. The wallet's token commands are in [apps/README.md](apps/README.md#tokens-erc-20-and-fa2).
- **Aggregated batches.** User proofs are zero-knowledge, at rate 1/16. An aggregator (`aggregator/`, CLI `tzel-aggregate`) folds a batch of them, any mix of shields, transfers and unshields, into one plain leanVM root proof, so the zone verifies one root per batch instead of every proof (`specs/aggregation.md`). The zone takes only batches, of 1 to 16 operations, and verifies no user proof itself: a lone operation is a batch of one, whose root the wallet proves over its own proof (about 9 s and 0.9 GB on a desktop CPU). Fees fall with the batch size: a two-input transfer pays about 21,000 mutez alone at 1 gwei, 2,200 in a batch of 16.

### How it works

A UTXO-based private transaction system where:
- **Deposits** credit an aggregated pool keyed by `(asset_id, pubkey_hash)` where `pubkey_hash = H(auth_domain, auth_root, auth_pub_seed, blind)`. A deposit is a call from a public account to the runtime's gateway (`http://tzel/deposit/<hex(pubkey_hash)>`, carrying tez); several deposits to the same pool add up. `shield` mints a recipient note and a producer-fee note. The burned fee and the producer fee are always tez. A tez shield debits `v + fee + producer_fee` from the `(ASSET_TEZ, pubkey_hash)` pool. A shield of another asset debits `v` from the `(asset_id, pubkey_hash)` pool and `fee + producer_fee` from the user's tez pool at the same `pubkey_hash`. The proof's in-circuit LMS signature, verified under the recipient's auth tree, binds the entire request payload — including the chosen asset — so a delegated prover cannot redirect funds.
- **Transfers** spend 1-5 private notes and always create four notes: a recipient, two change notes (zero-value when unused), and a producer fee note (always tez)
- **Withdrawals** (unshield) destroy private notes, creating a producer fee note plus optional change notes. A tez withdrawal pays a public account, `tezos:<tz1|tz2|tz3>` (an implicit account; `tz4` and `KT1` are refused) or `ethereum:0x<address>` (not a precompile or system address). A token withdrawal leaves a claim for a recipient in the token's home runtime, which the token's vault pays out
- **Every operation burns a fee** priced in EVM gas at the block's base fee (`specs/tezosx-detailed.md` §9), and **creates a private producer-fee note** for whoever published its payload on the DAL (permanently tez, regardless of the transaction's primary asset)
- An operation travels in two parts: its public values go to the sequencer (`tzel_sendRawOperation`), and its **payload** (proof and encrypted notes) is published on the DAL
- Every spend is proven with a **zero-knowledge STARK** that verifies the **LMS signature inside the circuit** — the proof itself proves spend authorization

## Quick start

```bash
# Build everything
cargo build --release -p tzel-wallet-app -p tzel-prover-app

# The zone wallet: keys, a zone profile (see apps/README.md), sync and balance.
target/release/tzel-wallet -w alice.json init
target/release/tzel-wallet -w alice.json sync
target/release/tzel-wallet -w alice.json balance

# Run the STARK proofs
./apps/prover/bench.sh
```

For deployment-oriented installs with standard paths instead of a workspace checkout:

- docs map: `docs/README.md`
- the wallet and its zone profile: `apps/README.md`
- prover layout: `ops/prover/README.md`
- watch-only detection service: `docs/wallet_detection_service.md`
- shared binary installer: `./scripts/install_tzel_binaries.sh --prefix /usr/local`

> **WARNING:** `tzel-wallet` persists plaintext secrets and wallet state in local JSON files. It is a reference wallet, not a hardened end-user wallet. Every proof it publishes is a real leanVM zk proof; there is no unverified mode.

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
                        | aggregated alone or with others (1..16)
                        | batch -> sequencer
                        | payload (root + notes) -> DAL
                        v
+---------------------------------------------------------+
| Tezos X kernel: the TzEL runtime                        |
|                                                         |
|  * Verify one aggregate root per batch of 1..16         |
|    user proofs (spend auth already proven)              |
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
owner_tag = H_owner(auth_root, nk_tag, I)              -- I: the LMS key identifier
cm = H_commit(d_j, asset_id, rcm, owner_tag; v)         -- commitment (in Merkle tree); v in the trailer
nf = H_nf(nk_spend, cm; pos)                            -- nullifier (prevents double-spend); pos in the trailer
```

## Project structure

```
docs/                   Docs map, whitepaper, detection-service guide,
                        site assets
specs/                  Protocol spec and shared test vectors
apps/                   Thin shells (wallet, prover, demo)
core/                   Shared deterministic Rust protocol/state layer,
                        linked by the zone's runtime
verifier/               Shared Rust proof-verification bridge
services/               Rust libraries used by the shells and tests
  tzel/                 Shell-facing Rust service crate
ocaml/                  Independent OCaml implementation
  protocol/             Pure protocol modules
  services/             Ledger service module
circuit/                The zkDSL TzEL guest, its hosts and HASHES.md
hashes/                 The Keccak hash layer (tzel-hashes), shared by
                        core and the circuit
lean/                   Lean 4 formal model of the circuits (pending
                        migration: it models the old RISC-V guest)
```

The circuits are in `circuit/`: the zkDSL guest `circuit/guests/tzel.py`, the
hosts that build its witnesses, and the argument-file parser of the prover.
The verifier compiles the guest into its program table at build time
(`verifier/build.rs`). leanVM's crates are upstream leanEthereum/leanVM's,
patched (`[patch]` in `Cargo.toml`) to the trilitech/leanVM fork's `zk-agg`
branch at the pinned revision: upstream with the fork's zk and aggregation
patches on top. It needs Rust 1.97 or later (`rust-toolchain.toml` pins
1.99.0).

## Running benchmarks

```bash
./apps/prover/bench.sh            # depth 48, the only depth the guest supports
```

The script proves and verifies shield, unshield (`N=1`, `N=5`) and transfer
(`N=1`, `N=2`, `N=5`) and prints prove time, verify time, peak RSS and proof
size.

Proving times are in `circuit/BENCH.md` (about 2 to 5 s per zk proof at rate
1/16 on a loaded machine).

Known figures for the current stack (zkDSL guest on leanVM, zk proofs at rate 1/16):

| Quantity | Value | Source |
| --- | ---: | --- |
| Proof size (zstd-compressed `proof_bytes`, zk, rate 1/16) | about 140 KiB (`N=1`) to 162 KiB (`N=3..5`) | `circuit/BENCH.md` |
| Note data per output | 32,895 bytes | `specs/spec.md`, "On-Chain Note Data" |
| Verification, WASM verifier (wasmtime fuel) | 2.9e8 to 3.2e8 instructions; heap peak 9.5 MB (plain proofs; historical) | `specs/tezosx-detailed.md` §9.1 |
| Verification in the WASM PVM, one batch root | 1.25e10 ticks cold for one member, up to 1.30e10 for 16; worst adversarial root found 1.321e10, bound 1.4e10 (20,289,320 gas); measured at a pinned revision (see the Tezos X repository) | `specs/tezosx-detailed.md` §9.1 |
| Batch root size | about 216 KB (1 member) to 252 KB (16 members) | measured |
| Proving a 1-member root | about 9 s, 0.9 GB, desktop CPU | measured |
| Burned fee per member, 2-input transfer, 1 gwei | 21,246 / 11,067 / 5,976 / 2,158 mutez in a batch of 1 / 2 / 4 / 16 | `specs/tezosx-detailed.md` §9.2 |

## The Tezos X zone

The zone's runtime, `tezosx-tzel-runtime`, is developed on top of Tezos X
master, in the Tezos X repository. It links `tzel-core` (state transitions) and `tzel-verifier` (proof
verification) from this one. Its wire format, durable layout, fees and RPCs
are specified in `specs/tezosx-detailed.md`.

The wallet (`tzel-wallet`, `apps/wallet/src/zone.rs`) speaks to the zone
directly: it aggregates each operation alone into a batch of one,
publishes the batch's payload on the DAL, sends the batch to an EVM node
with `tzel_sendRawOperation` (or prints the L1 call that forces it through
the delayed inbox, `--force-l1`), and reads the zone's state with the
node's `stateValue` RPC.

The standalone smart-rollup deployment that preceded the zone (its kernel,
operator, bridge contracts and ops scripts) was removed; it is preserved at
the git tag `standalone-rollup-final`.

## Known limitations

See `specs/security.md` for the full security notes and operational caveats. Key items:

- **Active development** -- protocol and implementation are not audited for production use
- **`tzel-wallet` is a reference wallet** -- it keeps plaintext secrets in local files and is not a hardened end-user wallet
- **One-time key reuse compromises funds** -- unlike multi-use signature schemes, reusing an LM-OTS key lets an attacker forge signatures and steal funds
- **One-time key exhaustion** -- each address has 32768 signing keys; rotate addresses before exhaustion
- **N is not private** -- nullifier count reveals input count
- **Detection is honest-sender** -- malicious sender can bypass detection

## License

MIT License — see [LICENSE](LICENSE).
Copyright (c) 2026 Arthur Breitman.
