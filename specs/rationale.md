# TzEL v2: Design Rationale

This document is informative, not normative. The canonical protocol rules and encodings are in `specs/spec.md`.

## Owner Tags and Nullifier Binding

The note commitment includes:

```text
owner_tag = H_owner(auth_root, nk_tag, I)
cm        = H_commit(d_j, asset_id, rcm, owner_tag; v)
```

(`I` is the address's 16-byte LMS identifier, which `pub_seed` carries; after a `;` is the integer a Keccak role keeps in its trailer, `circuit/HASHES.md`.)

This is the mechanism that binds the commitment to the nullifier key material.

Without owner tags, the commitment could look like:

```text
cm = H_commit(d_j, v, rcm)
```

In that weaker design, an attacker observing `cm` could choose an arbitrary nullifier key and try to spend the same commitment under a fresh nullifier. The owner-tag chain:

```text
nk_spend -> nk_tag -> owner_tag(auth_root, nk_tag, I) -> cm
```

forces the commitment to be tied to the spender's nullifier derivation path. The spending proof then has to be consistent with the same bound commitment.

## Position-Dependent Nullifiers

The nullifier includes the Merkle position:

```text
nf = H_nf(nk_spend, cm; pos)
```

The purpose is to ensure that two equal commitments inserted at different tree positions do not collapse to the same nullifier. This avoids aliasing between duplicated commitments and makes nullifier uniqueness a function of both note ownership and concrete tree placement.

## Proof System: leanVM

The circuits are one zkDSL guest (`circuit/guests/tzel.py`) compiled by upstream leanVM's zkDSL compiler into eleven programs, with a small patch series from the trilitech/leanVM fork (zero-knowledge mode, aggregation of zk proofs, mixed aggregation trees). The reasons:

- **Post-quantum and transparent.** leanVM is a hash-based STARK: no trusted setup, no pairing or discrete-log assumption, so the proof path survives the threat the rest of the design is built for.
- **Small, cheap-to-verify proofs.** A zk user proof is about 140 to 162 KiB, and its verifier is ordinary portable Rust that builds for wasm32, so the Tezos X kernel runs it as WASM inside a smart rollup, where a refutation game can replay it tick by tick. A verification costs a fraction of a kernel run's tick budget.
- **Keccak is native.** leanVM proves a Keccak-f[1600] permutation with one `KECCAK` instruction, so the hash layer is Keccak-256 (`circuit/HASHES.md`). A transfer needs a few hundred to about 1,400 compressions; with the instruction that is 6 K to 20 K cycles. BLAKE2s, the previous hash layer, would cost about 85 K cycles per compression bit-sliced in the zkDSL (about 60 M cycles a transfer), or a new ISA opcode with its own GKR in both provers and in every verifier: dropped (`circuit/BENCH.md`). Every hash a circuit computes is a Keccak role with a tagged trailer, so the encoding is injective across roles and digests keep all 256 bits.
- **Upstream, as a library.** The guest is a short program in the zkDSL rather than a Rust program compiled to RISC-V and run in a fork's zkVM. The earlier RISC-V guest (proofs of about 450 KiB, a BLAKE2s instruction added to the fork) was retired: the zkDSL programs give proofs about a third of that size, and TzEL's own changes to leanVM reduce to the zk and aggregation patch series on top of an upstream revision.
- **One program per kind and input count.** The verifier knows exactly which bytecode it checks a proof against (the bytecode seeds the transcript), and the sighash, one hash of the public outputs whose trailer holds the kind and input count, is the only public input. There is no general-purpose bootloader to trust.
- **Zero knowledge where it matters.** User proofs are made in zk mode, after VEIL: the transcript's scalars travel under one-time pads and a small masked outer proof checks the verifier's equations on them, which covers the Keccak GKR without changing any reduction. A zk proof still reveals its shape, so the guest is written constant-flow on private values.
- **Rate 1/16 for every user proof.** It is the only rate leanVM's mixed aggregation leaf admits for zk children, and it roughly halves proof size against rate 1/2 for a modest proving cost. Fixing it means any proof the zone accepts alone can also be aggregated.
- **Aggregation with a plain root.** An aggregator proves one mixed tree over a batch's zk proofs, whatever their programs, and the kernel verifies the root only. The root need not be zero knowledge: its witness is the users' proofs, which reveal nothing beyond their statements. Programs are padded to one bytecode size so that a single leaf can verify any of them, and the root carries one claim on a table polynomial over all eleven programs, so a batch has one root whatever its mix (`specs/aggregation.md`).

## Multiasset Design

Multiasset support adds non-tez assets (FA2 and ERC-20 tokens, through the zone's vaults) without sacrificing privacy guarantees. The key design choices:

### Asset hidden inside the commitment

`asset_id` is in the commitment preimage, not a separate on-chain field. Two notes that differ only in asset produce different commitments, but an on-chain observer cannot tell which asset a given `cm` holds. The alternative — a separate asset-ID column on each note — would expose every transaction's asset to chain analysis. Rare-asset transactions would then be trivially identifiable. With the hidden tag, rare-asset transactions hide in the common-asset crowd.

### Producer fee permanently tez

The DAL slot publisher receives an in-tree producer-fee note for every shielded transaction. If that note could be denominated in an arbitrary asset, a hostile publisher submitting blocks containing only transfers with their fee paid in a rarely-traded NFT or illiquid token would starve the inclusion market. The circuit therefore pins the producer-fee output to `ASSET_TEZ` regardless of the transfer's primary asset.

This pin has a consequence: any non-tez shield/transfer/unshield must also spend some tez (to pay the producer fee plus the burned public fee). The zone enforces this for shields by debiting `fee + producer_fee` from a separate `(ASSET_TEZ, pubkey_hash)` deposit pool when the user shields a token. Without this split debit, a token shield would mint `producer_fee` tez in the commitment tree out of nothing, later unshieldable against other users' tez.

### Two-accumulator value conservation

A zk proof reveals the shape of its run, so the guest cannot group values by whatever set of asset ids the private notes happen to carry: the work, and with it the public table heights, would depend on private data. Expressing "for every asset α, `sum_in(α) = sum_out(α) + (fee if α == tez)`" directly is therefore out. Instead, the witness declares one primary non-tez asset `A` per transaction (the guest requires `A != ASSET_TEZ`), and the circuit enforces that every input and output asset lies in `{ASSET_TEZ, A}`. Each note's accumulator is then a function of its asset, and two accumulators close the per-asset balance at a fixed cost.

This is a stronger constraint than the abstract per-asset conservation (which would allow any number of distinct assets per transaction), but it's sufficient for client-side composition: any user-level multi-asset transfer can be serialized as a sequence of 2-asset transactions.

### Structural asset identifiers

A token's `asset_id` is `H("tzel:asset:" || token_ref || ";k=" || dec(k))`, `token_ref` a canonical string naming the token in its own runtime (a Michelson contract and token id, or an EVM address; `specs/tezosx-detailed.md` §6.2) and `k` the asset's exponent (one note unit is `10^k` base units). The identifier is a pure function of the token and `k`, so any observer can recompute it. The zone also keeps a registry (`/asset/<asset_id>`, holding the home runtime, the token reference and `k`), written by a vault's first `register` or `deposit` of the asset. Registration is permissionless and records only what the id already determines: it lets the zone serve an id's reference and refuse a shield or unshield of an asset no vault has registered. The same token under two exponents is two assets. Token code never runs inside a TzEL operation: one vault contract per token runtime pulls deposits and pays claims, so a hostile token can hurt only its own holders. Tez keeps `ASSET_TEZ = 0`.

## Two Change Notes per Transfer/Unshield

Pre-multiasset transfer had three output slots: recipient, change, producer fee. With multiasset, a transfer that mixes tez and token inputs can legitimately need TWO change notes (one per asset) plus the recipient. A fourth slot was therefore added:

```
slot 1: recipient   (asset chosen by sender)
slot 2: change_1    (same asset as recipient)
slot 3: change_2    (the OTHER asset; zero-value placeholder for pure single-asset transfers)
slot 4: producer fee (permanently ASSET_TEZ)
```

Unshield gains an analogous `cm_change_2`. Every slot costs the same to prove (the guest is constant-flow on private data, so a placeholder is hashed like any note), and a pure single-asset transfer fills slot 3 with a zero-value note; multi-asset transfers can now express their full balance closure in one transaction. A transfer therefore always publishes four outputs, so the number of outputs reveals nothing about the transfer. (An unshield's change slots, by contrast, may be empty: their commitments are then zero and no note is published.)
