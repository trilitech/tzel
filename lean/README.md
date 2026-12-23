# Lean 4 model of the TzEL circuits

> **PENDING MIGRATION.** TzEL no longer builds the guest this model
> describes. It proves the zkDSL guest `circuit/guests/tzel.py` on upstream
> leanVM, over the Keccak hash layer of `circuit/HASHES.md`. The Impl
> theorems are about the old RISC-V guest (fork commit `5be051f`), not the
> shipped circuit. See `STATUS.md`, "Pending migration".

This directory is a Lean 4 formalization of the TzEL circuits: the leanVM
guest program at `programs/tzel/guest/src/{lib,main}.rs` in the
[trilitech/leanVM](https://github.com/trilitech/leanVM) fork, at the
`[leanvm]` commit of `MANIFEST.toml` (`5be051f`), which is no longer the
leanVM the root `Cargo.toml` pins.
It replaces the earlier Rocq (Coq) model, which has been removed.

ZK circuits tend to fail by *omission*. A missing assertion looks fine when
an honest prover is used and only shows up when an attacker builds a
malicious witness that exploits the gap. Negative testing and fuzzing alone
cannot catch this class of bug. The way to catch it is to write down, from
the protocol documents and independently of the code, what the assertions
are *collectively supposed to guarantee*, and then prove that the code
guarantees it. Each soundness proof below either closes, or gets stuck at
the missing check.

**Result:** all three circuits (shield, transfer, unshield) are proved
sound against the spec's safety predicates. No missing constraint was
found. See `STATUS.md` for details.

## Architecture: three layers

```
specs/spec.md + docs/whitepaper.tex
            │  transcribe (not from the code)
            ▼
   Tzel/Spec/*      abstract spec over an abstract felt type F:
                    hash families, Merkle / LM-OTS / LMS verification,
                    per-circuit safety predicates TransferPhi / UnshieldPhi /
                    ShieldPhi, and theorems about them (binding, no forward
                    forgery, 2-accumulator ⇒ per-asset conservation, …)
            ▲
            │  refinement proofs:  guest accepts ⇒ Spec predicate
            │
   Tzel/Impl/*      executable mirror of the CURRENT guest functions (each
                    definition names its guest function with lib.rs:line),
                    on the guest's own [u64; 4] felts, with a concrete
                    BLAKE2s; constant-flow masks (ct_order, ct_route,
                    asset_class) modelled bit-exactly
            ▲
            │  differential testing (lean/difftest, CI)
            │
   leanVM guest (Rust), compiled for the host
```

* **Spec ⇐ Impl refinement** catches *missing assertions*. If the guest is
  missing a check that the spec needs, the proof cannot close.
* **Impl ↔ guest differential testing** catches *translation divergence*
  between the hand-written Lean mirror and the Rust guest. It compares
  hashes, accept/reject decisions, error variants and public outputs on
  random and mutated inputs. These include full valid witnesses with real
  LMS signatures and consistent Merkle paths.
* **Drift check** (`MANIFEST.toml`, `scripts/drift_check.sh`) pins the
  leanVM commit and the SHA-256 of the mirrored sources at that commit. Any edit to the circuit then forces a
  re-review of the Lean mirror.

## Layout

```
lean/
  lakefile.toml, lean-toolchain     Lean v4.36.0, Mathlib v4.36.0
  Tzel/Common/CR.lean               CR-as-injectivity predicates, collision ⇔ ¬injective
  Tzel/Common/Felt.lean             the guest's felt: four little-endian u64 words
  Tzel/Spec/Hashes.lean             constants, NoteHashes (felt hash families), notes, sumAt
  Tzel/Spec/Merkle.lean             commitment tree + LMS node-numbered tree, binding
  Tzel/Spec/Lmots.lean              LM-OTS chains, RFC coef/checksum, no-dominance
  Tzel/Spec/Lms.lean                LmsHashes, LMS / TzEL verifiers, no forward forgery
  Tzel/Spec/Spend.lean              per-input constraints, 2-accumulator lemma,
                                    sighash-fold binding, nullifier determinism
  Tzel/Spec/{Transfer,Unshield,Shield}.lean   safety predicates + consequences
  Tzel/Spec/Separation.lean         cross-circuit replay separation
  Tzel/Impl/Blake2s.lean            executable BLAKE2s-256 (compress, hash_prefix)
  Tzel/Impl/Hashes.lean             guest felt hashes, ct_eq/ct_order/asset_class/ct_route
  Tzel/Impl/Merkle.lean             merkle_verify + refinement
  Tzel/Impl/Lmots.lean              word-level LM-OTS, byte-level digits + refinement
  Tzel/Impl/Lms.lean                lms_verify + refinement (iff)
  Tzel/Impl/Spend.lean              InputNoteWitness / OutputNoteWitness::verify
  Tzel/Impl/{Transfer,Unshield,Shield}.lean   circuit mirrors + soundness
  Tzel/Impl/Soundness.lean          hypothesis-free headline theorems for the guest
  Tzel/Axioms.lean                  #print axioms for every headline theorem
  Conformance/Main.lean             `lake exe tzel-conformance` driver
  difftest/                         Rust differential test vs the guest library
  scripts/check_axioms.sh           axiom audit (CI)
  scripts/drift_check.sh            source-SHA drift check (CI)
  MANIFEST.toml                     drift pins
```

## Build and check

```sh
cd lean
lake exe cache get          # Mathlib build cache
lake build                  # theory + tzel-conformance executable
./scripts/check_axioms.sh   # no sorry/admit/native_decide; standard axioms only
./scripts/drift_check.sh    # circuit sources vs MANIFEST.toml pins

# smoke vector: LM-OTS chain step on zero inputs = BLAKE2s-256(0^55)
z=0000000000000000000000000000000000000000000000000000000000000000
./.lake/build/bin/tzel-conformance chain_step $z $z 0 0 0
# -> ef90fc0f87eefcb19db2c62cafc318efa19a08288fa32c34b2d81585b4daf30d

# differential test against the guest (cases, optional seed)
cargo run --release --manifest-path difftest/Cargo.toml -- "$PWD/.lake/build/bin/tzel-conformance" 300
```

CI: `.github/workflows/lean.yml` runs three jobs. `drift` runs the drift
check. `build` runs `lake build` with the Mathlib cache, then the axiom
audit and the smoke vector. `difftest` runs the differential test.

## Axioms and cryptographic assumptions

**Lean axioms.** Every headline theorem depends only on `propext`,
`Classical.choice` and `Quot.sound` (`#print axioms` in `Tzel/Axioms.lean`,
enforced by `scripts/check_axioms.sh`). Some depend on fewer. The model
adds **no** axioms of its own. It has no `sorry` or `admit`, and no
`native_decide` / `bv_decide` (the `decide` calls are on small closed
literals such as `(1 : UInt64) ≠ 2`).

**Cryptographic assumptions** are always explicit hypotheses, never axioms.

| hypothesis (Lean)                     | meaning                                                   |
|---------------------------------------|-----------------------------------------------------------|
| `Inj2 P.sigh`                         | `H_sigh` (sighash / pubkey-hash fold) collision resistant |
| `Inj2 P.merkle`                       | commitment-tree node hash collision resistant             |
| `Inj5 P.commit`                       | `H_commit` collision resistant                            |
| `Inj3 P.owner`                        | `H_owner` collision resistant                             |
| `Function.Injective P.nkTag`          | `H_nktg` collision resistant                              |
| `Function.Injective P.ofU64`          | `u64 → felt` encoding injective (*proved* for the guest)  |
| `ChainInjective L.chain`              | LM-OTS chain step second-preimage resistant               |
| `NodeInjective (L.intr I)`            | LMS interior hash CR per node number                      |
| `LeafInjective L.leaf`                | LMS leaf hash CR                                          |
| `PblcInjective L.pblc`                | LM-OTS public-key hash CR                                 |
| `TagFree P`                           | no `H_sigh` output equals a tag constant `0x01..0x04`     |
| `NoteCR P`                            | bundle of the five note-layer predicates above            |

`TagFree` is new and needed. The sighash fold is not length-prefixed, so
two statements of *different* lengths (transfers with different `N`, or a
transfer and an unshield) can only be separated if no fold step lands back
on a starting tag. This is preimage resistance for four fixed targets.
Statements of the same length need only `Inj2 P.sigh`.

**Why the Spec layer is generic over the felt type.** Collision resistance
modelled as injectivity is false for any compressing function on a finite
type, and the guest's felts are finite. The Rocq model avoided vacuity by
making `Felt` opaque. Here every `Spec` definition and theorem is generic
over an abstract type `F`. On an infinite `F` injective hash families exist,
so the hypotheses are satisfiable. The `Impl` instantiates `F := Felt`.
For that concrete instance, `Tzel/Impl/Soundness.lean` restates every
binding theorem in the hypothesis-free form

    property  ∨  ¬ Injective(named hash)      (classically: an explicit collision)

so these statements are not vacuous: they are reductions that extract a
collision from any counterexample.

The circuit soundness theorems `transfer_sound`, `unshield_sound` and
`shield_sound` use **no** cryptographic assumption at all.

## Theorem index

### Circuit soundness

| Lean | statement |
|------|-----------|
| `Impl.transfer_sound` | `TransferHeader::verify` = `Ok` ⇒ `TransferPhi` (committed public outputs, witness) |
| `Impl.unshield_sound` | `UnshieldHeader::verify` = `Ok r` ⇒ `r` gives exactly the `main.rs` public outputs ∧ `UnshieldPhi` |
| `Impl.shield_sound`   | `ShieldTx::verify` = `Ok out` ⇒ `out` = public-output vector ∧ `ShieldPhi` |
| `Impl.transfer_sighash_eq`, `unshield_sighash_eq` (and `hsig` in `shield_sound`) | sighash completeness: the signed message is the tagged fold of exactly the committed public outputs |

`TransferPhi` / `UnshieldPhi` / `ShieldPhi` cover the following:

* input count `1 ≤ N ≤ 5`;
* every published nullifier is `H_nf(nk_spend, H_nf(cm, pos))` of its input;
* every input commitment is Merkle-included at `pos < 2^48`;
* every input carries an LMS signature, under the note's own
  `(auth_root, pub_seed)`, over the sighash of the public outputs;
* output commitments are well formed, with the asset included;
* all assets are in `{tez, A}`;
* the producer note is tez and its value is `> 0`;
* value is conserved per asset, for **every** asset, with the public fee in
  tez and (for unshield) `v_pub` at `asset_pub`;
* nullifiers are pairwise distinct;
* unshield: a disabled change slot publishes zeros and all its witness data
  is zero;
* shield: `pubkey_hash = fold(0x04, …)` binds the signing tree, and
  `cm_new` / `cm_producer` open to the *public* `v` / `asset_new` /
  `producer_fee`.

### New theorems

| Lean | statement |
|------|-----------|
| `Spec.two_accumulator_conservation` | assets in `{tez, A}` ∧ two lane equations ⇒ per-asset conservation for every asset |
| `Spec.input_binding`, `nullifier_determinism`, `nullifier_of_cm_pos` | (CR) the same leaf ⇒ the same value, asset, auth key and nullifier |
| `Spec.distinct_nf_distinct_pos`, `TransferPhi/UnshieldPhi.distinct_positions` | (CR) no leaf is spent twice within one transaction |
| `Spec.transfer/unshield/shield_sighash_binding` | (CR [+ TagFree]) one signature authorizes exactly one statement |
| `Spec.transfer_ne_unshield`, `transfer_ne_shield`, `unshield_ne_shield`, `pubkey_ne_sighashes` | (CR + TagFree) cross-circuit separation |
| `Spec.shield_pool_binding` | (CR) every valid shield of a pool uses the pool owner's tree |
| `Spec.ChangeSlot.disabled_zero` | a disabled unshield change slot publishes zeros and creates no value |
| `Impl.ctEq_spec`, `ctOrder_bit`, `assetClass_spec`, `ctRoute_one/_zero` | the constant-flow masks compute what the branches they replace computed |
| `Impl.*_or_break` (in `Soundness.lean`) | the binding theorems for the concrete guest, hypothesis-free |

## What is not modeled

* **The kernel / ledger.** The model does not cover root-set membership,
  the global nullifier set, `auth_domain` equality, the fee floor, the asset
  registry, pool balances, memo-hash checks, or program-hash and bootloader
  checks beyond the committed vector layout. `shieldDebit` only *states* the
  spec's pool-debit rule.
* **The proof system.** This includes the STARK and its zero-knowledge
  property, the leanVM ISA, the Rust → RISC-V compiler, the `blake2s`
  precompile (the difftest uses the SDK's portable host `compress`), and
  `advice`/`commit` I/O. The Impl mirrors the Rust source semantics, with
  `opaque` as the identity and `u128` as wrapping arithmetic (proved never
  to wrap).
* **Constant flow / trace shape.** The constant-flow rewrite is modelled
  only for its computed values. Trace-shape independence from private data
  is not stated.
* **Hash internals.** The proofs treat every hash as an abstract function.
  BLAKE2s and the RFC 8554 byte layouts (`phase6`, `header_word`) are
  validated by differential testing, not proved. The Spec's LMS hashes take
  structured arguments.
* **Key derivation, FrodoKEM, detection, memos.** These are client-side.
* **Fixed-size arrays.** The Rust array lengths are hypotheses (`WF`)
  established by `main.rs`'s typed reads.
* **LM-OTS one-time security beyond the combinatorial core.**
  `tzel_lms_no_forward_forgery` shows that forward chaining yields nothing
  new. Full EU-CMA of LMS is not formalized, as in the Rocq model.
