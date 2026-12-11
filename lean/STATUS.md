# Lean model: status

Snapshot of the Lean port (branch `multiasset-leanvm`). The model mirrors
guest `lib.rs` at SHA-256 `50fe42c5…0f9be7` and `main.rs` at
`3b198ca4…e853f` (see `MANIFEST.toml`).

## Done

* **Project:** Lean v4.36.0 and Mathlib v4.36.0. `lake build` builds the
  whole theory and the `tzel-conformance` executable. There is no `sorry`,
  `admit` or `native_decide`. Every headline theorem uses only `propext`,
  `Classical.choice` and `Quot.sound` (`scripts/check_axioms.sh`, 78
  theorems audited).
* **Spec layer** (from `specs/spec.md` and the whitepaper, generic over the
  felt type):
  * hashes and notes;
  * the Merkle and LMS trees, with binding;
  * LM-OTS: chains, RFC `coef` and checksum, checksum and target-sum
    no-dominance;
  * the LMS and TzEL verifiers: completeness, RFC validity, binding, no
    forward forgery;
  * the per-input spend constraints, with nullifier determinism and no
    double spend inside a transaction;
  * the 2-accumulator ⇒ per-asset conservation lemma;
  * `TransferPhi`, `UnshieldPhi` and `ShieldPhi`, with sighash binding,
    pool binding, kernel-debit conservation and cross-circuit separation.
* **Impl layer** (mirror of the current guest, executable):
  * BLAKE2s;
  * the felt hashes;
  * the constant-flow helpers, proved equal to the branches they replace;
  * `merkle_verify`, proved equivalent to the spec;
  * byte-level `lmots_digits` and the checksum, proved equal to RFC
    `coef`/`Cksm`;
  * the constant-flow chain;
  * `lms_verify`, proved equivalent to the spec (iff);
  * `InputNoteWitness` / `OutputNoteWitness::verify`;
  * `TransferHeader::verify`, `UnshieldHeader::verify` and
    `ShieldTx::verify`, with the `main.rs` public-output layout.
* **Circuit soundness:** `transfer_sound`, `unshield_sound` and
  `shield_sound` are fully proved with no cryptographic assumption. For
  every accepted witness, every conjunct of the safety predicate holds.
* **Circuit completeness** (`Impl/Completeness.lean`, ROADMAP A6):
  `InputNoteWitness.verify_complete`, `shield_complete`, `transfer_complete`
  and `unshield_complete`. A witness satisfying the spec predicate is
  accepted, given only the array lengths (`WF`) and, for transfer and
  unshield, the header's witness-only `n_inputs` equal to `N`. One gap:
  the guest rejects unshield `v_pub = 0` (`PublicAmountZero`,
  `unshield_rejects_zero_vpub`), which `UnshieldPhi` and spec.md allow, so
  `unshield_complete` also assumes `v_pub ≠ 0`. The kernel and wallet refuse
  `v_pub = 0` too; the spec should add the constraint.
* **Binding for the concrete guest** (`Impl/Soundness.lean`): no double
  spend (inside a transaction, and nullifier determinism across
  transactions), LMS no forward forgery, RFC validity, sighash binding,
  cross-circuit separation, and pool binding. All are in hypothesis-free
  "property ∨ hash break" form.
* **Delegated prover cannot redirect funds** (`Spec/Delegation.lean`,
  `Impl/Delegation.lean`). The owner signs only sighashes of statements it
  intends (`SignsOnly`). Then every accepted transfer or unshield spending
  one of the owner's notes, and every accepted shield drawing from the
  owner's pool, has a public statement the owner intended. Otherwise there is
  an LMS signature under the owner's key on a message it never signed
  (`Forgery`), or a hash break. `statement_binding` shows that one sighash
  determines the statement across all three circuits.
* **LMS unforgeability via GXMSS** (`Spec/LmsGxmss.lean`, ROADMAP B4).
  TzEL's LMS is an instance of VCV-io's generalized XMSS: one tweakable hash
  covers the RFC chain, leaf and interior-node hashes, and the encoding is
  VCV-io's target-sum encoding over the RFC digits (target digit sum 219,
  i.e. chain work 180). `tzel_verify_gxmss`: every signature the TzEL
  verifier accepts is accepted by the GXMSS verifier.
  `tzel_lms_strong_unforgeability`: DKKW25 Theorem 1 for this instance, a
  concrete bound in hash-property advantages, with no random oracle. VCV-io
  is pinned in `lakefile.toml`.
* **LMS unforgeability with RFC 8554 key derivation** (`Spec/LmsGxmssPrf.lean`,
  ROADMAP B4 (1)). `tzel_lms_strong_unforgeability_prf`: the same bound plus
  one PRF advantage for the scheme whose `I`, chain starts
  `x_q[i] = H(I || q || i || 0xff || SEED)` and grinding randomizers `C` are
  derived from `ask` (VCV-io's PRF-derived GXMSS; verifier unchanged, so
  `tzel_verify_gxmss` still applies). `tzel_honest_ots_eq`: the derived
  signer's chain values are TzEL's `sign` from the derived `x_q[i]`.
* **LMS unforgeability from the hash** (`Spec/LmsGxmssBlake.lean`, ROADMAP
  B4 (2)). Every hash site, and `junk`, is one abstract hash `B` (BLAKE2s)
  under distinct domain-separation prefixes.
  `tzel_lms_strong_unforgeability_blake`: the DKKW bound with every term an
  advantage against `B` of an explicit reduction: SM-TCR with twice the
  target counts (`tcr_advantage_le`, loss 1; a leaf is two hashes), collision
  resistance under `D_MESG` (`enc_advantage_le`, loss 1, `coef` injective),
  SM-UD and SM-PRE unchanged (`Spec/TweakTransfer.lean`). Byte-level
  injectivity of the `(prefix, payload)` encoding is assumed, not proved.
* **Kernel ledger model** (`Spec/Ledger.lean`, ROADMAP A3–A5, D2). A
  state machine for the ledger as the TezosX kernel runs it
  (`tezosx-tzel-runtime/src/apply.rs` and `tzel_core::apply_*`): append-only
  tree with a root window, nullifier set, `(asset, pubkey_hash)` pools, and
  per-asset supply (deposits in; burned fees and payouts out). Ghost state
  records live notes and spent positions. `reachable_inv`: from the empty
  ledger, after any sequence of accepted deposits, shields, transfers and
  unshields, the invariant holds. `no_inflation`: pools plus unspent-note
  value never exceed the supply, per asset. `no_double_spend`: an accepted
  input always spends a live, never-spent position. Assumptions are the
  circuit statements, `NoteCR` and `CommitNonzero`. `TreeBinding` is proved for
  the perfect zero-padded tree the kernel maintains (`treeBinding_fullRoot`).
  `Spec/Frontier.lean` models `state.rs` `append_leaf` (frontier, size, root,
  generic in hash, empty leaf and depth) and proves it computes that root
  (`appendAll_root`, `kernel_root_eq_fullRoot`), so `TreeBinding` holds for
  the root the kernel stores (`treeBinding_kernelRoot`).
* **Posted note data is the owner's** (`transfer_notes_intended`,
  `shield_notes_intended`, ROADMAP C3/D3): with the kernel's
  `memo_ct_hash` check, the accepted ciphertexts are the ones the owner
  encrypted, unless there is a forgery or a `memo_ct_hash` collision.
* **Theft bound** (`Spec/Theft.lean`, ROADMAP C2). In a game where the
  adversary gets the owner's LMS public key and a signing oracle that signs
  any message it requests (one per one-time index), Pr[it outputs an
  accepted transfer spending under the owner's key whose sighash was never
  signed] ≤ the strong-unforgeability advantage of an explicit GXMSS
  reduction (`transfer_theft_bound`), hence ≤ the six hash-property terms
  (`transfer_theft_bound_hash`); `claim_theft_bound` covers all three
  circuits, and `guest_theft_bound` states it for the concrete guest
  (adversaries output guest inputs that `verify` accepts). The unshield payout and posted notes are
  bound to the owner's intent too (`unshield_payout_intended`).
* **No redirect, end to end** (`Spec/Redirect.lean`, `Impl/Redirect.lean`,
  ROADMAP C1, C2, C4). The signing oracle signs statements the adversary
  chooses. Pr[an accepted transfer, unshield or shield under the owner's key
  whose statement was never signed] ≤ GXMSS SUF advantage of
  `redirectReduction` + Pr[hash break] (`redirect_bound`,
  `redirect_bound_hash`; `break_hash` turns a break into a `NoteCR`,
  sighash, `TagFree` or `ofU64` failure). `unintended_bound`: when the owner
  signs only intended statements, Pr[accepted ∧ unintended] has the same
  bound. `guest_redirect_bound`, `guest_unintended_bound` for the guest.
* **Ledger theorems for the guest** (`Impl/Ledger.lean`). Transitions carry
  guest inputs accepted by the guest's `verify`; every guest run is a run of
  the spec ledger (via the soundness theorems), so `guest_no_inflation` and
  `guest_no_double_spend` hold, or a note-hash collision or a zero
  commitment exists.
* **Note-ciphertext confidentiality** (`Spec/NoteEnc.lean`, ROADMAP E1).
  The note encryption is modelled abstractly: KEM, KDF `H`, nonce function
  `H_mnon` and AEAD. It is built with VCV-io's `composeWithDEM`. The one-time
  IND-CPA advantage of `(ct_v, nonce, encrypted_data)` is at most two terms (KEM
  IND-CPA + 2·PRG advantage of the KDF), one for each KEM reduction, + AEAD one-time IND-CPA + 2·the
  derived-nonce advantage, each for a named reduction
  (`noteEnc_ind_cpa_le`). The derived-nonce term is a *joint* assumption,
  because TzEL keys ChaCha20-Poly1305 and `H_mnon` with the same `key`. A
  PRF assumption on `H_mnon` plus AEAD security does not imply it; the
  module docstring gives a counterexample with contrived primitives. This
  is a gap in the proof, not an attack on the real primitives. With
  domain-separated keys (`kdf ss = (H_nonce ss, H_aead ss)`), the term
  equals a plain PRF advantage, and the whole bound uses standard
  assumptions only (`nonceAdvantage_split`, `noteEnc_split_ind_cpa_le`).
  Not covered: IND-CCA, many notes (a hybrid), `ct_d`/`tag`, `outgoing_ct`,
  and the hiding of `cm`.
* **Conformance:** `lake exe tzel-conformance` together with `difftest/`
  (Rust, links the guest library) runs random and mutated inputs and
  compares every result. The inputs cover:
  * primitives;
  * `lms_verify` with real signatures and mutations;
  * `merkle_verify`;
  * full valid shield / transfer / unshield witnesses, plus duplicate-input,
    unbalanced and single-word-mutated variants.

  Every `TzelError` variant reachable from these paths is exercised. A run
  of 80 cases (~1.7k checks) takes a few seconds. All runs so far agree.
* **Drift / CI:** `MANIFEST.toml` and `scripts/drift_check.sh`, and
  `.github/workflows/lean.yml` (drift, build plus axiom audit plus smoke
  vector, difftest).
* **Rocq removed:** `coq/`, `ocaml/coq_driver/` and
  `.github/workflows/coq.yml` are deleted. The rest of `ocaml/` still builds
  with `dune build`.

## Findings

* **No missing circuit constraint.** Every safety property the spec asks
  for is implied by the guest's checks:
  * per-asset conservation for every asset;
  * nullifier correctness;
  * Merkle membership with the position range check;
  * LMS authorization under the note's own key over the sighash of exactly
    the committed public outputs;
  * output commitment well-formedness, with the asset included;
  * producer note is tez and positive;
  * input count;
  * disabled unshield change slots are fully zero;
  * the shield pool key binds the signing tree;
  * shield commitments open to the public amounts and asset.

  The `u128` accumulators provably cannot wrap (at most 5 inputs, 4
  outputs, values below 2^64).
* **The guest checks more than the spec requires.** It rejects duplicate
  nullifiers in-circuit, which the spec leaves to the kernel. It also
  requires `v_pub > 0` for unshield.
* **Sighash separation needs one more assumption than CR.** The fold is not
  length-prefixed, so separating statements of different lengths (different
  `N`, or transfer vs unshield) needs `TagFree`: no `H_sigh` output equals
  one of the tag constants `0x01..0x04`. This is preimage resistance for
  four fixed targets. It is cryptographically mild, but it is an assumption
  the Rocq model did not state.
* **Documentation drift** (all items below fixed in the protocol docs,
  2026-12-09, with the rewrite of `README.md`, `specs/spec.md` and
  `docs/whitepaper.tex` for leanVM):
  * Fixed: `specs/spec.md` §Transfer/§Unshield headings, `docs/whitepaper.tex`
    §Transfer and the top-level `README.md` ("Spend up to 7 notes",
    `N=7` benchmarks) said `1 ≤ N ≤ 7`. The guest has `MAX_INPUTS = 5`;
    the docs now say `1 ≤ N ≤ 5`.
  * Fixed: `docs/whitepaper.tex` §Transfer described three outputs and an
    `[…, cm_1, cm_2, cm_3, mh_1, mh_2, mh_3]` public vector. §Unshield
    described a single optional change note and omitted `asset_pub` from
    the public outputs. They now describe the guest's 4 outputs, two
    optional change slots and `asset_pub` (and the shield vector now lists
    `asset_new`).
  * Fixed: `specs/spec.md` §Shield ("debits `v + fee` from `(X, pubkey_hash)`")
    and the top-level README said an FA2 shield's public fee comes from the
    FA2 pool. They (and the whitepaper §Shield, which said the same) now
    follow the kernel (`core/src/lib.rs`, `core/src/kernel_wire.rs`):
    `fee + producer_fee` come from the tez pool.
  * Fixed: `specs/spec.md` §"Aggregated Deposit Pools" said
    `HashMap<pubkey_hash, u64>`. It now says pools are keyed by
    `(asset_id, pubkey_hash)`.
  * Fixed: the spec and whitepaper referred to "Cairo" circuits. They now
    describe the leanVM guest; "Cairo" remains only where the history is
    explained (the output-preimage framing and the felt bound).

## Not done / deferred

* **Hash byte layouts are tested, not proved.** These are BLAKE2s itself,
  `phase6` / `header_word` versus the RFC 8554 byte strings, and the
  felt-hash word packing. Differential testing against the guest covers
  them. Proving them in Lean is possible (bit-vector lemmas without
  `bv_decide`) but was not done.
* **Circuit completeness is proved for the Lean mirror of each `verify`
  only** (see Done). The `main.rs` word-level witness reader is not
  modelled, so that a well-typed honest witness decodes is covered only by
  the difftest's valid witnesses.
* **Trace-shape (constant-flow) properties are not stated.**
* **Kernel-side rules are only stated, not modelled.** These are root set,
  nullifier set, `auth_domain`, registry, fee floor, and pool balances.
  `shieldDebit` captures the kernel's shield pool-debit rule as a spec.
* **Full EU-CMA security of LMS is not formalized** (as before).

## Resumption checklist

1. `cd lean && lake exe cache get && lake build`
2. `./scripts/check_axioms.sh && ./scripts/drift_check.sh`
3. `cargo run --release --manifest-path difftest/Cargo.toml -- "$PWD/.lake/build/bin/tzel-conformance" 300`
4. On drift:
   1. Read the guest diff.
   2. Update the matching `Tzel/Impl/*` mirror (and `Conformance/Main.lean`
      if a struct layout changed).
   3. Re-run the proofs and the difftest.
   4. Bump the SHA in `MANIFEST.toml` in the same commit.
