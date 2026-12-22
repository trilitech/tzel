# Lean model: status

Snapshot of the Lean port (branch `multiasset-leanvm`). PENDING MIGRATION
(below): the model mirrors the old RISC-V
guest `lib.rs` at SHA-256 `50fe42c5…0f9be7` and `main.rs` at
`3b198ca4…e853f` (see `MANIFEST.toml`).

## Pending migration

TzEL now proves the zkDSL guest `circuit/guests/tzel.py` on upstream leanVM.
Every statement hash is now `keccak256(fields ‖ le64(low) ‖ tag)`
(`circuit/HASHES.md`, `hashes/`):

* Merkle nodes carry their level.
* The nullifier is a single hash, and the sighash is one hash per kind.
* The owner tag is taken over the 16-byte LMS `I`, and the LMS layouts are new.
* Amounts are 16-byte fields.
* The guest requires a primary non-tez asset.
* Transaction proofs are zero-knowledge: the prover app proves with `prove_zk`.
* The Shield range checks its three amounts (`v_note`, `fee`,
  `producer_fee`) byte by byte, as the Transfer and the Unshield check
  their values.

Note encryption, its KDF, and the key derivations are unchanged.
Nothing in `lean/` has been edited, so everything still builds. But the
following results no longer describe the code. `MANIFEST.toml` is in
`[migration] status = "pending"`, and `drift_check.sh` pins the new sources.

* **Invalidated: all of `Tzel/Impl/*`.** Every file mirrors the old guest:
  * `Blake2s`, `Blake2sSpec`, `Hashes` (`sighashFold`, `nullifier`,
    `ownerTag`, `commit_eq`, the IVs, `ctOrder`/`ctRoute`/`assetClass`);
  * `Merkle` (`merkleVerify_refines`);
  * `Lmots` and `Lms` (`lmsVerify_refines`, `chain_eq`; `coef_eq` and
    `cksm_eq` are still right);
  * `LmsBlake`, `LmsBytes`, `LmsCalls`, `LmsGuest`, `NoteBlake`;
  * `Spend`, `Transfer`, `Unshield`, `Shield` (`*_sound`, `*_sighash_eq`,
    the public-output layouts);
  * `Soundness` (`*_or_break`), `Completeness` (`*_complete`; it also needs
    `primary ≠ tez`), `Delegation`, `Theft`, `Redirect`
    (`guest_theft_bound`, `guest_redirect_bound`, `guest_unintended_bound`),
    `Ledger` (`guest_no_inflation`, `guest_no_double_spend`);
  * `TraceShape` and `TraceRejected`, whose hash counts are wrong now.
* **Invalidated as a model: Spec definitions with the old hash structure.**
  The proofs stand for the old `spec.md`.
  * `Spec/Hashes` (`NoteHashes`):
    * The two-level nullifier becomes one hash.
    * `sigh`, `fold` and `taggedFold` become one hash of the fields, the kind
      and `n`.
    * `merkle` needs a level.
    * `owner` takes `I`. `Inj3 owner` in `pubSeed` is false for the code.
  * `Spec/Merkle` (`merkle_binding`): needs a level-indexed node hash; the
    proofs carry over.
  * `Spec/Spend` (`fold_binding`, `taggedFold_binding`, `TagFree`): obsolete.
  * `Spec/Transfer`, `Unshield`, `Shield`:
    * `*Sighash`, `pubkeyHash`, `*_sighash_binding`, `shield_pool_binding`.
    * The shield sighash dropped `asset_producer` and changed its field
      order.
    * `TransferPhi` and `UnshieldPhi` lack `primary ≠ tez`; the code is
      stricter.
  * `Spec/Separation`: the statements still hold, but they now follow from
    CR plus distinct tags, not from `TagFree`.
  * `Spec/BreakExtract` (`extract`, `break_le_finders`): it walks the fold;
    needs a rewrite.
  * `Spec/Ledger` and `Frontier` (`fullRoot`, `kernel_root_eq_fullRoot`,
    `treeBinding_kernelRoot`): use the level-tagged tree.
  * `Spec/Delegation`, `Leakage`, `Theft`, `Redirect` (`statement_binding`,
    `redirect_bound_hash`, `break_hash`): survive in substance, but are
    phrased with the fold and `TagFree`.
* **Assumption only: abstract over the hash, re-instantiate the CR
  hypotheses for Keccak with tags.**
  * `Spec/Lmots`, `Lms`, `LmotsReuse`, `LmsGxmss`, `LmsGxmssBlake` (a
    misnomer now), `CRFinder`, `TweakTransfer`. The `I ‖ site` encoding
    injectivity has to be re-proved for the new layout.
  * `Unlinkability`, `TxPrivacy`, `TxPrivacyRO`: they type-check, but their
    zk term is an assumption about the old guest's proofs; it has to be
    re-stated for leanVM's zk mode, which TzEL's proofs now use.
  * `Common/Felt`: amounts are 16 bytes now.
* **Unaffected:**
  * `Common/CR`, `Split`, `UntilBad`;
  * `LmsGxmssPrf` (the signer's private elements are unchanged);
  * the note encryption, KDF and CCA files (`NoteEnc*`, `DemCCA`, `NonceRO`,
    `OutgoingRecovery`);
  * `KeyHierarchy`, `Detection`;
  * `Spec/Blake2s`, though it no longer models any circuit hash.
* **Tooling:**
  * `Conformance/Main.lean` and its smoke vector run the old guest's
    commands.
  * `difftest` compares Lean with the old fork's `tzel-guest`, not with
    `tzel-circuit`.

A migration needs:

* a new `NoteHashes` and a matching `spec.md`;
* Keccak CR hypotheses and proofs that the role encodings are injective;
* Impl mirrors of `tzel.py` and `hashes/src/lib.rs`, with refinement proofs;
* Conformance and difftest retargeted at `tzel-hashes` and `tzel-circuit`.

## Done

* **Project:** Lean v4.36.0 and Mathlib v4.36.0. `lake build` builds the
  whole theory and the `tzel-conformance` executable. There is no `sorry`,
  `admit` or `native_decide`. Every headline theorem uses only `propext`,
  `Classical.choice` and `Quot.sound` (`scripts/check_axioms.sh`, 243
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
* **Impl layer** (mirror of the old RISC-V guest, executable; see "Pending
  migration"):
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
  unshield, the header's witness-only `n_inputs` equal to `N`. The port
  found one gap: the guest rejects unshield `v_pub = 0` (`PublicAmountZero`,
  `unshield_rejects_zero_vpub`), which `UnshieldPhi` and spec.md allowed.
  spec.md §"Unshield" now lists `v_pub > 0` as constraint 9, `UnshieldPhi`
  has it (`vpub_pos`), and `unshield_complete` no longer assumes it.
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
  SM-UD and SM-PRE unchanged (`Spec/TweakTransfer.lean`).
  For the guest (`Impl/LmsBlake.lean`, `Impl/LmsBytes.lean`):
  `lmsPrims_coef_injective` proves the `coef` hypothesis for the RFC base-4
  unpacking; `guestB` is the guest's hash calls as one such `B`, and
  `inst_guest` shows `lmsPrims` gives the same GXMSS instance as
  `lmsOf guestB`. `siteBytes_injective`: at the (prefix, payload) pairs TzEL
  hashes, the BLAKE2s inputs (`I ‖ u32 ‖ u16 ‖ [u8] ‖ felts`) are distinct
  for distinct pairs under one `I`, and `guestB_eval_bytes` shows `guestB` is
  BLAKE2s of them. `guestB` is BLAKE2s of a total injective encoding
  (`allBytes`: those bytes, or a disjoint junk string; chain and leaf tweaks
  outside the GXMSS ranges go to `junk` in `thfEval`), so every `guestB`
  collision under one prefix is a BLAKE2s collision on distinct byte strings
  (`guestB_collision_bytes`). `Spec/CRFinder.lean`: `tcr_le_finder`,
  `cr_le_finder` turn the SM-TCR and CR terms into explicit collision
  finders for `hashBytes` (loss 1); `guest_redirect_bound_bytes`.
  `hashBytes_eq_iff_rfc`: on these inputs a `hashBytes` collision is an RFC
  BLAKE2s-256 collision.
  The guest stays in that range (`Impl/LmsCalls.lean`): `lmsVerifyL` is
  `lms_verify` with each hash call logged (`lmsVerifyL_fst`), and every logged
  call has `q < 2^15`, `i < 133`, `j < 3` and node numbers below `2^16`
  (`lmsVerifyL_sites`), so it is BLAKE2s of a defined `siteBytes`
  (`lmsVerify_calls_bytes`); likewise each step of the signer's `chain` with
  `to ≤ 256` (`chain_calls_bytes`).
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
  `shield_notes_intended`, `unshield_notes_intended`, ROADMAP C3/D3): with
  the kernel's `memo_ct_hash` check, the accepted ciphertexts are the ones the
  owner encrypted, unless there is a forgery or a `memo_ct_hash` collision.
  For unshield the posted notes are the kernel's `expected_notes`
  (`unshieldExpectedNotes`: non-zero change slots, then the fee note).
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
  bound. `guest_redirect_bound`, `guest_unintended_bound` for the guest;
  `guest_redirect_bound_blake` states the guest bound with every GXMSS term
  an advantage against the guest's hash `guestB`, + Pr[hash break].
  `Spec/BreakExtract.lean`: `extract` computes, from a break, a collision of
  `H_merkle`, `H_commit`, `H_owner` or `H_sigh` or an `H_sigh` output equal
  to a domain tag (`extract_valid`; Merkle path walk, commitment openings,
  sighash fold walk); `break_le_finders`: Pr[break] ≤ the advantages of five
  explicit finders. `Impl/NoteBlake.lean`: the guest's note hashes are
  251-bit-masked personalized RFC BLAKE2s (`toBytes_maskFelt`,
  `merkle_bytes`, …), so `break_le_blake` bounds Pr[break] by collision /
  tag-hit finders on `blakeT`. Headline `guest_redirect_bound_hashBytes`:
  Pr[redirect] ≤ an explicit sum of BLAKE2s advantages of explicit
  adversaries (UD and PRE stay games on `guestB = hashBytes ∘ allBytes`).
* **Reusing a one-time key is catastrophic** (`Spec/LmotsReuse.lean`,
  ROADMAP B5). From two TzEL-accepted signatures under one `(I, q)`, the
  explicit forger `lmotsForge` hashes, on each chain, the signature with the
  smaller digit forward. `lmots_reuse_forgery`: the result is accepted on any
  message whose digits, checksum included, meet the target sum and are `≥`
  the pointwise minimum of the two signed digit vectors
  (`lmots_reuse_forgery_honest`: the owner signed twice;
  `lmots_reuse_forgery_cr`: any two accepted signatures, under CR).
  `reuse_forges_new_digits`: there are such vectors that neither signature
  alone dominates, so the target sum does not stop the forger. The existence
  of a message with such digits (a property of `H_mesg`) is not proved.
* **What a delegated prover can do** (`Spec/Leakage.lean`, ROADMAP C5).
  The witness reveals every spent note and every output opening, unique
  under CR (`witness_reveals_inputs`, `witness_reveals_outputs`). From
  `nk_spend` and the public leaf `(cm, pos)` the prover computes the
  nullifier of every note of the address (`prover_predicts_nullifier`); under
  CR of `H_nf` the test is exact (`nullifier_test_exact`), so it learns the
  address's spent state (`prover_learns_spent_state`). Liveness: an accepted
  transfer or unshield that publishes an owner note's nullifier is intended
  or a forgery (`owner_nullifier_consumed_only_by_intended`, `_unshield`), so
  the prover can withhold but not burn the owner's notes
  (`prover_withholds_or_intended`). The prover model is definitional
  (`prover_output_determined`); timing and ordering are not modelled.
* **Trace shape, hash counts** (`Impl/TraceShape.lean`, ROADMAP E6). A
  cost model counting the felt-hash calls of accepted runs, written from the
  code. On well-formed accepted runs: transfer `254 N + 27`
  (`transfer_hashes_public`); unshield `254 N + 16 + 4 k`, `k` the number of
  non-zero change commitments in the public outputs, or a commitment is zero
  (`unshield_hashes_public`); shield 221 (`shield_hashes_const`). The LM-OTS
  chain is the one loop whose length depends on private data
  (`cfChain_eq_steps`: `3 - a_i` steps on chain `i`); the target sum makes the
  total 180 (`lmsVerify_chain_steps`).
  Rejected runs (`Impl/TraceRejected.lean`): each `verify` has an
  instrumented twin `verifyC` returning (result, hashes so far), equal to
  `verify` on the result (`*_verifyC_fst`). A rejected run's count is a
  function of `N`, the error code and the index of the rejecting input or
  output (`transfer_count`, `unshield_count`; shield: of the error code,
  `shield_count`) and at most the accepted count (`*_count_le`). A rejected
  run panics in `main.rs` and yields no proof.
* **BLAKE2s is RFC 7693** (`Spec/Blake2s.lean`, `Impl/Blake2sSpec.lean`,
  ROADMAP B6). The spec transcribes RFC 7693, including the parameter
  block's salt and personalization, and evaluates the RFC Appendix C vector
  and five `hashlib` vectors (empty, two blocks, personalized, keyed, 16-byte
  digest) by `decide +kernel`. The guest mirror's compression equals RFC `F`
  for every input (`compress_eq`); its plain BLAKE2s-256 equals the RFC
  digest for every message under `2^64 - 64` bytes (`hashBytes_spec`,
  `hashPrefix_spec`, which covers every LMS hash); the personalized felt
  hashes are RFC BLAKE2s of the felts' bytes, masked to 251 bits
  (`hash1WithIv_spec`, `hash2WithIv_spec`, `hash3WithIv_spec`,
  `commitF_spec`), and the guest's `IV_*` are the RFC initial states for
  TzEL's personalizations (`guest_ivs`). That the mirror equals the Rust
  guest is still checked by the difftest only.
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
  Many notes to a fixed list of recipients: ≤ the sum of the one-note
  bounds (`Spec/NoteEncMulti.lean`). IND-CCA, with rejecting decryption:
  ≤ 2δ + 2 KEM IND-CCA + one-time DEM IND-CCA, with δ the KEM's correctness
  error (`Spec/NoteEncCCA.lean`, `noteEnc_cca_le_fail`); the DEM term is
  ≤ one-time IND-CPA + 2 INT-CTXT terms, by identical-until-bad
  (`Spec/DemCCA.lean`, `dem_cca_le`, `noteEnc_cca_le_int`). The DEM IND-CPA
  term reduces to the CPA bound's AEAD and derived-nonce terms, and the
  KEM-then-KDF term to KEM IND-CCA + the KDF's PRG advantage, so the CCA
  bound rests on the CPA bound's assumptions with IND-CCA for the KEM
  (`noteEnc_cca_le_base`). Adaptive many-note CCA (`n` recipients,
  decryption oracles for all, `q` challenges): ≤ the sum of `q·n` one-note
  CCA advantages of explicit reductions (`Spec/NoteEncMultiCCA.lean`,
  `multi_cca_le`, `noteEnc_multi_cca_le`). Random-oracle model
  (`Spec/NonceRO.lean`): with `H_mnon` a random oracle the distinguisher may
  query, the derived-nonce advantage is ≤ the AEAD's one-time IND$
  advantage + |Key|/|CT| (`roNonceAdvantage_le`: identical until
  `H_mnon(k, pt)` is asked, which means recovering `k`), and the whole
  one-note IND-CPA bound becomes KEM IND-CPA + KDF PRG + IND$ terms +
  |Key|/|CT|, with no joint assumption (`noteEnc_ro_le`). The many-note and
  CCA bounds have random-oracle versions without the derived-nonce term:
  many notes (`Spec/NoteEncMultiRO.lean`, `noteEnc_multi_ro_le`), one note
  under chosen-ciphertext attack with the decryption oracle and `H_mnon`
  (`Spec/NoteEncCCARO.lean`, `noteEnc_cca_ro_le`: the KEM reductions simulate
  `H_mnon` lazily, the INT-CTXT terms are taken with `H_mnon` random, the DEM
  IND-CPA term is `Spec/NonceRO.lean`'s), and adaptive many-note CCA
  (`Spec/NoteEncMultiCCARO.lean`, `noteEnc_multi_cca_ro_le`). The proofs
  average the standard-model hops over a uniform table of `H_mnon`; lazy
  sampling is a uniform table (`lazy_eager`, proved here because VCV-io's
  version sits in a module the project does not build). Without the factor
  `n` (`Spec/NoteEncMultiUser.lean`): the many-note CCA advantage is ≤ `q`
  multi-user advantages, the multi-user notion being the many-note game with
  one challenge (`multi_cca_le_mu`; the reduction forwards challenge `j` and
  encrypts the others itself, refusing them at decryption); multi-user ≤ `n`
  single-user (`mu_le_su`); together the `q·n` form (`multi_cca_le_mu_su`).
  The multi-user notion covers the whole note encryption, not the KEM alone.
* **Outgoing ciphertexts** (`Spec/OutgoingRecovery.lean`, ROADMAP E2).
  Without `outgoing_seed`, ≤ q outputs with distinct `cm`: ≤ 2 PRF
  advantages of `H_ovk` + q one-time AEAD terms (`outgoing_ind_cpa_le`).
* **Key hierarchy** (`Spec/KeyHierarchy.lean`, ROADMAP E3). Inclusions
  detection ⊂ incoming ⊂ full ⊂ spend as maps (`capabilities_derive`). With
  `H` a PRF, full view is independent of the spend seed, guessing `ask_base`
  or `nk` from it is ≤ two PRG advantages + 1/|F|, and detection keys are
  independent of the incoming keys (`detect_view_independent`).
* **Detection server** (`Spec/Detection.lean`, ROADMAP E4). Its view (detect
  key, `ek_v`, detection data, note ciphertext) is indistinguishable from one
  with a dummy plaintext (`detection_server_simulatable`).
* **Unlinkability** (`Spec/Unlinkability.lean`, ROADMAP E5). Two transactions
  of the same shape are indistinguishable from their nullifiers, commitments
  and proof: ≤ 2 leanVM zero-knowledge advantages (a hypothesis, for a
  simulator given the public outputs) + 2 PRF advantages of `H_nf` keyed by
  `nk_spend` + q one-time commitment-hiding terms (`unlinkability_le`).
  With `rcm = H_rcm(rseed)` as in the code, each hiding term gains two PRG
  advantages of `H_rcm` (`unlinkability_seed_le`).
  Whole transaction (`Spec/TxPrivacy.lean`): the statement also carries each
  output's detection data, memo ciphertext and `outgoing_ct`, and a public
  part (root, fee; for an unshield `v_pub`, asset and recipient) that is
  equal in both worlds. ≤ per world (ZK + PRF of `H_nf` + E2's bound + E1's
  many-note bound) + per output (hiding + 2 PRG of `H_rcm`)
  (`tx_privacy_le_std`), plus the probability of a repeated output commitment
  in each world for the game the protocol runs (`tx_privacy_std`); unshield:
  `unshield_privacy_le`. Recipients are fixed per output and equal in both
  worlds (hiding the receiving address would need FrodoKEM anonymity); one
  transaction. With `H_mnon` a random oracle the observer may query
  (`Spec/TxPrivacyRO.lean`): the same bound with E1's random-oracle many-note
  bound for the memos, so no derived-nonce assumption (`tx_privacy_ro_le`,
  `tx_privacy_ro`). The ZK, PRF, E2 and hiding reductions there draw a whole
  table of `H_mnon` before running the standard reduction (equal in law to
  lazy sampling, but not efficient as written); E1's reduction simulates
  `H_mnon` by forwarding to its own oracle.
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
  required `v_pub > 0` for unshield, which spec.md now lists too.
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

* **Some hash byte layouts are tested, not proved:** `phase6` /
  `header_word` versus the RFC 8554 byte strings. Differential testing
  against the guest covers them. BLAKE2s itself and the felt-hash packing
  are proved (ROADMAP B6).
* **Circuit completeness is proved for the Lean mirror of each `verify`
  only** (see Done). The `main.rs` word-level witness reader is not
  modelled, so that a well-typed honest witness decodes is covered only by
  the difftest's valid witnesses.
* **Trace shape is modelled only as hash-call counts.**
  The count is a model written beside the code, not extracted from it, and
  the control flow itself depends on private digits (only the counts do not).
  Non-hash rows are not counted. A rejected run's count depends on which
  check failed and where (private), but such a run yields no proof.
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
