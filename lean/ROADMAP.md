# Formal verification roadmap

The goal is to verify all of TzEL. We get there in stages:

1. Prove every security property on Lean models of TzEL.
2. Keep the models matched to the code: first by drift checks and differential
   tests, then by proof (code extracted from the Rust).
3. Extend the models until they cover the whole system.

`STATUS.md` records what is proved today. This file says what "all the
properties" means, who the adversaries are, and the order in which we prove
things.

## Trust boundary

**Scope: we check that *we* didn't get it wrong, in the spec or in our
implementation. Vendor code (leanVM, the primitive crates) is trusted for
now.** So cryptographic primitives are trusted, and everything we built from
them is proved.

Trusted (hypotheses, never Lean axioms; `scripts/check_axioms.sh` enforces
this):

* **leanVM.** If the verifier accepts a proof for the pinned guest, a witness
  exists that makes the guest accept with those public outputs (soundness).
  The proof reveals only the public outputs and the table heights (zero
  knowledge). We don't verify the zkVM, WHIR or the VEIL compiler for now.
* **BLAKE2s** has the standard hash properties the proofs name: collision
  and target-collision resistance, preimage resistance, undetectability as a
  tweakable hash, and, only where a proof needs it, behaving as a random
  oracle. Today's deterministic theorems end in `∨ break` disjuncts that
  name exactly which property a counterexample would break.
* **FrodoKEM-976 is IND-CCA2, and ChaCha20-Poly1305 is a secure AEAD.** We do
  not reduce them to lattice hardness.

Proved, not assumed: every *construction* on top of the primitives. That
covers LMS / LM-OTS with the target-sum rule (B4), note encryption with its
derived nonce (E1, E2), the key hierarchy (E3), the circuits and the kernel.

**Implementations of primitives:** where we implement a primitive ourselves,
the obligation is functional correctness against the standard algorithm, not
a security proof. Today that is the in-circuit BLAKE2s (guest SDK
`blake2s.rs`, mirrored in `Impl/Blake2s.lean`), to be proved equal to RFC
7693. Native BLAKE2s, ChaCha20-Poly1305 and FrodoKEM come from published
crates (`blake2s_simd`, `chacha20poly1305`, `frodo-kem = 0.1.0`). Those are
vendor code and trusted for now. Any in-house reimplementation would get a
correctness proof.

**Quantum adversaries.** The signature route below (VCV-io's GXMSS theorem)
is a standard-model reduction to hash properties, so no random oracle is
needed. It gives post-quantum security if those hash properties hold against
quantum adversaries *and* the reduction is quantum-safe (straight-line, no
rewinding). That second condition must be checked, and stated, before we
claim "post-quantum, proved".
* **Execution.** The kernel and wallet run the code we model. Proving that the
  code matches the model is the code-connection stage below.

## Adversaries

| Adversary | Holds / controls |
|---|---|
| Any user | Arbitrary proofs and operations, their own keys |
| Delegated prover (proving service) | The full witness of the transactions it proves: `nk_spend_j`, `auth_root_j`, the LMS signature, note openings, paths |
| Relayer, sequencer, DAL publisher | Calldata in transit, ordering, inclusion |
| Observer | Everything on chain |
| Detection server | `dk_d_j` or `detect_root` |
| Viewing-key holder | `incoming_seed`, `outgoing_seed`, or `(nk, incoming_seed)` |

## Properties

Status: **done** means proved in Lean; **model** means stated or proved only
on the spec, not yet for the guest or kernel; **todo** means not started.

### A. Ledger integrity (against any user)

| # | Property | Status |
|---|---|---|
| A1 | No value is created in a transaction, per asset | done: `transfer_sound`, `unshield_sound`, `two_accumulator_conservation` |
| A2 | No note is spent twice within a transaction | done: `*_distinct_positions_or_break` |
| A3 | No note is spent twice across transactions | done (model): `Spec/Ledger.lean` `no_double_spend`. An input accepted against a root in the window with a fresh nullifier spends a live note at a never-spent position |
| A4 | Over any sequence of operations, total private value per asset equals what was shielded minus what was unshielded and paid in fees | done (model, as the safety inequality): `no_inflation`. In every reachable state, pools plus unspent-note value ≤ supply, per asset |
| A5 | Deposit pools never go negative, and a shield mints exactly what the pools are debited (including the FA2 tez producer fee) | done (model): pools are debited only when funded (kernel check), and `inv_shield` accounts the debit split of `PreparedShield::pool_debits` exactly |
| A6 | Circuit completeness: an honest witness is accepted (users can't get stuck) | done: `Impl/Completeness.lean`, `InputNoteWitness.verify_complete`, `shield_complete`, `transfer_complete`, `unshield_complete`. Extra hypotheses: array lengths and header `n_inputs = N`. The one gap found (the guest rejects unshield `v_pub = 0`, `unshield_rejects_zero_vpub`) is closed: spec.md constraint 9 and `UnshieldPhi.vpub_pos` now require `v_pub > 0` |

### B. Spend authority and unforgeability

| # | Property | Status |
|---|---|---|
| B1 | An accepted spend carries a valid LMS signature, under the note's own key, over exactly this statement | done: soundness plus `*_sighash_binding_or_break` |
| B2 | A note cannot be spent with the wrong nullifier key | done: `input_binding` (CR) |
| B3 | LMS structural no-forward-forgery, and accepted ⇒ valid RFC 8554 signature | done |
| B4 | LMS with the target-sum rule is (strongly) unforgeable, with a concrete bound in the hash properties, as long as each one-time key signs once | done: `Spec/LmsGxmss.lean` builds the GXMSS instance (tweakable hash from the LMS hash sites, VCV-io's target-sum encoding over the RFC digits). `tzel_verify_gxmss` proves every TzEL-accepted signature is GXMSS-accepted, and `tzel_lms_strong_unforgeability` instantiates DKKW25 Theorem 1. (1) `Spec/LmsGxmssPrf.lean`, `tzel_lms_strong_unforgeability_prf`, the same bound plus one PRF advantage when `I`, the chain starts (RFC 8554 App. A) and the randomizers `C` are derived from `ask` (VCV-io's PRF-derived GXMSS). (2) `Spec/LmsGxmssBlake.lean`: every hash site and `junk` are one abstract hash `B` (BLAKE2s) under distinct domain-separation prefixes; `tzel_lms_strong_unforgeability_blake` bounds SUF by advantages against `B` of explicit reductions: SM-TCR with twice DKKW's target counts, loss 1 (`tcr_advantage_le`; the leaf is a two-hash composition), collision resistance under `D_MESG`, loss 1 (`enc_advantage_le`, given `coef` injective), SM-UD and SM-PRE with equal advantages (`Spec/TweakTransfer.lean`). Guest: `lmsPrims_coef_injective` (RFC base-4 unpacking), `inst_guest` (`lmsPrims` is `lmsOf guestB`, the guest's hash calls as one `B`), `siteBytes_injective` / `guestB_collision_bytes` (`Impl/LmsBytes.lean`: at the pairs TzEL hashes the BLAKE2s inputs are an injective byte layout, so a `guestB` collision is a BLAKE2s collision). `guestB = hashBytes ∘ allBytes` with `allBytes` injective; `tcr_le_finder`/`cr_le_finder` (`Spec/CRFinder.lean`) make the SM-TCR and CR terms explicit `hashBytes` collision finders (`guest_redirect_bound_bytes`); UD/PRE stay games on `guestB` (they sample a hidden input, so they are not keyless properties of `hashBytes`). (3) `Spec/Redirect.lean`: `redirect_bound`, see C1. The guest stays in range (`Impl/LmsCalls.lean`): every hash `lms_verify` makes has `q < 2^15`, `i < 133`, `j < 3` (`lmsVerify_calls_bytes`), and so is every step of the signer's `chain` with `to ≤ 256` (`chain_calls_bytes`). |
| B6 | The in-circuit BLAKE2s equals RFC 7693 (implementation correctness of a primitive) | done for the Lean mirror: `Spec/Blake2s.lean` transcribes RFC 7693 (G, rounds, F with counter and final flag, the §2.8 parameter block with salt and personalization, padding, digest), checked on the RFC Appendix C vector and five `hashlib` vectors (`decide +kernel`). `Impl/Blake2sSpec.lean`: `compress_eq` (any state, block, counter, flag), `hashBytes_spec` / `hashPrefix_spec` (any message under `2^64 - 64` bytes), `hash1/2/3WithIv_spec`, `commitF_spec` (every input, personalization `p`), `guest_ivs` (the guest IVs are the RFC initial states for TzEL's personalizations). The mirror equalled the old Rust guest by the differential test only, now retired with that guest (Stage 3) |
| B5 | Reusing a one-time key really is catastrophic (a forgery exists), so the wallet obligation is necessary | done (conditional on the digits): `Spec/LmotsReuse.lean`. `lmotsForge` is an explicit forger from two signatures under one `(I, q)`. `lmots_reuse_forgery`: its output is TzEL-accepted on any `msg3` whose digits (checksum included) meet the target sum and dominate the pointwise minimum of the two signed digit vectors (`_honest` for an owner signing twice, `_cr` for any two accepted signatures). `reuse_forges_new_digits`: such vectors exist that neither signature alone dominates. Not proved: how many randomizers `C3` a forger must try to hit such digits (a property of `H_mesg`) |

### C. The delegated prover cannot steal

| # | Property | Status |
|---|---|---|
| C1 | Every transaction the kernel accepts that spends one of the owner's notes has exactly a statement the owner intended: outputs, fee, recipient, `v_pub`, asset, memo hashes. Otherwise there is an LMS forgery under the owner's key or a hash break | done: `transfer_no_redirect_or_break`, `unshield_no_redirect_or_break` (`Impl/Delegation.lean`). End to end (`Spec/Redirect.lean`): in a game where the adversary gets the owner's LMS public key and a signing oracle for the statements it chooses, Pr[it outputs an accepted transfer, unshield or shield under the owner's key whose statement was never signed] ≤ GXMSS SUF advantage of the explicit `redirectReduction` + Pr[hash break] (`redirect_bound`; six hash terms: `redirect_bound_hash`; break → `NoteCR`/sighash/`TagFree`/`ofU64` failure: `break_hash`). `unintended_bound`: if the owner signs only intended statements, Pr[accepted ∧ unintended] has the same bound. Guest form: `guest_redirect_bound`, `guest_unintended_bound` (`Impl/Redirect.lean`); `guest_redirect_bound_blake` (`Impl/LmsBlake.lean`) with the GXMSS term as advantages against the guest's hash. Break term: `extract_valid`, `break_le_finders` (`Spec/BreakExtract.lean`: explicit collision / tag-hit finders), `break_le_blake` (`Impl/NoteBlake.lean`: on masked personalized RFC BLAKE2s). Headline: `guest_redirect_bound_hashBytes` (`Impl/LmsGuest.lean`), Pr[redirect] ≤ explicit sum of BLAKE2s advantages |
| C2 | The prover cannot spend any other note of the same address, and cannot reuse the authorization for different effects | done, as a probability: `Spec/Theft.lean`. `transfer_theft_bound`: in a game where the adversary gets the owner's LMS public key and a signing oracle for any messages it likes, Pr[it outputs an accepted transfer spending under the owner's key whose sighash was never signed] ≤ the GXMSS strong-unforgeability advantage of an explicit reduction. `transfer_theft_bound_hash` turns that into the six hash-property terms. `claim_theft_bound` covers transfer, unshield and shield at once, and `guest_theft_bound` (`Impl/Theft.lean`) states it for adversaries that output guest inputs the guest's `verify` accepts. `redirect_bound` (C1) also covers reuse of a signature for a different statement; with B4 (2) the GXMSS term is a sum of advantages against the hash, for the guest too (`guest_redirect_bound_blake`), and with the break term, a sum of BLAKE2s advantages (`guest_redirect_bound_hashBytes`) |
| C3 | The prover cannot swap memo, detection or sender-recovery data | done (spec): `transfer_notes_intended`, `shield_notes_intended`, `unshield_notes_intended`. The kernel accepts only posted data hashing to the statement's `memo_ct_hash`, and with C1 that statement is intended. For unshield the posted notes are those of `apply.rs` `expected_notes` (`unshieldExpectedNotes`: non-zero change slots, then the fee note) |
| C4 | A shield prover cannot redirect a pool draw | done: `shield_no_redirect_or_break`; end to end, the shield case of `redirect_bound` / `guest_redirect_bound` (see C1) |
| C5 | What the prover *can* do, stated precisely: withhold (liveness), learn values, and learn spent state for that address | done (spec, modest): `Spec/Leakage.lean`. The witness reveals each spent note and each output opening, unique under CR (`witness_reveals_inputs`, `witness_reveals_outputs`). From `nk_spend` and public `(cm, pos)` the prover computes every nullifier of the address (`prover_predicts_nullifier`), with no false positives under CR of `H_nf` (`nullifier_test_exact`), so it learns the address's spent state (`prover_learns_spent_state`). A prover is a function of witness and randomness (`prover_output_determined`, definitional); an accepted transfer or unshield publishing an owner note's nullifier is intended or a forgery (`owner_nullifier_consumed_only_by_intended[_unshield]`, `prover_withholds_or_intended`), so withholding is its only liveness power. Not covered: timing and ordering of intended statements |

### D. Relayer, sequencer and cross-deployment replay

| # | Property | Status |
|---|---|---|
| D1 | A proof is never valid in another deployment (`auth_domain`) or for another circuit | done: `cross_circuit_separation_or_break`, domain in the sighash |
| D2 | Replay in the same deployment is rejected by the nullifier set | done (model): `no_double_spend` |
| D3 | Calldata mutation in transit is rejected (`memo_ct_hash`) | done (spec): same theorems; the kernel check is the hypothesis `posted.map H = memos` (`decode_notes`) |

### E. Confidentiality: nobody reads what we don't share

| # | Property | Status |
|---|---|---|
| E1 | Memo confidentiality: without `dk_v_j`, the note ciphertext (`ct_v`, `encrypted_data`) reveals nothing about `(v, rseed, memo)`. This reduces to FrodoKEM IND-CCA2 and AEAD security, including the derived-nonce design | done. One note, IND-CPA (`Spec/NoteEnc.lean`): ≤ KEM IND-CPA + KDF PRG + AEAD one-time IND-CPA + derived-nonce term (`noteEnc_ind_cpa_le`); the derived-nonce term is a joint BLAKE2s/ChaCha20 assumption because the AEAD key is shared with `H_mnon`, a plain PRF advantage with domain-separated keys (`noteEnc_split_ind_cpa_le`). Many notes, IND-CPA: ≤ the sum of one-note bounds (`noteEnc_multi_ind_cpa_le`). One note, IND-CCA with rejecting decryption: ≤ 2δ (KEM correctness error) + 2 (KEM IND-CCA + KDF PRG) + AEAD one-time IND-CPA + 2·derived-nonce + 2 INT-CTXT, the CPA bound's assumptions with IND-CCA for the KEM (`Spec/NoteEncCCA.lean`, `Spec/DemCCA.lean`, `noteEnc_cca_le_base`). Adaptive many-note IND-CCA, `n` recipients and `q` challenges: ≤ the sum of `q·n` one-note CCA advantages (`Spec/NoteEncMultiCCA.lean`, `multi_cca_le`, `noteEnc_multi_cca_le`). Derived nonce with `H_mnon` a random oracle the adversary may query (`Spec/NonceRO.lean`): ≤ one-time IND$ advantage of the AEAD + \|Key\|/\|CT\| (`roNonceAdvantage_le`; identical until `H_mnon(k, pt)` is asked, which is key recovery); the one-note IND-CPA bound in the random-oracle model has no joint assumption: KEM IND-CPA + KDF PRG + IND$ terms + \|Key\|/\|CT\| (`noteEnc_ro_le`). Random-oracle versions of the other bounds, none with a derived-nonce assumption: many notes, IND-CPA (`Spec/NoteEncMultiRO.lean`, `noteEnc_multi_ro_le`: the sum of one-note random-oracle bounds); one note, IND-CCA with the decryption oracle and `H_mnon` (`Spec/NoteEncCCARO.lean`, `noteEnc_cca_ro_le`: 2δ + 2 (KEM IND-CCA + KDF PRG) for reductions that simulate `H_mnon` lazily + 2 random-oracle INT-CTXT + the IND$ terms and \|Key\|/\|CT\|); adaptive many-note IND-CCA (`Spec/NoteEncMultiCCARO.lean`, `noteEnc_multi_cca_ro_le`: the sum of `q·n` one-note random-oracle CCA bounds). The proofs average the standard-model hops over a uniform table of `H_mnon` (`lazy_eager`). Factor `n` (`Spec/NoteEncMultiUser.lean`): with the multi-user notion = the many-note game with one challenge (`n` keys, all decryption oracles, one adaptive challenge), the many-note CCA advantage is ≤ `q` multi-user advantages (`multi_cca_le_mu`), and multi-user ≤ `n` single-user (`mu_le_su`), so both the `q` form and the `q·n` form are available (`multi_cca_le_mu_su`). The multi-user notion is for the whole note encryption: splitting it into multi-user KEM IND-CCA + single-key DEM terms would redo the one-note CCA proof with `n` keys, not done |
| E2 | Sender-recovery ciphertexts are confidential without `outgoing_seed` (PRF assumption on `H_ovk`) | done (`Spec/OutgoingRecovery.lean`, `encrypt_outgoing_recovery`): for ≤ q outputs with distinct `cm`, advantage ≤ 2 PRF advantages of `H_ovk` + q one-time AEAD terms (`outgoing_ind_cpa_le`). The nonce `H_ovn(key, cm)` is part of the one-time term |
| E3 | Capability separation matches spec.md §"Capability Levels": detection ⊂ incoming view ⊂ full view ⊂ spend. No viewing key gives spend authority or `nk` | done (`Spec/KeyHierarchy.lean`): the derivations of `core/src/lib.rs`; inclusions as maps between capability levels (`capabilities_derive`); with `H` a PRF under distinct tags, the levels are PRGs (`prg2_eq_prf`, `prg3_eq_prf`). Full view is independent of the spend seed (`view_spend_pseudorandom`); from full view, guessing `ask_base` or `nk` succeeds with ≤ two PRG advantages + 1/|F| (`full_view_ask_guess_le`, `view_nk_guess_le`); detection is independent of the incoming keys (`detect_view_independent`). Not modelled: public address data (`nk_tag`, `auth_root`) |
| E4 | A detection server learns only the tags, and cannot decrypt memos | done (`Spec/Detection.lean`): a server holding `detect_root` and the address's `ek_v`, choosing the plaintext and seeing the detection data and note ciphertext, cannot tell it from an encryption of a dummy: ≤ the E3 independence terms (twice) + the one-note E1 bound (`detection_server_simulatable`) |
| E5 | On-chain unlinkability: the public outputs (commitments, nullifiers) reveal nothing about values, owners or which notes were spent, assuming leanVM zero knowledge | done (`Spec/Unlinkability.lean`): two transactions of the same shape are indistinguishable from nullifiers, commitments and proof, ≤ 2 leanVM ZK advantages (hypothesis: a simulator from the public outputs) + 2 PRF advantages of `H_nf` in `nk_spend` + q one-time commitment-hiding terms (`unlinkability_le`); with `rcm = H_rcm(rseed)`, each hiding term gains two PRG advantages of `H_rcm` (`unlinkability_seed_le`). Whole transaction (`Spec/TxPrivacy.lean`): statement = public part + nullifiers + commitments + per output detection data, memo ciphertext and `outgoing_ct`, plus the proof. Root and fee (and for an unshield `v_pub`, asset and recipient) are the public part, equal in both worlds by admissibility, as are the shape and the recipient of each output. ≤ Σ over the two worlds of (ZK + PRF of `H_nf` + E2's bound `outgoing_ind_cpa_le` + E1's many-note bound `noteEnc_multi_ind_cpa_le`) + per output (hiding + 2 PRG of `H_rcm`) (`tx_privacy_le_std`); the game the protocol runs adds the probability of a repeated output commitment per world (`tx_privacy_coll_le`, `tx_privacy_std`); unshield: `unshield_privacy_le`. With `H_mnon` a random oracle the observer may query (`Spec/TxPrivacyRO.lean`, `tx_privacy_ro`): the same shape with E1's random-oracle many-note bound (`noteEnc_multi_ro_le`) for the memos, so no derived-nonce assumption; the other reductions draw a table of `H_mnon` eagerly. Detection data needs no term (it depends only on the recipient). Not covered: hiding the receiving address from someone who knows it (FrodoKEM anonymity), several transactions |
| E6 | Trace shape: every leanVM table height depends only on public data (the constant-flow property `zk_table_heights_are_independent_of_private_witness_values` tests) | partial (hash counts): `Impl/TraceShape.lean`, a model of the felt-hash calls written from the code. On well-formed accepted runs: `transfer_hashes_public` gives `254 N + 27`, `unshield_hashes_public` gives `254 N + 16 + 4 k` with `k` the non-zero change commitments (or a zero commitment), `shield_hashes_const` gives 221. The only loop of private length is the LM-OTS chain (`cfChain_eq_steps`: `3 - a_i` steps on chain `i`); the target sum fixes the total at 180 (`lmsVerify_chain_steps`). Rejected runs: `Impl/TraceRejected.lean` instruments each `verify` as `verifyC` (result, hashes so far), with `verifyC_fst` = `verify`. A rejected run's count is a function of `N`, the error code and the index of the rejecting input or output (`transfer_count`, `unshield_count`; `shield_count`: of the error code alone), and never exceeds the accepted count (`*_count_le`). A rejected run panics in `main.rs` and produces no proof, so the count is not revealed by one. The control flow itself is not witness-independent, only the counts. Todo: a cost model derived from the code, rows other than hash calls |

### F. Wallet obligations (preconditions, made explicit)

These are hypotheses of the theorems above. Each needs a matching check in
the wallet code:

* never sign twice with one LM-OTS index (B4, B5);
* accept a note only after recomputing `cm` (spec.md §"Wallet Note
  Acceptance");
* canonicalize ticketer addresses before deriving `asset_id`.

## Order of work

**Stage 1: deterministic theorems on the existing model.**
1. ~~C1, C3, C4 composition theorems for the three circuits.~~ Done.
2. ~~Kernel ledger model~~ Done (`Spec/Ledger.lean`). `TreeBinding`
   is proved for the perfect depth-48 zero-padded tree (`treeBinding_fullRoot`,
   from Merkle CR), giving `no_inflation_fullRoot` and
   `no_double_spend_fullRoot`. The kernel's incremental frontier algorithm
   (`state.rs` `append_leaf`) computes `fullRoot` (`Spec/Frontier.lean`,
   `kernel_root_eq_fullRoot`, `treeBinding_kernelRoot`). Open: the
   correspondence of the models to the Rust code (by review today, by
   extraction in Stage 3).
3. ~~A6 circuit completeness.~~ Done. Proofs of the byte-level hash layouts (BLAKE2s,
   RFC 8554 strings, word packing), which are only tested today.
4. C5 leakage statements, and E6 as a trace-shape model.

**Stage 2: game-based cryptography,** with VCV-io (Lean 4 security games; its main branch pins our exact Mathlib). The target is one bound per property, for example Pr[the prover redirects funds] ≤ ε, with ε a sum of primitive advantages. The Stage 1 theorems are the reduction step. Then:
1. B4 via GXMSS. Then C2, and the end-to-end bounds for C1 and C4.
2. E1, E2: note encryption confidentiality.
3. E3, E4, E5: key-hierarchy separation and on-chain privacy.

**Stage 3: connect the models to the code.** Use Aeneas (Rust to Lean) on the
guest `lib.rs`, which is `no_std` and mostly pure functions, and prove that
the extracted code equals `Tzel/Impl`. This replaces "tested equal" with
"proved equal". Then do the same for the kernel crates (`core/src`) against
the ledger model, and for the wallet's key derivation and note encryption.
