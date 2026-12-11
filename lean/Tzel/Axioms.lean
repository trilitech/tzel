import Tzel

/-!
# Axiom audit

`lake env lean Tzel/Axioms.lean` prints the axioms every headline theorem
depends on.  `scripts/check_axioms.sh` (run in CI) fails unless each list is a
subset of Lean's three standard axioms `propext`, `Classical.choice`,
`Quot.sound` — in particular no `sorryAx` and no `Lean.ofReduceBool`
(`native_decide`).  Cryptographic assumptions are never axioms: they are
hypotheses (`Inj2 …`, `NoteCR …`, `TagFree …`) or appear as the `∨ …Break`
disjunct of the `_or_break` theorems.
-/

open Tzel Tzel.Spec Tzel.Impl

-- Circuit soundness (guest accepts ⇒ spec safety predicate), no crypto assumptions
#print axioms transfer_sound
#print axioms unshield_sound
#print axioms shield_sound

-- Circuit completeness (spec predicate ⇒ guest accepts), ROADMAP A6
#print axioms InputNoteWitness.verify_complete
#print axioms shield_complete
#print axioms transfer_complete
#print axioms unshield_complete
#print axioms unshield_rejects_zero_vpub

-- Refinements of the building blocks
#print axioms merkleVerify_refines
#print axioms lmsVerify_refines
#print axioms lmotsDigits_toNat
#print axioms chain_eq
#print axioms cfChain_eq
#print axioms ctEq_spec
#print axioms assetClass_spec

-- Binding properties for the guest (hypothesis-free, `∨ break` form)
#print axioms transfer_distinct_positions_or_break
#print axioms unshield_distinct_positions_or_break
#print axioms nullifier_determinism_or_break
#print axioms lms_no_forward_forgery_or_break
#print axioms lmsVerify_rfc_valid
#print axioms transfer_sighash_binding_or_break
#print axioms cross_circuit_separation_or_break
#print axioms shield_pool_binding_or_break

-- The delegated prover cannot redirect funds (ROADMAP C1, C3, C4)
#print axioms transfer_no_redirect_or_break
#print axioms unshield_no_redirect_or_break
#print axioms shield_no_redirect_or_break
#print axioms statement_binding
#print axioms Tzel.Spec.transfer_no_redirect
#print axioms Tzel.Spec.unshield_no_redirect
#print axioms Tzel.Spec.shield_no_redirect

-- LMS is a GXMSS instance; strong unforgeability (ROADMAP B4)
#print axioms Tzel.Spec.Gxmss.tzel_verify_gxmss
#print axioms Tzel.Spec.Gxmss.tzel_lms_strong_unforgeability
#print axioms Tzel.Spec.GxmssPrf.tzel_lms_strong_unforgeability_prf
#print axioms Tzel.Spec.GxmssPrf.tzel_honest_ots_eq

-- Spec-level theorems (CR as injectivity hypotheses)
#print axioms two_accumulator_conservation
#print axioms merkle_binding
#print axioms auth_binding
#print axioms lmots_no_dominance
#print axioms target_sum_no_dominance
#print axioms lms_completeness
#print axioms lms_soundness_reduces_to_lmots
#print axioms tzel_lms_verify_implies_rfc
#print axioms tzel_lms_no_forward_forgery
#print axioms input_binding
#print axioms nullifier_determinism
#print axioms distinct_nf_distinct_pos
#print axioms transfer_sighash_binding
#print axioms unshield_sighash_binding
#print axioms shield_sighash_binding
#print axioms shield_pool_binding
#print axioms shield_kernel_conservation
#print axioms transfer_ne_unshield
#print axioms pubkey_ne_sighashes

-- Kernel ledger: invariant over any run, no inflation, no double spend (ROADMAP A3-A5, D2)
#print axioms Tzel.Spec.Ledger.reachable_inv
#print axioms Tzel.Spec.Ledger.no_inflation
#print axioms Tzel.Spec.Ledger.no_double_spend
#print axioms Tzel.Spec.Ledger.treeBinding_fullRoot
#print axioms Tzel.Spec.Ledger.no_inflation_fullRoot
#print axioms Tzel.Spec.Ledger.no_double_spend_fullRoot

-- The kernel's incremental frontier tree computes `fullRoot` (ROADMAP A3-A5)
#print axioms Tzel.Spec.Ledger.appendAll_root
#print axioms Tzel.Spec.Ledger.kernel_root_eq_fullRoot
#print axioms Tzel.Spec.Ledger.treeBinding_kernelRoot

-- Posted note data is the owner's (ROADMAP C3, D3)
#print axioms Tzel.Spec.transfer_notes_intended
#print axioms Tzel.Spec.shield_notes_intended
#print axioms Tzel.Spec.unshield_payout_intended

-- Pr[a delegated prover steals] <= LMS unforgeability bound (ROADMAP C1/C2 end to end)
#print axioms Tzel.Spec.Theft.transfer_theft_bound
#print axioms Tzel.Spec.Theft.transfer_theft_bound_hash
#print axioms Tzel.Spec.Theft.claim_theft_bound
#print axioms Tzel.Impl.Theft.guest_theft_bound

-- Ledger theorems for the concrete guest
#print axioms Tzel.Impl.Ledger.guest_no_inflation
#print axioms Tzel.Impl.Ledger.guest_no_double_spend

-- Note-ciphertext confidentiality: IND-CPA <= KEM + KDF + AEAD + nonce terms (ROADMAP E1)
#print axioms Tzel.Spec.NoteEnc.noteEnc_le_kem_dem
#print axioms Tzel.Spec.NoteEnc.tzKem_ind_cpa_le
#print axioms Tzel.Spec.NoteEnc.tzDem_ind_cpa_le
#print axioms Tzel.Spec.NoteEnc.noteEnc_ind_cpa_le
#print axioms Tzel.Spec.NoteEnc.nonceAdvantage_split
#print axioms Tzel.Spec.NoteEnc.tzDem_split_ind_cpa_le
#print axioms Tzel.Spec.NoteEnc.noteEnc_split_ind_cpa_le

-- Track A additions
-- C3 for unshield: the posted notes are the owner's
#print axioms Tzel.Spec.unshield_notes_intended
-- B5: two signatures under one one-time key give a forgery
#print axioms Tzel.Spec.recoverAll_forge
#print axioms Tzel.Spec.lmots_reuse_forgery
#print axioms Tzel.Spec.lmots_reuse_forgery_honest
#print axioms Tzel.Spec.lmots_reuse_forgery_cr
#print axioms Tzel.Spec.reuse_forges_new_digits
-- C5: what the delegated prover can do (learn, predict nullifiers, withhold)
#print axioms Tzel.Spec.witness_reveals_inputs
#print axioms Tzel.Spec.witness_reveals_outputs
#print axioms Tzel.Spec.prover_predicts_nullifier
#print axioms Tzel.Spec.nullifier_test_exact
#print axioms Tzel.Spec.prover_learns_spent_state
#print axioms Tzel.Spec.prover_output_determined
#print axioms Tzel.Spec.owner_nullifier_consumed_only_by_intended
#print axioms Tzel.Spec.owner_nullifier_consumed_only_by_intended_unshield
#print axioms Tzel.Spec.prover_withholds_or_intended
-- E6: hash counts of accepted runs depend only on public data
#print axioms Tzel.Impl.cfChain_eq_steps
#print axioms Tzel.Impl.lmsVerify_chain_steps
#print axioms Tzel.Impl.transfer_hashes_public
#print axioms Tzel.Impl.unshield_hashes_public
#print axioms Tzel.Impl.shield_hashes_const
-- E6: hash counts of every run (rejected ones too), instrumented verify = verify
#print axioms Tzel.Impl.lmsVerifyC_cost
#print axioms Tzel.Impl.InputNoteWitness.verifyC_cost
#print axioms Tzel.Impl.TransferHeader.verifyC_fst
#print axioms Tzel.Impl.transfer_count
#print axioms Tzel.Impl.transfer_count_le
#print axioms Tzel.Impl.UnshieldHeader.verifyC_fst
#print axioms Tzel.Impl.unshield_count
#print axioms Tzel.Impl.unshield_count_public
#print axioms Tzel.Impl.unshield_count_le
#print axioms Tzel.Impl.ShieldTx.verifyC_fst
#print axioms Tzel.Impl.shield_count
#print axioms Tzel.Impl.shield_count_le
-- B4 range side-condition: every LMS hash the guest makes has a defined (injective) byte layout
#print axioms Tzel.Impl.LmsCalls.lmsVerifyL_fst
#print axioms Tzel.Impl.LmsCalls.lmsVerifyL_sites
#print axioms Tzel.Impl.LmsCalls.lmsVerify_calls_bytes
#print axioms Tzel.Impl.LmsCalls.chainL_fst
#print axioms Tzel.Impl.LmsCalls.chain_calls_bytes
-- Track B additions
-- C1/C2/C4 end to end: Pr[redirect] <= GXMSS advantage of an explicit reduction + Pr[hash break] (ROADMAP B4 (3))
#print axioms Tzel.Spec.Redirect.runWithSigningKernel_relabel
#print axioms Tzel.Spec.Redirect.redirect_bound
#print axioms Tzel.Spec.Redirect.redirect_bound_hash
#print axioms Tzel.Spec.Redirect.break_hash
#print axioms Tzel.Spec.Redirect.unintended_bound
#print axioms Tzel.Impl.Redirect.guest_redirect_bound
#print axioms Tzel.Impl.Redirect.guest_unintended_bound
-- B4 (2): the instance over one domain-separated hash B, advantages against B (ROADMAP B4 (2))
#print axioms Tzel.Spec.TweakTransfer.ud_advantage_eq
#print axioms Tzel.Spec.TweakTransfer.pre_advantage_eq
#print axioms Tzel.Spec.GxmssBlake.tcr_advantage_le
#print axioms Tzel.Spec.GxmssBlake.enc_advantage_le
#print axioms Tzel.Spec.GxmssBlake.tzel_lms_strong_unforgeability_blake
-- B4/C1/C2 for the guest: coef injective, lmsPrims is lmsOf guestB, guest bound in hash advantages, byte layout injective
#print axioms Tzel.Impl.LmsBlake.lmsPrims_coef_injective
#print axioms Tzel.Impl.LmsBlake.inst_guest
#print axioms Tzel.Impl.LmsBlake.guest_redirect_bound_blake
#print axioms Tzel.Impl.LmsBytes.guestB_eval_bytes
#print axioms Tzel.Impl.LmsBytes.siteBytes_injective
#print axioms Tzel.Impl.LmsBytes.guestB_collision_bytes
-- Collision terms on BLAKE2s: SM-TCR/CR of guestB <= collision finding for hashBytes (RFC BLAKE2s-256)
#print axioms Tzel.Impl.LmsBytes.allBytes_injective
#print axioms Tzel.Spec.CRFinder.tcr_le_finder
#print axioms Tzel.Spec.CRFinder.cr_le_finder
#print axioms Tzel.Impl.LmsBlake.hashBytes_eq_iff_rfc
#print axioms Tzel.Impl.LmsBlake.guest_redirect_bound_bytes
-- Break term on BLAKE2s: explicit extraction of a note-hash collision or tag hit from a break
#print axioms Tzel.Spec.BreakExtract.extract_valid
#print axioms Tzel.Spec.BreakExtract.break_le_finders
#print axioms Tzel.Impl.NoteBlake.toBytes_maskFelt
#print axioms Tzel.Impl.NoteBlake.merkle_bytes
#print axioms Tzel.Impl.NoteBlake.commit_bytes
#print axioms Tzel.Impl.NoteBlake.owner_bytes
#print axioms Tzel.Impl.NoteBlake.sigh_bytes
#print axioms Tzel.Impl.NoteBlake.break_le_blake
#print axioms Tzel.Impl.LmsBlake.guest_redirect_bound_hashBytes
-- Track C additions
-- Note encryption, many notes to many recipients: <= sum of one-note bounds (ROADMAP E1)
#print axioms Tzel.Spec.NoteEncMulti.multi_le_sum_oneTime
#print axioms Tzel.Spec.NoteEncMulti.noteEnc_multi_ind_cpa_le
#print axioms Tzel.Spec.NoteEncMulti.noteEnc_multi_ind_cpa_le_mul
-- Key hierarchy: inclusions, PRF => PRG levels, separations (ROADMAP E3)
#print axioms Tzel.Spec.Keys.capabilities_derive
#print axioms Tzel.Spec.Keys.detectRoot_derives_dkD
#print axioms Tzel.Spec.Keys.prg2_eq_prf
#print axioms Tzel.Spec.Keys.prg3_eq_prf
#print axioms Tzel.Spec.Keys.view_spend_pseudorandom
#print axioms Tzel.Spec.Keys.full_view_ask_guess_le
#print axioms Tzel.Spec.Keys.view_nk_guess_le
#print axioms Tzel.Spec.Keys.detect_view_independent
-- Detection server's view is simulatable from the tags (ROADMAP E4)
#print axioms Tzel.Spec.Detection.serverOn_ideal_eq
#print axioms Tzel.Spec.Detection.detection_server_simulatable
-- Sender-recovery ciphertexts confidential without outgoing_seed (ROADMAP E2)
#print axioms Tzel.Spec.Outgoing.ideal_mapM_fresh
#print axioms Tzel.Spec.Outgoing.outgoing_ind_cpa_le
-- Note encryption under chosen-ciphertext attack: KEM/DEM composition (ROADMAP E1)
#print axioms Tzel.Spec.NoteEncCCA.cca_le
#print axioms Tzel.Spec.NoteEncCCA.noteEnc_cca_le
-- B6: the in-circuit BLAKE2s equals RFC 7693
#print axioms Tzel.Blake2s.compress_eq
#print axioms Tzel.Blake2s.hashBytes_spec
#print axioms Tzel.Blake2s.hashPrefix_spec
#print axioms Tzel.Impl.hash1WithIv_spec
#print axioms Tzel.Impl.hash2WithIv_spec
#print axioms Tzel.Impl.hash3WithIv_spec
#print axioms Tzel.Impl.commitF_spec
#print axioms Tzel.Impl.guest_ivs
-- IND-CCA with a delta-correct KEM; DEM CCA from IND-CPA + INT-CTXT (ROADMAP E1)
#print axioms Tzel.Spec.NoteEncCCA.ccaExp_world_le
#print axioms Tzel.Spec.NoteEncCCA.cca_le_fail
#print axioms Tzel.Spec.NoteEncCCA.noteEnc_cca_le_fail
#print axioms Tzel.Spec.NoteEncCCA.demExp_cpaExp_le
#print axioms Tzel.Spec.NoteEncCCA.dem_cca_le
#print axioms Tzel.Spec.NoteEncCCA.noteEnc_cca_le_int
-- Unlinkability of nullifiers, commitments and proof, leanVM ZK as a hypothesis (ROADMAP E5)
#print axioms Tzel.Spec.Unlinkability.uniWorld_eq
#print axioms Tzel.Spec.Unlinkability.unlinkability_le
-- Note-encryption IND-CCA on the CPA bound's assumptions (ROADMAP E1)
#print axioms Tzel.Spec.NoteEncCCA.cpaAdvantage_le
#print axioms Tzel.Spec.NoteEncCCA.tzKem_ind_cca_le
#print axioms Tzel.Spec.NoteEncCCA.noteEnc_cca_le_std
#print axioms Tzel.Spec.NoteEncCCA.noteEnc_cca_le_base
-- Adaptive many-note IND-CCA: q*n hybrid steps, each a one-note IND-CCA advantage (ROADMAP E1)
#print axioms Tzel.Common.Split.simulateQ_run_eq_runUntil
#print axioms Tzel.Spec.MultiCCA.ccaExp_redAdv
#print axioms Tzel.Spec.MultiCCA.multi_cca_le
#print axioms Tzel.Spec.MultiCCA.noteEnc_multi_cca_le
-- Unlinkability with rcm = H_rcm(rseed): two PRG terms per output (ROADMAP E5)
#print axioms Tzel.Spec.Unlinkability.hide_seed_le
#print axioms Tzel.Spec.Unlinkability.unlinkability_seed_le
-- Whole-transaction privacy: note data, nullifiers, commitments, proof (ROADMAP E5)
#print axioms Tzel.Spec.TxPrivacy.outExp_outRed
#print axioms Tzel.Spec.TxPrivacy.multiHybrid_memRed
#print axioms Tzel.Spec.TxPrivacy.hyb_dummy_eq
#print axioms Tzel.Spec.TxPrivacy.tx_privacy_le
#print axioms Tzel.Spec.TxPrivacy.world_worldD_le
#print axioms Tzel.Spec.TxPrivacy.tx_privacy_coll_le
#print axioms Tzel.Spec.TxPrivacy.tx_privacy_le_std
#print axioms Tzel.Spec.TxPrivacy.tx_privacy_std
#print axioms Tzel.Spec.TxPrivacy.unshield_privacy_le
-- Derived nonce with H_mnon a random oracle: IND$ + |Key|/|CT| (ROADMAP E1)
#print axioms Tzel.Spec.NonceRO.prog_run_eq
#print axioms Tzel.Spec.NonceRO.prog_agree
#print axioms Tzel.Spec.NonceRO.roNonceAdvantage_le_bad
#print axioms Tzel.Spec.NonceRO.roNonceAdvantage_le
#print axioms Tzel.Spec.NonceRO.demAdvantage_le
#print axioms Tzel.Spec.NonceRO.noteAdvantage_le
#print axioms Tzel.Spec.NonceRO.noteEnc_ro_le
-- Many notes with H_mnon a random oracle: sum of one-note random-oracle bounds (ROADMAP E1)
#print axioms Tzel.Spec.NonceRO.noteExp_prog
#print axioms Tzel.Spec.NonceRO.embed_kemKeys
#print axioms Tzel.Spec.NonceRO.noteExp_roStepAdv
#print axioms Tzel.Spec.NonceRO.roMulti_le
#print axioms Tzel.Spec.NonceRO.noteEnc_multi_ro_le
-- IND-CCA with H_mnon a random oracle: no derived-nonce assumption (ROADMAP E1)
#print axioms Tzel.Spec.CCARO.lazy_eager
#print axioms Tzel.Spec.CCARO.roCcaExp_eager
#print axioms Tzel.Spec.CCARO.kemExp_kemRedRO_eq
#print axioms Tzel.Spec.CCARO.cpaExp_eager
#print axioms Tzel.Spec.CCARO.roDem_le
#print axioms Tzel.Spec.CCARO.fixD_demRedRO
#print axioms Tzel.Spec.CCARO.roCca_le
#print axioms Tzel.Spec.CCARO.noteEnc_cca_ro_le
-- Adaptive many-note IND-CCA with H_mnon a random oracle (ROADMAP E1)
#print axioms Tzel.Spec.MultiCCARO.runUntil_fwd
#print axioms Tzel.Spec.MultiCCARO.stateful_fwd
#print axioms Tzel.Spec.MultiCCARO.mGameRO_eager
#print axioms Tzel.Spec.MultiCCARO.ccaExp_fixA_redAdvRO
#print axioms Tzel.Spec.MultiCCARO.roCcaExp_redAdvRO
#print axioms Tzel.Spec.MultiCCARO.roMulti_cca_le
#print axioms Tzel.Spec.MultiCCARO.noteEnc_multi_cca_ro_le
-- Whole-transaction privacy with H_mnon a random oracle: no derived-nonce assumption (ROADMAP E5)
#print axioms Tzel.Spec.TxPrivacyRO.two_stage
#print axioms Tzel.Spec.TxPrivacyRO.zkExp_mixZ
#print axioms Tzel.Spec.TxPrivacyRO.prfReal_mixP
#print axioms Tzel.Spec.TxPrivacyRO.outExp_mixO
#print axioms Tzel.Spec.TxPrivacyRO.uniWorld_mixW
#print axioms Tzel.Spec.TxPrivacyRO.roWorld_eager
#print axioms Tzel.Spec.TxPrivacyRO.roColl_eager
#print axioms Tzel.Spec.TxPrivacyRO.tab_memRedRO
#print axioms Tzel.Spec.TxPrivacyRO.roMultiHybrid_memRedRO
#print axioms Tzel.Spec.TxPrivacyRO.tx_privacy_ro_le
#print axioms Tzel.Spec.TxPrivacyRO.tx_privacy_ro
-- Many-note IND-CCA from multi-user security: q terms, no factor n (ROADMAP E1)
#print axioms Tzel.Spec.MultiUser.nest_run
#print axioms Tzel.Spec.MultiUser.gImpl_liftM
#print axioms Tzel.Spec.MultiUser.mGame_rAdv
#print axioms Tzel.Spec.MultiUser.multi_cca_le_mu
#print axioms Tzel.Spec.MultiUser.mu_le_su
#print axioms Tzel.Spec.MultiUser.multi_cca_le_mu_su
