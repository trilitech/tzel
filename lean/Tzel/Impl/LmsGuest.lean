import Tzel.Impl.LmsBytes
import Tzel.Impl.Redirect
import Tzel.Spec.CRFinder
import Tzel.Impl.NoteBlake
import Tzel.Impl.Blake2sSpec

/-!
# Impl.LmsGuest — the guest's LMS is the GXMSS instance over BLAKE2s

ROADMAP B4, C1, C2.  `guestB sg` (`Impl/LmsBytes.lean`) is plain BLAKE2s of
the injective byte layout `allBytes`.  `inst_guest`, `enc_guest`: the GXMSS
instance and encoding built from the guest's `lmsPrims` (with
`junk := junkOf (guestB sg)`) are those of `lmsOf (guestB sg)`: the instance
only evaluates the LMS hash sites in the RFC ranges, where `guestB` is the
guest's call.  `guest_redirect_bound_blake`: the guest-level end-to-end
redirect bound with every GXMSS term an advantage against `guestB`.
-/

namespace Tzel.Impl.LmsBlake

open Tzel Tzel.Blake2s Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.GxmssBlake Tzel.Impl Tzel.Impl.LmsBytes

attribute [local irreducible] hashBytes chainF lmsHash86 lmsHash54 pblcHash lmsInterior

/-- On inputs shorter than `2^64 - 64` bytes, a `hashBytes` collision is a
collision of RFC 7693 BLAKE2s-256 (unkeyed, no salt or personalization), and
conversely (`hashBytes_spec`, ROADMAP B6). -/
theorem hashBytes_eq_iff_rfc (x y : List UInt8) (hx : x.length + 64 < 2 ^ 64)
    (hy : y.length + 64 < 2 ^ 64) :
    hashBytes x = hashBytes y ↔
      Spec.Blake2s.blake2s [] [] [] 32 x = Spec.Blake2s.blake2s [] [] [] 32 y := by
  rw [← hashBytes_spec x hx, ← hashBytes_spec y hy]
  exact ⟨congrArg _, fun h => toBytes_injective h⟩

/-- Every BLAKE2s input of `guestB` is short. -/
theorem allBytes_length_le (I : Felt) (t : BTw) (x : BIn Felt) : (allBytes I t x).length ≤ 8557 := by
  unfold allBytes
  cases h : siteBytes I t x with
  | some bs => have := siteBytes_length_le I t x bs h; simp only [Option.getD_some]; omega
  | none =>
    simp only [Option.getD_none]
    rcases x with ((y | ⟨l, r'⟩ | v) | k) <;>
      simp only [junkBytes, List.length_append, List.length_replicate, List.length_cons,
        toBytes_length, flatMap_toBytes_length, List.length_ofFn, gV] <;> omega

theorem guestB_chain (sg : ProbComp Felt) (I : Felt) (q i j : Nat) (y : Felt) (hq : q < 2 ^ 32)
    (hi : i < 2 ^ 16) (hj : j < 2 ^ 8) :
    (guestB sg).eval I (.chain q i j) (.inl (.digest y)) = lmsPrims.chain I q i j y := by
  rw [guestB_eval_bytes sg I (.chain q i j) (.inl (.digest y)) _ (if_pos ⟨hq, hi, hj⟩), ← chainF_bytes I q i j y hq hi hj]; rfl

theorem guestB_mesg (sg : ProbComp Felt) (I : Felt) (q : Nat) (C m : Felt) (hq : q < 2 ^ 32) :
    (guestB sg).eval I (.mesg q) (.inl (.pair C m)) = lmsPrims.mesg I q C m := by
  rw [guestB_eval_bytes sg I (.mesg q) (.inl (.pair C m)) _ (if_pos hq), ← mesg_bytes]

theorem guestB_pblc (sg : ProbComp Felt) (I : Felt) (q : Nat) (v : Fin gV → Felt) (hq : q < 2 ^ 32) :
    (guestB sg).eval I (.pblc q) (.inl (.vec v)) = lmsPrims.pblc I q (List.ofFn v) := by
  rw [guestB_eval_bytes sg I (.pblc q) (.inl (.vec v)) _ (if_pos hq), ← pblc_bytes]

theorem guestB_leaf (sg : ProbComp Felt) (I : Felt) (r : Nat) (k : Felt) (hr : r < 2 ^ 32) :
    (guestB sg).eval I (.leaf r) (.inr k) = lmsPrims.leaf I r k := by
  rw [guestB_eval_bytes sg I (.leaf r) (.inr k) _ (if_pos hr), ← leaf_bytes]

theorem guestB_intr (sg : ProbComp Felt) (I : Felt) (r : Nat) (l r' : Felt) (hr : r < 2 ^ 32) :
    (guestB sg).eval I (.intr r) (.inl (.pair l r')) = lmsPrims.intr I r l r' := by
  rw [guestB_eval_bytes sg I (.intr r) (.inl (.pair l r')) _ (if_pos hr), ← intr_bytes]

/-- The guest's tweakable hash is that of `lmsOf (guestB sg)`. -/
theorem thfEval_guest (sg : ProbComp Felt) :
    thfEval lmsPrims (junkOf (guestB sg)) =
      thfEval (lmsOf (guestB sg) lmsPrims.coef lmsPrims.idCanonical) (junkOf (guestB sg)) := by
  funext I t x
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> rcases x with y | ⟨l, r⟩ | ys
  case chain.digest =>
    show (if _ then _ else _) = (if _ then _ else _)
    split
    · rename_i hc
      exact (guestB_chain sg I q i j y (by simp only [gH] at hc; omega) (by simp only [gV] at hc; omega)
        (by simp only [gW] at hc; omega)).symm
    · rfl
  case tree.zero.vec =>
    show (if _ then _ else _) = (if _ then _ else _)
    split
    · rename_i he
      show lmsPrims.leaf I _ (lmsPrims.pblc I t (List.ofFn ys)) =
        (guestB sg).eval I (.leaf (leafNode t)) (.inr ((guestB sg).eval I (.pblc t)
          (.inl (.vec fun i => (List.ofFn ys).getD i default))))
      have hv : (fun i : Fin gV => (List.ofFn ys).getD i default) = ys := by
        funext i
        rw [List.getD_eq_getElem _ _ (by rw [List.length_ofFn]; exact i.2), List.getElem_ofFn]
      rw [hv, guestB_pblc sg I t ys (by simp only [gH] at he; omega),
        guestB_leaf sg I _ _ (by simp only [leafNode, gH, auth_depth] at he ⊢; omega)]
    · rfl
  case tree.succ.pair =>
    show (if _ then _ else _) = (if _ then _ else _)
    split
    · rename_i hc
      exact (guestB_intr sg I _ l r (by
        have : 2 ^ (gH - (z + 1)) ≤ 2 ^ 15 := Nat.pow_le_pow_right (by norm_num) (by simp only [gH]; omega)
        omega)).symm
    · rfl
  all_goals rfl

theorem inst_guest (sg : ProbComp Felt) :
    inst lmsPrims (junkOf (guestB sg)) sg = instB (guestB sg) lmsPrims.coef lmsPrims.idCanonical := by
  unfold instB inst
  rw [thfEval_guest]
  rfl

theorem enc_guest (sg : ProbComp Felt) :
    enc lmsPrims sg = enc (lmsOf (guestB sg) lmsPrims.coef lmsPrims.idCanonical) sg := by
  have h : ∀ (I : Felt) (e : Fin (2 ^ gH)) (C m : Felt),
      lmsPrims.mesg I e.val C m = (lmsOf (guestB sg) lmsPrims.coef lmsPrims.idCanonical).mesg I e.val C m :=
    fun I e C m => (guestB_mesg sg I e.val C m (by have := e.2; simp only [gH] at this; omega)).symm
  unfold enc encParams msgThf Spec.lmotsDigits
  congr 3
  funext I e mc
  rw [h]
  rfl

open GXMSS GXMSS.Unforgeability GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle
  GXMSS.Reductions GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain SyncSignatureAlg
  Tzel.Spec.TweakTransfer Tzel.Spec.Redirect Tzel.Impl.Redirect TweakableHash OracleComp ENNReal in
/-- **C1/C2/C4 end to end for the guest, in advantages against the hash.**
Pr[a guest-level prover with the owner's public key and a statement-signing
oracle gets the guest to accept a transfer, unshield or shield under the
owner's key whose statement was never signed] ≤ DKKW's bound with every term
an advantage against the guest's domain-separated hash `guestB` (SM-TCR with
twice the targets, collision resistance under `D_MESG`, SM-UD, SM-PRE) of an
explicit reduction, + Pr[hash break]. -/
theorem guest_redirect_bound_blake (sg : ProbComp Felt)
    (K qs : ℕ) (A : GuestRedirectAdversary) (hq : RedirectQueryBound qs A.toSpec) :
    let B := guestB sg
    let P := instB B lmsPrims.coef lmsPrims.idCanonical
    let E := enc (lmsOf B lmsPrims.coef lmsPrims.idCanonical) sg
    let adv := redirectReduction notePrims A.toSpec
    𝒟[guestRedirectExperiment (GXMSS.scheme P E K) A] {true} ≤
      powerOfTwoReductionBound gH gW gV
        (SM_DT_TCR_Advantage (tcrReduction B P.thf _
          (merkleTargetCollisionAdversary P E K (Interval.full gH) adv)))
        (crAdvantage B (encReduction B lmsPrims.coef lmsPrims.idCanonical qs K
          (encodingTargetCollisionReduction P E qs K (Interval.full gH) adv)))
        (SM_DT_TCR_Advantage (tcrReduction B P.thf _
          (sameMessageRandomizerChainTargetCollisionReduction P E K (Interval.full gH) adv)))
        (SM_DT_TCR_Advantage (tcrReduction B P.thf _
          (chainCutTargetCollisionReduction P E K (Interval.full gH) adv)))
        (SM_DT_UD_Advantage (udReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _ _ _
          (chainUndetectabilityReduction P E K (Interval.full gH) (by decide) (by decide) adv)))
        (SM_DT_PRE_Advantage (preReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _
          (chainPreimageReduction P E K (Interval.full gH) (by decide) (by decide) adv))) +
      𝒟[breakExperiment notePrims lmsPrims (GXMSS.scheme P E K) A.toSpec] {true} := by
  intro B P E adv
  have h := guest_redirect_bound (junkOf B) sg K A
  rw [inst_guest sg, enc_guest sg] at h
  refine h.trans ?_
  gcongr ?_ + _
  exact tzel_lms_strong_unforgeability_blake B lmsPrims.coef lmsPrims.idCanonical
    lmsPrims_coef_length lmsPrims_coef_range lmsPrims_coef_injective K qs adv
    (redirectReduction_queryBound notePrims hq)

open GXMSS GXMSS.Unforgeability GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle
  GXMSS.Reductions GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain SyncSignatureAlg
  Tzel.Spec.TweakTransfer Tzel.Spec.Redirect Tzel.Impl.Redirect Tzel.Spec.CRFinder TweakableHash
  OracleComp ENNReal in
/-- **The guest bound with the collision terms on BLAKE2s.** As
`guest_redirect_bound_blake`, with each of the four collision terms (three
SM-TCR, one encoding CR) replaced by the probability that an explicit
collision finder outputs two different byte strings with the same plain
BLAKE2s-256 digest (`hashBytes`).  The UD and PRE terms stay advantages
against `guestB`, which is BLAKE2s of the injective encoding `allBytes`. -/
theorem guest_redirect_bound_bytes (sg : ProbComp Felt)
    (K qs : ℕ) (A : GuestRedirectAdversary) (hq : RedirectQueryBound qs A.toSpec) :
    let B := guestB sg
    let P := instB B lmsPrims.coef lmsPrims.idCanonical
    let E := enc (lmsOf B lmsPrims.coef lmsPrims.idCanonical) sg
    let adv := redirectReduction notePrims A.toSpec
    𝒟[guestRedirectExperiment (GXMSS.scheme P E K) A] {true} ≤
      powerOfTwoReductionBound gH gW gV
        (crFinderAdvantage hashBytes (tcrFinder B allBytes _ (tcrReduction B P.thf _
          (merkleTargetCollisionAdversary P E K (Interval.full gH) adv))))
        (crFinderAdvantage hashBytes (crFinderOf B allBytes
          (encReduction B lmsPrims.coef lmsPrims.idCanonical qs K
            (encodingTargetCollisionReduction P E qs K (Interval.full gH) adv))))
        (crFinderAdvantage hashBytes (tcrFinder B allBytes _ (tcrReduction B P.thf _
          (sameMessageRandomizerChainTargetCollisionReduction P E K (Interval.full gH) adv))))
        (crFinderAdvantage hashBytes (tcrFinder B allBytes _ (tcrReduction B P.thf _
          (chainCutTargetCollisionReduction P E K (Interval.full gH) adv))))
        (SM_DT_UD_Advantage (udReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _ _ _
          (chainUndetectabilityReduction P E K (Interval.full gH) (by decide) (by decide) adv)))
        (SM_DT_PRE_Advantage (preReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _
          (chainPreimageReduction P E K (Interval.full gH) (by decide) (by decide) adv))) +
      𝒟[breakExperiment notePrims lmsPrims (GXMSS.scheme P E K) A.toSpec] {true} := by
  intro B P E adv
  refine (guest_redirect_bound_blake sg K qs A hq).trans ?_
  have hth : ∀ pk t m, B.eval pk t m = hashBytes (allBytes pk t m) := fun _ _ _ => rfl
  unfold powerOfTwoReductionBound
  gcongr
  · exact tcr_le_finder B hashBytes allBytes hth allBytes_injective _ _
  · exact cr_le_finder B hashBytes allBytes hth allBytes_injective _
  · exact tcr_le_finder B hashBytes allBytes hth allBytes_injective _ _
  · exact tcr_le_finder B hashBytes allBytes hth allBytes_injective _ _

open GXMSS GXMSS.Unforgeability GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle
  GXMSS.Reductions GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain SyncSignatureAlg
  Tzel.Spec.TweakTransfer Tzel.Spec.Redirect Tzel.Impl.Redirect Tzel.Spec.CRFinder Tzel.Spec.BreakExtract
  Tzel.Impl.NoteBlake TweakableHash OracleComp ENNReal in
/-- **The guest redirect bound on BLAKE2s** (ROADMAP B4/C1/C2): the
probability that an adversary redirects an owner's funds in the guest's
redirect game is at most an explicit function of the advantages of
explicit adversaries against BLAKE2s alone:
* four collision finders for plain BLAKE2s-256 (`hashBytes`, equal to RFC
  7693 BLAKE2s on these short inputs: `hashBytes_eq_iff_rfc`) for the LMS
  terms of `powerOfTwoReductionBound`;
* undetectability and preimage advantages of `guestB = hashBytes ∘ allBytes`
  (these games sample a hidden input, so they are about BLAKE2s on the
  input distribution `allBytes` induces, not a keyless property of
  `hashBytes`);
* four collision finders for 251-bit-truncated RFC BLAKE2s with TzEL's
  personalizations (`mrklSP__`, `cmmtSP__`, `ownrSP__`, `sighSP__`) and one
  finder of a `sighSP__` input whose digest is a domain-tag felt. -/
theorem guest_redirect_bound_hashBytes (sg : ProbComp Felt)
    (K qs : ℕ) (A : GuestRedirectAdversary) (hq : RedirectQueryBound qs A.toSpec) :
    let B := guestB sg
    let P := instB B lmsPrims.coef lmsPrims.idCanonical
    let E := enc (lmsOf B lmsPrims.coef lmsPrims.idCanonical) sg
    let adv := redirectReduction notePrims A.toSpec
    𝒟[guestRedirectExperiment (GXMSS.scheme P E K) A] {true} ≤
      powerOfTwoReductionBound gH gW gV
        (crFinderAdvantage hashBytes (tcrFinder B allBytes _ (tcrReduction B P.thf _
          (merkleTargetCollisionAdversary P E K (Interval.full gH) adv))))
        (crFinderAdvantage hashBytes (crFinderOf B allBytes
          (encReduction B lmsPrims.coef lmsPrims.idCanonical qs K
            (encodingTargetCollisionReduction P E qs K (Interval.full gH) adv))))
        (crFinderAdvantage hashBytes (tcrFinder B allBytes _ (tcrReduction B P.thf _
          (sameMessageRandomizerChainTargetCollisionReduction P E K (Interval.full gH) adv))))
        (crFinderAdvantage hashBytes (tcrFinder B allBytes _ (tcrReduction B P.thf _
          (chainCutTargetCollisionReduction P E K (Interval.full gH) adv))))
        (SM_DT_UD_Advantage (udReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _ _ _
          (chainUndetectabilityReduction P E K (Interval.full gH) (by decide) (by decide) adv)))
        (SM_DT_PRE_Advantage (preReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _
          (chainPreimageReduction P E K (Interval.full gH) (by decide) (by decide) adv))) +
      (crFinderAdvantage (blakeT pMerkle)
          ((breakFinder notePrims (GXMSS.scheme P E K) A.toSpec selMerkle).map enc2) +
        crFinderAdvantage (blakeT pCommit)
          ((breakFinder notePrims (GXMSS.scheme P E K) A.toSpec selCommit).map enc5) +
        crFinderAdvantage (blakeT pOwner)
          ((breakFinder notePrims (GXMSS.scheme P E K) A.toSpec selOwner).map enc3) +
        crFinderAdvantage (blakeT pSigh)
          ((breakFinder notePrims (GXMSS.scheme P E K) A.toSpec selSigh).map enc2) +
        tagHitBytesAdvantage (tagBytesFinder (breakTagFinder notePrims (GXMSS.scheme P E K) A.toSpec))) := by
  intro B P E adv
  exact (guest_redirect_bound_bytes sg K qs A hq).trans
    (add_le_add le_rfl (break_le_blake _ _ lmsPrims))


end Tzel.Impl.LmsBlake
