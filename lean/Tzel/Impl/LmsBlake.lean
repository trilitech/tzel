import Tzel.Impl.Redirect
import Tzel.Spec.LmsGxmssBlake
import Mathlib.Data.List.GetD

/-!
# Impl.LmsBlake — the guest's LMS as the GXMSS instance over one hash

ROADMAP B4, C1, C2.  `lmsPrims_coef_injective`: the guest's digit extraction
`coef Q = coefRfc Q.toBytes` (RFC 8554 base-4 unpacking of the 32 digest
bytes) is injective, so the `coef` hypothesis of
`tzel_lms_strong_unforgeability_blake` is a lemma for the guest.

`guestB sg jk`: the guest's LMS hash calls as one tweakable hash over the
domain-separation prefixes (`jk`, any function, on pairs TzEL never hashes).
`inst_guest`, `enc_guest`: the GXMSS instance and encoding built from
`lmsPrims` (with `junk := junkOf (guestB sg jk)`) are those of
`lmsOf (guestB sg jk)`.  `guest_redirect_bound_blake`: the guest-level
end-to-end redirect bound with every GXMSS term an advantage against
`guestB`.  `Impl/LmsBytes.lean` shows `guestB` is BLAKE2s of an injective
byte layout at the pairs TzEL hashes.
-/

namespace Tzel.Impl.LmsBlake

open Tzel Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.GxmssBlake Tzel.Impl

/-! ## `coef` is injective -/

theorem byte_decomp (b : Nat) (hb : b < 256) :
    b = 64 * (3 &&& (b >>> 6)) + 16 * (3 &&& (b >>> 4)) + 4 * (3 &&& (b >>> 2)) + (3 &&& (b >>> 0)) := by
  simp only [Nat.and_comm 3, Nat.and_two_pow_sub_one_eq_mod _ 2, Nat.shiftRight_eq_div_pow]
  norm_num
  omega

theorem coefRfc_getElem (S : List UInt8) (k j : Nat) (hk : k < 32) (hj : j < 4) :
    (coefRfc S)[4 * k + j]? = some (3 &&& ((S.getD k 0).toNat >>> (8 - (2 * j + 2)))) := by
  have h1 : (4 * k + j) * 2 / 8 = k := by omega
  have h2 : (4 * k + j) % (8 / 2) = j := by omega
  simp only [coefRfc, List.getElem?_map, List.getElem?_range (show 4 * k + j < lmots_msg_digits by
    simp only [lmots_msg_digits]; omega), Option.map_some, h1, h2]
  rfl

theorem coefRfc_inj (S S' : List UInt8) (h1 : S.length = 32) (h2 : S'.length = 32)
    (h : coefRfc S = coefRfc S') : S = S' := by
  apply List.ext_getElem (h1.trans h2.symm)
  intro k hk hk'
  have hS : S.getD k 0 = S[k] := List.getD_eq_getElem _ _ hk
  have hS' : S'.getD k 0 = S'[k] := List.getD_eq_getElem _ _ hk'
  have e : ∀ j < 4, 3 &&& ((S.getD k 0).toNat >>> (8 - (2 * j + 2))) =
      3 &&& ((S'.getD k 0).toNat >>> (8 - (2 * j + 2))) := fun j hj => by
    have := coefRfc_getElem S k j (by omega) hj
    rw [h, coefRfc_getElem S' k j (by omega) hj] at this
    exact (Option.some.inj this).symm
  rw [hS, hS'] at e
  have d1 := byte_decomp S[k].toNat (UInt8.toNat_lt _)
  have d2 := byte_decomp S'[k].toNat (UInt8.toNat_lt _)
  have e0 := e 0 (by omega); have e1 := e 1 (by omega); have e2 := e 2 (by omega)
  have e3 := e 3 (by omega)
  simp only [Nat.mul_zero, Nat.zero_add, Nat.mul_one, Nat.reduceMul, Nat.reduceAdd, Nat.reduceSub] at e0 e1 e2 e3
  apply UInt8.toNat_inj.mp
  omega

theorem word_ext (a b : UInt64) (h : ∀ j < 8, (a >>> UInt64.ofNat (j * 8)).toUInt8 = (b >>> UInt64.ofNat (j * 8)).toUInt8) :
    a = b := by
  apply UInt64.toBitVec_inj.mp
  ext i hi
  have := congrArg (fun x : UInt8 => x.toBitVec.getLsbD (i % 8)) (h (i / 8) (by omega))
  simp at this
  have e : i / 8 * 8 % 64 + i % 8 = i := by omega
  rw [e, decide_eq_true (Nat.mod_lt _ (by omega)), Bool.true_and, Bool.true_and] at this
  simpa [BitVec.getLsbD_eq_getElem hi] using this

theorem toBytes_injective : Function.Injective Felt.toBytes := by
  intro f g h
  have hb : ∀ k < 32, f.byte k = g.byte k := fun k hk => by
    have := congrArg (fun l => l[k]?) h
    simpa [Felt.toBytes, List.getElem?_range hk] using this
  have hw : ∀ m < 4, ∀ j < 8, f.byte (8 * m + j) = g.byte (8 * m + j) := fun m hm j hj =>
    hb _ (by omega)
  obtain ⟨a0, a1, a2, a3⟩ := f
  obtain ⟨b0, b1, b2, b3⟩ := g
  have key : ∀ m < 4, ∀ j < 8, (8 * m + j) / 8 = m ∧ (8 * m + j) % 8 = j := fun m _ j _ =>
    ⟨by omega, by omega⟩
  have w0 : a0 = b0 := word_ext _ _ fun j hj => by
    have := hw 0 (by omega) j hj
    simpa [Felt.byte, Nat.div_eq_of_lt hj, Nat.mod_eq_of_lt hj] using this
  have w1 : a1 = b1 := word_ext _ _ fun j hj => by
    have := hw 1 (by omega) j hj
    simpa [Felt.byte, (key 1 (by omega) j hj).1, (key 1 (by omega) j hj).2] using this
  have w2 : a2 = b2 := word_ext _ _ fun j hj => by
    have := hw 2 (by omega) j hj
    simpa [Felt.byte, (key 2 (by omega) j hj).1, (key 2 (by omega) j hj).2] using this
  have w3 : a3 = b3 := word_ext _ _ fun j hj => by
    have := hw 3 (by omega) j hj
    simpa [Felt.byte, (key 3 (by omega) j hj).1, (key 3 (by omega) j hj).2] using this
  rw [w0, w1, w2, w3]

theorem lmsPrims_coef_injective : Function.Injective lmsPrims.coef := fun _ _ h =>
  toBytes_injective (coefRfc_inj _ _ (Felt.toBytes_length _) (Felt.toBytes_length _) h)

/-! ## The guest's LMS hashes are one domain-separated hash -/

/-- The guest's hash calls as one tweakable hash over the domain-separation
prefixes: each prefix with its payload shape is the guest's call; any other
(prefix, payload) pair, which TzEL never hashes, is `jk`. -/
def guestB (sg : ProbComp Felt) (jk : Felt → BTw → BIn Felt → Felt) :
    TweakableHash Felt BTw (BIn Felt) Felt where
  seedGen := sg
  eval I t x := match t, x with
    | .chain q i j, .inl (.digest y) => chainF I q i j y
    | .mesg q, .inl (.pair C m) => lmsPrims.mesg I q C m
    | .pblc q, .inl (.vec v) => lmsPrims.pblc I q (List.ofFn v)
    | .leaf r, .inr k => lmsPrims.leaf I r k
    | .intr r, .inl (.pair l r') => lmsPrims.intr I r l r'
    | t, x => jk I t x

attribute [local irreducible] chainF lmsHash86 lmsHash54 pblcHash lmsInterior in
/-- The guest's tweakable hash is that of `lmsOf (guestB …)`. -/
theorem thfEval_guest (sg : ProbComp Felt) (jk : Felt → BTw → BIn Felt → Felt) :
    thfEval lmsPrims (junkOf (guestB sg jk)) =
      thfEval (lmsOf (guestB sg jk) lmsPrims.coef lmsPrims.idCanonical) (junkOf (guestB sg jk)) := by
  funext I t x
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> rcases x with y | ⟨l, r⟩ | ys
  case tree.succ.pair =>
    simp only [thfEval]
    split <;> rfl
  case tree.zero.vec =>
    show lmsPrims.leaf I _ (lmsPrims.pblc I t (List.ofFn ys)) =
      lmsPrims.leaf I _ (lmsPrims.pblc I t (List.ofFn fun i => (List.ofFn ys).getD i default))
    congr 3
    funext i
    rw [List.getD_eq_getElem _ _ (by rw [List.length_ofFn]; exact i.2), List.getElem_ofFn]
  all_goals rfl

theorem inst_guest (sg : ProbComp Felt) (jk : Felt → BTw → BIn Felt → Felt) :
    inst lmsPrims (junkOf (guestB sg jk)) sg =
      instB (guestB sg jk) lmsPrims.coef lmsPrims.idCanonical := by
  unfold instB inst
  rw [thfEval_guest]
  rfl

theorem enc_guest (sg : ProbComp Felt) (jk : Felt → BTw → BIn Felt → Felt) :
    enc lmsPrims sg = enc (lmsOf (guestB sg jk) lmsPrims.coef lmsPrims.idCanonical) sg := rfl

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
theorem guest_redirect_bound_blake (sg : ProbComp Felt) (jk : Felt → BTw → BIn Felt → Felt)
    (K qs : ℕ) (A : GuestRedirectAdversary) (hq : RedirectQueryBound qs A.toSpec) :
    let B := guestB sg jk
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
  rw [inst_guest sg jk, enc_guest sg jk] at h
  refine h.trans ?_
  gcongr ?_ + _
  exact tzel_lms_strong_unforgeability_blake B lmsPrims.coef lmsPrims.idCanonical
    lmsPrims_coef_length lmsPrims_coef_range lmsPrims_coef_injective K qs adv
    (redirectReduction_queryBound notePrims hq)

end Tzel.Impl.LmsBlake
