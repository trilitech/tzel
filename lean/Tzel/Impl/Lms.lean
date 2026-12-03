import Tzel.Impl.Lmots

/-!
# Impl.Lms — LMS signature verification (guest refinement)

Mirror of `lib.rs:467-518`:

| Lean               | guest (`lib.rs`)                |
|--------------------|---------------------------------|
| `lmsLeaf`          | `lms_leaf` (`:469`)             |
| `lmsInterior`      | `lms_interior` (`:475`)         |
| `lmsRootFromLeaf`  | `lms_root_from_leaf` (`:480`)   |
| `lmsVerify`        | `lms_verify` (`:495`)           |

`auth_sig: &[Felt; 134]` and `auth_siblings: &[Felt; 15]` are lists whose
lengths are hypotheses of the refinement theorem (Rust type-level facts).

`lmsPrims` instantiates the spec's LMS hash families with the guest's
functions; `lmsVerify_refines` shows the guest accepts exactly when
`Spec.tzelLmsVerify` holds, so every `Spec.Lms` theorem (RFC validity, binding,
no forward forgery) applies to the guest verifier — with the two `coef`
hypotheses of the Rocq refinement (128 digits, each ≤ 3) now *proved* for the
guest's byte-level digit extraction (`lmsPrims_coef_length`,
`lmsPrims_coef_range`) instead of assumed.
-/

namespace Tzel.Impl

open Tzel Tzel.Blake2s Tzel.Spec

/-- `lms_leaf(id, q, k)`: node number `2^AUTH_DEPTH + q`. -/
def lmsLeaf (id : LmsId) (q : UInt32) (k : Felt) : Felt :=
  lmsHash54 id (headerWord (((1 : UInt32) <<< 15) + q) D_LEAF) k

/-- `lms_interior(id, r, left, right)`. -/
def lmsInterior (id : LmsId) (r : UInt32) (l rt : Felt) : Felt := lmsHash86 id (headerWord r D_INTR) l rt

/-- One iteration of `lms_root_from_leaf`'s loop. -/
def rootLoopStep (id : LmsId) (st : Felt × UInt32) (s : Felt) : Felt × UInt32 :=
  let lr := ctOrder (st.2 &&& 1).toUInt64 st.1 s
  (lmsInterior id (st.2 / 2) lr.1 lr.2, st.2 / 2)

/-- `lms_root_from_leaf(id, q, leaf, auth_siblings)`. -/
def lmsRootFromLeaf (id : LmsId) (q : UInt32) (leaf : Felt) (sibs : List Felt) : Felt :=
  (sibs.foldl (rootLoopStep id) (leaf, ((1 : UInt32) <<< 15) + q)).1

/-- `lms_verify(sighash, auth_root, auth_pub_seed, key_idx, auth_sig, auth_siblings)`. -/
def lmsVerify (sighash authRoot seed : Felt) (keyIdx : UInt64) (sig sibs : List Felt) : Res Unit :=
  if keyIdx ≥ ((1 : UInt64) <<< 15) then .error .AuthKeyIndexOutOfRange
  else match lmsId seed with
    | .error e => .error e
    | .ok id =>
      let q := keyIdx.toUInt32
      let digits := lmotsDigits id q (sig.headD Felt.zero) sighash
      if lmotsVerifierSteps digits ≠ LMOTS_TARGET_SUM then .error .LmotsTargetSumMismatch
      else
        let leaf := lmsLeaf id q (lmotsPublicKeyHash id q (sig.drop 1) digits)
        if lmsRootFromLeaf id q leaf sibs ≠ authRoot then .error .AuthRootMismatch
        else .ok ()

/-- The guest's LMS hashes as an instance of the spec's LMS hash families. -/
def lmsPrims : LmsHashes Felt where
  chain := chainF
  mesg I q C msg := lmsHash86 (idOf I) (headerWord q.toUInt32 D_MESG) C msg
  pblc I q zs := pblcHash (idOf I) q.toUInt32 zs
  leaf I r K := lmsHash54 (idOf I) (headerWord r.toUInt32 D_LEAF) K
  intr I r l rt := lmsInterior (idOf I) r.toUInt32 l rt
  coef Q := coefRfc Q.toBytes
  idCanonical s := s.w2 == 0 && s.w3 == 0

theorem lmsPrims_coef_length (Q : Felt) : (lmsPrims.coef Q).length = lmots_msg_digits :=
  coefRfc_length _

theorem lmsPrims_coef_range (Q : Felt) : ∀ d ∈ lmsPrims.coef Q, d ≤ 3 := coefRfc_range _

/-! ### Proofs -/

theorem u32_and_one_lt (x : UInt32) : (x &&& 1).toUInt64.toNat < 2 := by
  simp; omega

theorem root_loop_eq (id : LmsId) (sibs : List Felt) (leaf : Felt) (n : UInt32) :
    (sibs.foldl (rootLoopStep id) (leaf, n)).1 =
      authWalk (fun r l rt => lmsInterior id r.toUInt32 l rt) sibs.length sibs leaf n.toNat := by
  induction sibs generalizing leaf n with
  | nil => simp [authWalk]
  | cons s ss ih =>
    simp only [List.foldl_cons, List.length_cons, authWalk]
    rw [ih]
    have hn : (n / 2).toNat = n.toNat / 2 := by simp
    have hn' : (n.toNat / 2).toUInt32 = n / 2 := by
      have := n.toNat_lt
      apply UInt32.toNat_inj.mp; rw [hn]; simp; omega
    simp only [rootLoopStep, ctOrder_bit _ _ _ (u32_and_one_lt n), hn, hn']
    have hb : (n &&& 1).toUInt64.toNat % 2 = 1 ↔ n.toNat % 2 = 1 := by
      simp
    by_cases h : n.toNat % 2 = 1
    · simp [h]
    · have : ¬ (n &&& 1).toUInt64.toNat % 2 = 1 := fun h' => h (hb.mp h')
      simp [h]

/-- **Refinement**: the guest's `lms_verify` accepts exactly the signatures
of `Spec.tzelLmsVerify` for the guest's hash instance. -/
theorem lmsVerify_refines (sighash root seed : Felt) (keyIdx : UInt64) (sig sibs : List Felt)
    (hsig : sig.length = auth_sig_felts) (hsib : sibs.length = AUTH_DEPTH) :
    lmsVerify sighash root seed keyIdx sig sibs = .ok () ↔
      tzelLmsVerify lmsPrims seed keyIdx.toNat sighash sig sibs root := by
  have h15 : ((1 : UInt64) <<< 15).toNat = 2 ^ 15 := by decide
  unfold lmsVerify tzelLmsVerify
  simp only [AUTH_DEPTH, auth_depth] at hsib ⊢
  by_cases hk : keyIdx ≥ (1 : UInt64) <<< 15
  · have : ¬ keyIdx.toNat < 2 ^ 15 := by rw [ge_iff_le, UInt64.le_iff_toNat_le, h15] at hk; omega
    simp only [hk, ite_true, this, false_and, iff_false]
    intro h; cases h
  have hq : keyIdx.toNat < 2 ^ 15 := by rw [ge_iff_le, UInt64.le_iff_toNat_le, h15] at hk; omega
  simp only [hk, ite_false, hq, true_and, hsig, hsib]
  by_cases hc : seed.w2 ≠ 0 ∨ seed.w3 ≠ 0
  · have : (lmsPrims.idCanonical seed = true) = False := by
      simp only [lmsPrims, Bool.and_eq_true, beq_iff_eq, eq_iff_iff, iff_false, not_and]
      intro h2 h3; rcases hc with hc | hc <;> contradiction
    simp only [lmsId, hc, ite_true, this, false_and, iff_false]
    intro h; cases h
  have hcan : lmsPrims.idCanonical seed = true := by
    simp only [not_or, not_not] at hc; simp [lmsPrims, hc.1, hc.2]
  simp only [lmsId, hc, ite_false, hcan, true_and]
  obtain ⟨C, ys, rfl⟩ : ∃ C ys, sig = C :: ys := by
    cases sig with
    | nil => simp [auth_sig_felts_val] at hsig
    | cons C ys => exact ⟨C, ys, rfl⟩
  simp only [List.headD_cons, List.drop_succ_cons, List.drop_zero]
  -- identify the identifier, key index and digits
  have hid : ((seed.w0, seed.w1) : LmsId) = idOf seed := rfl
  rw [hid]
  have hqq : keyIdx.toNat.toUInt32 = keyIdx.toUInt32 := by
    apply UInt32.toNat_inj.mp; simp
  have hqn : keyIdx.toUInt32.toNat = keyIdx.toNat := by simp; omega
  have hdig : (lmotsDigits (idOf seed) keyIdx.toUInt32 C sighash).map UInt8.toNat =
      Spec.lmotsDigits lmsPrims seed keyIdx.toNat C sighash := by
    rw [lmotsDigits_toNat]; simp only [Spec.lmotsDigits, lmsPrims, hqq]
  generalize hD : lmotsDigits (idOf seed) keyIdx.toUInt32 C sighash = D at hdig
  have hDr : ∀ d ∈ D, d.toNat ≤ 3 := hD ▸ lmotsDigits_range _ _ _ _
  have hDl : D.length = lmots_p := hD ▸ lmotsDigits_length _ _ _ _
  have hsteps : (lmotsVerifierSteps D ≠ LMOTS_TARGET_SUM) ↔
      ¬ MeetsTargetSum (Spec.lmotsDigits lmsPrims seed keyIdx.toNat C sighash) := by
    rw [MeetsTargetSum, ← hdig, ← lmotsVerifierSteps_toNat D hDr (by rw [hDl]; decide)]
    constructor
    · intro h h'; apply h; apply UInt32.toNat_inj.mp; rw [h']; rfl
    · intro h h'; apply h; rw [h']; rfl
  -- the leaf
  have hleaf : lmsLeaf (idOf seed) keyIdx.toUInt32 (lmotsPublicKeyHash (idOf seed) keyIdx.toUInt32 ys D) =
      candidateLeaf lmsPrims seed keyIdx.toNat (Spec.lmotsDigits lmsPrims seed keyIdx.toNat C sighash) ys := by
    have hnode : (leafNode keyIdx.toNat).toUInt32 = ((1 : UInt32) <<< 15) + keyIdx.toUInt32 := by
      apply UInt32.toNat_inj.mp
      simp [leafNode, auth_depth, UInt32.toNat_add]
    rw [← hdig]
    simp only [candidateLeaf, Spec.lmsLeaf, lmsLeaf, lmotsPublicKeyHash, lmsPrims,
      chainEnds_eq, hqn, hnode, hqq]
  -- the root walk
  have hroot : ∀ leaf, lmsRootFromLeaf (idOf seed) keyIdx.toUInt32 leaf sibs =
      authWalk (lmsPrims.intr seed) 15 sibs leaf (leafNode keyIdx.toNat) := by
    intro leaf
    unfold lmsRootFromLeaf
    rw [root_loop_eq, hsib]
    have : (((1 : UInt32) <<< 15) + keyIdx.toUInt32).toNat = leafNode keyIdx.toNat := by
      simp [leafNode, auth_depth, UInt32.toNat_add]; omega
    rw [this]; rfl
  by_cases ht : lmotsVerifierSteps D = LMOTS_TARGET_SUM
  · have hts : MeetsTargetSum (Spec.lmotsDigits lmsPrims seed keyIdx.toNat C sighash) := by
      by_contra h; exact hsteps.mpr h ht
    simp only [ne_eq, ht, not_true_eq_false, ite_false, hts, true_and, hleaf, hroot]
    by_cases hr : authWalk (lmsPrims.intr seed) 15 sibs
        (candidateLeaf lmsPrims seed keyIdx.toNat (Spec.lmotsDigits lmsPrims seed keyIdx.toNat C sighash) ys)
        (leafNode keyIdx.toNat) = root
    · simp [hr]
    · simp [hr]
  · have := hsteps.mp ht
    simp only [ne_eq, ht, not_false_eq_true, ite_true, this, false_and, iff_false]
    intro h; cases h

end Tzel.Impl
