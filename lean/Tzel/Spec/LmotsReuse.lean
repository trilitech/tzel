import Tzel.Spec.Lms

/-!
# Spec.LmotsReuse — reusing a one-time key is catastrophic (ROADMAP B5)

An LM-OTS signature on digit vector `a` reveals, on chain `i`, the value
`y_i = chain_i(x_i, 0 .. a_i)`.  Anyone can hash it forward to
`chain_i(x_i, 0 .. t)` for every `t ≥ a_i`, but not backward.  One signature
therefore lets a forger sign exactly the digit vectors that dominate its own,
and `tzel_lms_no_forward_forgery` (with the checksum or the target sum) shows
that this is only the signed vector itself.

Two signatures under the same one-time key `(I, q)`, on digit vectors `a` and
`b`, reveal on chain `i` the value at `min a_i b_i`.  A forger can then sign
every digit vector `t` with `t_i ≥ min a_i b_i` on all 133 chains, checksum
chains included (`Dom t (minDigits a b)`).  This file builds that forger:

* `forgeChains` / `lmotsForge` — the explicit forgery: on each chain take the
  signature with the smaller digit and hash it forward to the target digit.
  It uses only public data: the two signatures, their messages, `I`, `q` and
  the forger's own randomizer `C3`;
* `recoverAll_forge` — the verifier recovers from the forgery exactly the chain
  ends it recovers from the first signature, with no hash assumption;
* `lmots_reuse_forgery` — **the forgery is accepted by the TzEL verifier** on a
  third message `msg3` (randomizer `C3`), when its digits meet the target sum
  and dominate the pointwise minimum of the two signed digit vectors, and the
  two signatures recover the same chain ends.  The last condition holds for
  two honest signatures (`lmots_reuse_forgery_honest`) and, under collision
  resistance, for any two accepted ones (`lmots_reuse_forgery_cr`);
* `reuse_forges_new_digits` — the minimum is a real gain: there are digit
  vectors with the same chain work that dominate the minimum of two vectors
  but neither vector alone, so the target-sum rule does not stop the forger.

What is *not* proved: that a message `msg3` with such digits exists, or how
many `C3` a forger must try to find one.  The digits of `msg3` are a hash
output; that is a probabilistic statement about `H_mesg`, outside this
deterministic model.  The theorems are conditional on the digits.
-/

namespace Tzel.Spec

variable {F : Type}

/-- Pointwise minimum of two digit vectors: on each chain, the lowest digit a
signature revealed. -/
def minDigits (as bs : List Nat) : List Nat := List.zipWith min as bs

section Forge

variable (Fh : F → Nat → Nat → Nat → F → F) (I : F) (q : Nat)

/-- The forged chain values for target digits `ts`, from two signatures
`(as, ys)` and `(bs, zs)` under the same key: on chain `i`, the signature with
the smaller digit, hashed forward from that digit to `t_i`. -/
def forgeChains : Nat → List Nat → List F → List Nat → List F → List Nat → List F
  | i, a :: as, y :: ys, b :: bs, z :: zs, t :: ts =>
      (if a ≤ b then iter Fh (t - a) y I q i a else iter Fh (t - b) z I q i b) ::
        forgeChains (i + 1) as ys bs zs ts
  | _, _, _, _, _, _ => []

/-- Hashing a revealed chain value forward does not change the chain end the
verifier recovers. -/
theorem recoverEndpoint_advance (i a t : Nat) (y : F) (hat : a ≤ t) (ht : t ≤ lmots_chain_len) :
    recoverEndpoint Fh I q i t (iter Fh (t - a) y I q i a) = recoverEndpoint Fh I q i a y := by
  unfold recoverEndpoint
  have h := iter_compose Fh (t - a) (lmots_chain_len - t) y I q i a
  rw [show a + (t - a) = t by omega] at h
  rw [← h, show t - a + (lmots_chain_len - t) = lmots_chain_len - a by omega]

theorem forgeChains_length : ∀ (i : Nat) (as : List Nat) (ys : List F) (bs : List Nat)
    (zs : List F) (ts : List Nat), as.length = ys.length → bs.length = as.length →
    zs.length = as.length → ts.length = as.length →
    (forgeChains Fh I q i as ys bs zs ts).length = as.length := by
  intro i as
  induction as generalizing i with
  | nil => intro ys bs zs ts _ _ _ _; cases ys <;> rfl
  | cons a as ih =>
    intro ys bs zs ts h1 h2 h3 h4
    match ys, bs, zs, ts, h1, h2, h3, h4 with
    | y :: ys, b :: bs, z :: zs, t :: ts, h1, h2, h3, h4 =>
      simp only [forgeChains, List.length_cons] at h1 h2 h3 h4 ⊢
      rw [ih _ ys bs zs ts (by omega) (by omega) (by omega) (by omega)]

/-- **The forgery recovers the signer's chain ends.**  If two signatures on
digit vectors `as` and `bs` recover the same chain ends (they are signatures
under one one-time key), then for every target vector `ts` in range that
dominates `minDigits as bs`, the verifier recovers those same chain ends from
`forgeChains … ts`.  No hash assumption is used. -/
theorem recoverAll_forge : ∀ (i : Nat) (as : List Nat) (ys : List F) (bs : List Nat)
    (zs : List F) (ts : List Nat), as.length = ys.length → bs.length = zs.length →
    as.length = bs.length → Dom ts (minDigits as bs) → (∀ t ∈ ts, t ≤ lmots_chain_len) →
    recoverAll Fh I q i as ys = recoverAll Fh I q i bs zs →
    recoverAll Fh I q i ts (forgeChains Fh I q i as ys bs zs ts) = recoverAll Fh I q i as ys := by
  intro i as
  induction as generalizing i with
  | nil =>
    intro ys bs zs ts _ _ _ hd _ _
    cases bs with
    | nil =>
      simp only [minDigits, List.zipWith_nil_left] at hd
      cases hd; rfl
    | cons _ _ => simp only [minDigits, List.zipWith_nil_left] at hd; cases hd; rfl
  | cons a as ih =>
    intro ys bs zs ts h1 h2 h3 hd hr hz
    match ys, bs, zs, ts, h1, h2, h3, hd with
    | y :: ys, b :: bs, z :: zs, t :: ts, h1, h2, h3, hd =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at h1 h2 h3
      simp only [minDigits, List.zipWith_cons_cons] at hd
      obtain ⟨hdt, hd'⟩ : t ≥ min a b ∧ Dom ts (minDigits as bs) := by
        cases hd with
        | cons hx hrest => exact ⟨hx, hrest⟩
      simp only [List.mem_cons, forall_eq_or_imp] at hr
      simp only [recoverAll, List.cons.injEq] at hz
      simp only [forgeChains, recoverAll, List.cons.injEq]
      refine ⟨?_, ih (i + 1) ys bs zs ts h1 h2 h3 hd' hr.2 hz.2⟩
      by_cases hab : a ≤ b
      · simp only [hab, ite_true]
        exact recoverEndpoint_advance Fh I q i a t y (by omega) hr.1
      · simp only [hab, ite_false]
        rw [hz.1]
        exact recoverEndpoint_advance Fh I q i b t z (by omega) hr.1

end Forge

section Verify

variable (L : LmsHashes F)

/-- **The key-reuse forger.**  From signatures `C1 :: ys1` on `msg1` and
`C2 :: ys2` on `msg2` under identifier `seed` and key index `q`, and the
forger's randomizer `C3` for the new message `msg3`, the forged chain values.
Everything it reads is public. -/
def lmotsForge (seed : F) (q : Nat) (msg1 C1 : F) (ys1 : List F) (msg2 C2 : F) (ys2 : List F)
    (msg3 C3 : F) : List F :=
  forgeChains L.chain seed q 0 (lmotsDigits L seed q C1 msg1) ys1 (lmotsDigits L seed q C2 msg2) ys2
    (lmotsDigits L seed q C3 msg3)

variable (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits)
variable (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)

include hcl hcr in
/-- **B5: two signatures under one one-time key give a forgery.**  Let
`C1 :: ys1` and `C2 :: ys2` be TzEL-accepted signatures on `msg1` and `msg2`
under the same `(seed, q, root)`, recovering the same chain ends.  For any
message `msg3` and randomizer `C3` whose digits (message and checksum) meet the
target sum and are `≥` the pointwise minimum of the two signed digit vectors,
`C3 :: lmotsForge …` is accepted by the TzEL verifier on `msg3`, with the
first signature's authentication path. -/
theorem lmots_reuse_forgery (seed : F) (q : Nat) (msg1 msg2 msg3 C1 C2 C3 : F)
    (ys1 ys2 sibs1 sibs2 : List F) (root : F)
    (v1 : tzelLmsVerify L seed q msg1 (C1 :: ys1) sibs1 root)
    (v2 : tzelLmsVerify L seed q msg2 (C2 :: ys2) sibs2 root)
    (hz : recoverAll L.chain seed q 0 (lmotsDigits L seed q C1 msg1) ys1 =
      recoverAll L.chain seed q 0 (lmotsDigits L seed q C2 msg2) ys2)
    (ht : MeetsTargetSum (lmotsDigits L seed q C3 msg3))
    (hdom : Dom (lmotsDigits L seed q C3 msg3)
      (minDigits (lmotsDigits L seed q C1 msg1) (lmotsDigits L seed q C2 msg2))) :
    tzelLmsVerify L seed q msg3 (C3 :: lmotsForge L seed q msg1 C1 ys1 msg2 C2 ys2 msg3 C3)
      sibs1 root := by
  obtain ⟨hq, hid, hlen1, hsib, -, hroot⟩ := v1
  have hlen2 := v2.2.2.1
  simp only [auth_sig_felts, List.length_cons] at hlen1 hlen2
  have hy1 : ys1.length = lmots_p := by omega
  have hy2 : ys2.length = lmots_p := by omega
  have hl : ∀ C msg, (lmotsDigits L seed q C msg).length = lmots_p :=
    lmotsDigits_length L hcl seed q
  have hrec := recoverAll_forge L.chain seed q 0 _ ys1 _ ys2 _ (by rw [hl, hy1])
    (by rw [hl, hy2]) (by rw [hl, hl]) hdom (lmotsDigits_range L hcr seed q C3 msg3) hz
  refine ⟨hq, hid, ?_, hsib, ht, ?_⟩
  · simp only [auth_sig_felts, List.length_cons, lmotsForge]
    rw [forgeChains_length _ _ _ _ _ _ _ _ _ (by rw [hl, hy1]) (by rw [hl, hl])
      (by rw [hy2, hl]) (by rw [hl, hl]), hl]
    omega
  · unfold candidateLeaf at hroot ⊢
    rw [lmotsForge, hrec]
    exact hroot

include hcl hcr in
/-- **B5, honest signer.**  An owner that signs `msg1` and `msg2` with the same
one-time key (private chain starts `xs`) hands the forger a signature on every
`msg3` whose digits meet the target sum and dominate the minimum of the two
signed digit vectors. -/
theorem lmots_reuse_forgery_honest (seed : F) (q : Nat) (msg1 msg2 msg3 C1 C2 C3 : F)
    (xs sibs1 sibs2 : List F) (root : F) (hxs : xs.length = lmots_p)
    (v1 : tzelLmsVerify L seed q msg1
      (C1 :: sign L.chain seed q 0 (lmotsDigits L seed q C1 msg1) xs) sibs1 root)
    (v2 : tzelLmsVerify L seed q msg2
      (C2 :: sign L.chain seed q 0 (lmotsDigits L seed q C2 msg2) xs) sibs2 root)
    (ht : MeetsTargetSum (lmotsDigits L seed q C3 msg3))
    (hdom : Dom (lmotsDigits L seed q C3 msg3)
      (minDigits (lmotsDigits L seed q C1 msg1) (lmotsDigits L seed q C2 msg2))) :
    tzelLmsVerify L seed q msg3
      (C3 :: lmotsForge L seed q msg1 C1 (sign L.chain seed q 0 (lmotsDigits L seed q C1 msg1) xs)
        msg2 C2 (sign L.chain seed q 0 (lmotsDigits L seed q C2 msg2) xs) msg3 C3) sibs1 root := by
  refine lmots_reuse_forgery L hcl hcr seed q msg1 msg2 msg3 C1 C2 C3 _ _ sibs1 sibs2 root v1 v2
    ?_ ht hdom
  have hl : ∀ C msg, (lmotsDigits L seed q C msg).length = xs.length := fun C msg => by
    rw [lmotsDigits_length L hcl, hxs]
  rw [recoverAll_correct _ _ _ _ _ _ (hl C1 msg1) (lmotsDigits_range L hcr seed q C1 msg1),
    recoverAll_correct _ _ _ _ _ _ (hl C2 msg2) (lmotsDigits_range L hcr seed q C2 msg2)]

include hcl hcr in
/-- **B5, any two accepted signatures.**  Under collision resistance of the
interior-node, leaf and public-key hashes, any two TzEL-accepted signatures
under the same `(seed, q, root)` recover the same chain ends, so they yield the
forgery of `lmots_reuse_forgery`. -/
theorem lmots_reuse_forgery_cr (seed : F) (q : Nat) (msg1 msg2 msg3 C1 C2 C3 : F)
    (ys1 ys2 sibs1 sibs2 : List F) (root : F)
    (hinj : NodeInjective (L.intr seed)) (hleaf : LeafInjective L.leaf)
    (hpblc : PblcInjective L.pblc)
    (v1 : tzelLmsVerify L seed q msg1 (C1 :: ys1) sibs1 root)
    (v2 : tzelLmsVerify L seed q msg2 (C2 :: ys2) sibs2 root)
    (ht : MeetsTargetSum (lmotsDigits L seed q C3 msg3))
    (hdom : Dom (lmotsDigits L seed q C3 msg3)
      (minDigits (lmotsDigits L seed q C1 msg1) (lmotsDigits L seed q C2 msg2))) :
    tzelLmsVerify L seed q msg3 (C3 :: lmotsForge L seed q msg1 C1 ys1 msg2 C2 ys2 msg3 C3)
      sibs1 root := by
  refine lmots_reuse_forgery L hcl hcr seed q msg1 msg2 msg3 C1 C2 C3 _ _ sibs1 sibs2 root v1 v2
    ?_ ht hdom
  obtain ⟨_, l1, -, r1⟩ := tzel_lms_verify_implies_rfc L _ _ _ _ _ _ v1
  obtain ⟨_, l2, -, r2⟩ := tzel_lms_verify_implies_rfc L _ _ _ _ _ _ v2
  exact lms_soundness_reduces_to_lmots L seed q _ _ _ _ _ _ _ root hinj hleaf hpblc
    (by rw [natToBits_length, l1]) (by rw [natToBits_length, l2]) r1 r2

end Verify

/-! ## The minimum is a real gain -/

theorem dom_refl : ∀ xs : List Nat, Dom xs xs
  | [] => List.Forall₂.nil
  | _ :: xs => List.Forall₂.cons (le_refl _) (dom_refl xs)

theorem minDigits_self : ∀ xs : List Nat, minDigits xs xs = xs
  | [] => rfl
  | x :: xs => by
    have h := minDigits_self xs
    simp only [minDigits] at h
    simp only [minDigits, List.zipWith_cons_cons, min_self, h]

theorem verifierSteps_append (xs ys : List Nat) :
    verifierSteps (xs ++ ys) = verifierSteps xs + verifierSteps ys := by
  simp [verifierSteps]

/-- **Two signatures sign more than either one.**  For any common tail `R`,
the digit vectors `d1 = [1,2,2] ++ R` and `d2 = [2,1,2] ++ R` have a third
vector `t = [1,1,3] ++ R` with the same chain work (so it meets the target sum
whenever they do) that dominates `minDigits d1 d2` but neither `d1` nor `d2`.
By `tzel_lms_no_forward_forgery`, one signature cannot be extended to `t`; by
`lmots_reuse_forgery`, the two together can. -/
theorem reuse_forges_new_digits (R : List Nat) :
    Dom ([1, 1, 3] ++ R) (minDigits ([1, 2, 2] ++ R) ([2, 1, 2] ++ R)) ∧
      ¬ Dom ([1, 1, 3] ++ R) ([1, 2, 2] ++ R) ∧ ¬ Dom ([1, 1, 3] ++ R) ([2, 1, 2] ++ R) ∧
      verifierSteps ([1, 1, 3] ++ R) = verifierSteps ([1, 2, 2] ++ R) ∧
      verifierSteps ([1, 1, 3] ++ R) = verifierSteps ([2, 1, 2] ++ R) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp only [minDigits, List.cons_append, List.nil_append, List.zipWith_cons_cons]
    refine List.Forall₂.cons (by decide) (List.Forall₂.cons (by decide)
      (List.Forall₂.cons (by decide) ?_))
    have := minDigits_self R
    simp only [minDigits] at this
    rw [this]; exact dom_refl R
  · intro h
    simp only [List.cons_append, List.nil_append] at h
    cases h with
    | cons _ h => cases h with
      | cons h _ => exact absurd h (by decide)
  · intro h
    simp only [List.cons_append, List.nil_append] at h
    cases h with
    | cons h _ => exact absurd h (by decide)
  · rw [verifierSteps_append, verifierSteps_append]; rfl
  · rw [verifierSteps_append, verifierSteps_append]; rfl

end Tzel.Spec
