import Tzel.Spec.Lms

/-!
# Spec.Spend — shared pieces of the spending circuits

Source: spec.md §"Transfer" circuit constraint 1 (per input; unshield
constraint 1 is "same per-input verification as Transfer"), §"Per-asset
2-accumulator balance", §"Sighash", §"Spend authorization",
§"Public nullifier uniqueness".

Contents:
* `SpendInput` / `InputValid` — the per-input constraint list of spec.md;
* `two_accumulator_conservation` — the spec's claim that the 2-accumulator
  balance over `{ASSET_TEZ, A}` implies per-asset conservation for *every*
  asset;
* sighash-fold binding (`fold_binding`, `taggedFold_binding`) and the
  cross-circuit / cross-length separation, which needs one assumption beyond
  collision resistance (`TagFree`, see below);
* spend binding under collision resistance: a valid input's nullifier, value,
  asset and authorization key are functions of its (root, position)
  (`input_binding`, `nullifier_determinism`).
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type}

/-! ## Inputs -/

/-- Per-input witness (spec.md §"Delegated Proving" item 2; guest
`InputNoteWitness`).  `nf` is the published nullifier. -/
structure SpendInput (F : Type) where
  nf : F
  nkSpend : F
  authRoot : F
  pubSeed : F
  authIdx : Nat
  d_j : F
  v : UInt64
  rseed : F
  pos : UInt64
  asset : F
  cmSiblings : List F
  authSiblings : List F
  authSig : List F

namespace SpendInput
variable (P : NoteHashes F)

/-- `cm_i = H_commit(d_j_i, v_i, asset_i, rcm_i, owner_tag_i)` with
`nk_tag_i = H_nktg(nk_spend_i)`. -/
def cm (i : SpendInput F) : F :=
  P.commitment i.d_j i.v i.asset i.rseed i.authRoot i.pubSeed (P.nkTag i.nkSpend)

end SpendInput

/-- spec.md §"Transfer" constraint 1, for one input, against `root` and the
transaction's `sighash`: Merkle membership of `cm_i` at `pos_i`, the published
nullifier is `H_nf(nk_spend_i, H_nf(cm_i, pos_i))`, and the LMS signature over
the sighash verifies under the note's own `(auth_root_i, pub_seed_i)`. -/
def InputValid (P : NoteHashes F) (L : LmsHashes F) (root sighash : F) (i : SpendInput F) : Prop :=
  merkleVerify P.merkle (i.cm P) root i.cmSiblings i.pos.toNat ∧
  i.nf = P.nullifier i.nkSpend (i.cm P) i.pos ∧
  tzelLmsVerify L i.pubSeed i.authIdx sighash i.authSig i.authSiblings i.authRoot

/-! ## Per-asset sums and the 2-accumulator balance -/

section Balance
variable [DecidableEq F]

/-- Values as `(asset, amount)` pairs. -/
def tezSum (tez : F) (xs : List (F × Nat)) : Nat := sumAt tez xs

/-- Everything that is not tez (the "primary" accumulator). -/
def nonTezSum (tez : F) (xs : List (F × Nat)) : Nat :=
  (xs.map fun p => if p.1 = tez then 0 else p.2).sum

/-- Every asset lies in `{tez, A}`. -/
def InPair (tez A : F) (xs : List (F × Nat)) : Prop := ∀ p ∈ xs, p.1 = tez ∨ p.1 = A

theorem nonTezSum_eq_sumAt (tez A : F) (hA : A ≠ tez) (xs : List (F × Nat)) (h : InPair tez A xs) :
    nonTezSum tez xs = sumAt A xs := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    simp only [InPair, List.mem_cons, forall_eq_or_imp] at h
    simp only [nonTezSum, List.map_cons, List.sum_cons, sumAt_cons] at ih ⊢
    rw [ih h.2]
    rcases h.1 with h1 | h1 <;> simp [h1, hA, Ne.symm hA]

theorem nonTezSum_eq_zero (tez : F) (xs : List (F × Nat)) (h : InPair tez tez xs) :
    nonTezSum tez xs = 0 := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    simp only [InPair, List.mem_cons, forall_eq_or_imp, or_self] at h
    simp only [nonTezSum, List.map_cons, List.sum_cons] at ih ⊢
    simp [h.1, ih (fun q hq => Or.inl (h.2 q hq))]

/-- **2-accumulator ⇒ per-asset conservation** (spec.md §"Per-asset
2-accumulator balance").  If every input and output asset is in `{tez, A}`,
`tez_in = tez_out + fee` and `primary_in = primary_out`, then for *every*
asset `a`: `Σ_in(a) = Σ_out(a) + [a = tez]·fee`. -/
theorem two_accumulator_conservation (tez A : F) (ins outs : List (F × Nat)) (fee : Nat)
    (hi : InPair tez A ins) (ho : InPair tez A outs)
    (htez : tezSum tez ins = tezSum tez outs + fee)
    (hpri : nonTezSum tez ins = nonTezSum tez outs) :
    ∀ a, sumAt a ins = sumAt a outs + (if a = tez then fee else 0) := by
  intro a
  by_cases hat : a = tez
  · subst hat; simpa [tezSum] using htez
  · simp only [hat, ite_false, Nat.add_zero]
    by_cases haA : a = A
    · subst haA
      rw [← nonTezSum_eq_sumAt tez a (Ne.symm (Ne.symm hat)) ins hi,
        ← nonTezSum_eq_sumAt tez a hat outs ho, hpri]
    · have z : ∀ xs, InPair tez A xs → sumAt a xs = 0 := fun xs h =>
        sumAt_eq_zero_of_ne a xs fun p hp => by
          rcases h p hp with h1 | h1 <;> rw [h1] <;> intro e
          · exact hat e.symm
          · exact haA e.symm
      rw [z ins hi, z outs ho]

end Balance

/-! ## Sighash fold binding -/

section Fold
variable (P : NoteHashes F)

theorem fold_snoc (acc : F) (xs : List F) (x : F) : P.fold acc (xs ++ [x]) = P.sigh (P.fold acc xs) x := by
  simp [NoteHashes.fold, List.foldl_append]

/-- Equal-length folds with the same image agree everywhere, including the
start value (collision resistance of `H_sigh`). -/
theorem fold_binding (hS : Inj2 P.sigh) :
    ∀ (xs ys : List F) (a b : F), xs.length = ys.length → P.fold a xs = P.fold b ys →
      a = b ∧ xs = ys := by
  intro xs
  induction xs using List.reverseRecOn with
  | nil =>
    intro ys a b hl h
    cases ys with
    | nil => exact ⟨h, rfl⟩
    | cons _ _ => simp at hl
  | append_singleton xs x ih =>
    intro ys a b hl h
    induction ys using List.reverseRecOn with
    | nil => simp at hl
    | append_singleton ys y _ =>
      rw [fold_snoc, fold_snoc] at h
      obtain ⟨h1, h2⟩ := hS _ _ _ _ h
      obtain ⟨hab, hxy⟩ := ih ys a b (by simpa using hl) h1
      exact ⟨hab, by rw [hxy, h2]⟩

/-- The fold is not length-prefixed, so separating statements of *different*
lengths (e.g. transfers with different `N`, or a transfer from an unshield)
needs one more property than injectivity: no `H_sigh` output equals one of the
small circuit-type tag constants `0x01..0x04` that start every fold.  This is
preimage resistance for four fixed targets; it is stated as a named
hypothesis, never assumed globally. -/
def TagFree : Prop :=
  ∀ x y : F, ∀ t ∈ [tag_transfer, tag_unshield, tag_shield, tag_pubkey], P.sigh x y ≠ P.ofU64 t

theorem taggedFold_binding (hS : Inj2 P.sigh) (hT : TagFree P) (t t' : UInt64)
    (ht : t ∈ [tag_transfer, tag_unshield, tag_shield, tag_pubkey])
    (ht' : t' ∈ [tag_transfer, tag_unshield, tag_shield, tag_pubkey]) :
    ∀ (xs ys : List F), P.taggedFold t xs = P.taggedFold t' ys →
      P.ofU64 t = P.ofU64 t' ∧ xs = ys := by
  intro xs
  induction xs using List.reverseRecOn with
  | nil =>
    intro ys h
    induction ys using List.reverseRecOn with
    | nil => exact ⟨h, rfl⟩
    | append_singleton ys y _ =>
      simp only [NoteHashes.taggedFold, fold_snoc, NoteHashes.fold_nil] at h
      exact absurd h.symm (hT _ _ t ht)
  | append_singleton xs x ih =>
    intro ys h
    induction ys using List.reverseRecOn with
    | nil =>
      simp only [NoteHashes.taggedFold, fold_snoc, NoteHashes.fold_nil] at h
      exact absurd h (hT _ _ t' ht')
    | append_singleton ys y _ =>
      simp only [NoteHashes.taggedFold, fold_snoc] at h
      obtain ⟨h1, h2⟩ := hS _ _ _ _ h
      obtain ⟨htt, hxy⟩ := ih ys h1
      exact ⟨htt, by rw [hxy, h2]⟩

end Fold

/-! ## Spend binding under collision resistance -/

/-- The CR assumptions on the note-layer hashes used by the spend-binding
theorems (each is the Rocq injectivity predicate of the same name). -/
structure NoteCR (P : NoteHashes F) : Prop where
  commit : Inj5 P.commit
  owner : Inj3 P.owner
  nkTag : Function.Injective P.nkTag
  merkle : Inj2 P.merkle
  ofU64 : Function.Injective P.ofU64

/-- A commitment opens uniquely: equal commitments of two inputs have equal
note contents and equal spending keys. -/
theorem input_cm_binding (P : NoteHashes F) (hc : NoteCR P) (i j : SpendInput F)
    (h : i.cm P = j.cm P) :
    i.d_j = j.d_j ∧ i.v = j.v ∧ i.asset = j.asset ∧ P.rcm i.rseed = P.rcm j.rseed ∧
      i.authRoot = j.authRoot ∧ i.pubSeed = j.pubSeed ∧ i.nkSpend = j.nkSpend := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := hc.commit _ _ _ _ _ _ _ _ _ _ h
  obtain ⟨o1, o2, o3⟩ := hc.owner _ _ _ _ _ _ h5
  exact ⟨h1, hc.ofU64 h2, h3, h4, o1, o2, hc.nkTag o3⟩

/-- **Spend binding.**  Two valid inputs (possibly of different transactions,
transfer or unshield) that open the leaf at the same position of the same root
spend the same note: same value, same asset, same authorization key
`(auth_root, pub_seed)` — and publish the same nullifier. -/
theorem input_binding (P : NoteHashes F) (L : LmsHashes F) (hc : NoteCR P) (root s1 s2 : F)
    (i j : SpendInput F) (hi : InputValid P L root s1 i) (hj : InputValid P L root s2 j)
    (hpos : i.pos = j.pos) :
    i.cm P = j.cm P ∧ i.v = j.v ∧ i.asset = j.asset ∧ i.authRoot = j.authRoot ∧
      i.pubSeed = j.pubSeed ∧ i.nf = j.nf := by
  have hcm : i.cm P = j.cm P :=
    merkleVerify_unique_leaf P.merkle hc.merkle _ _ root _ _ i.pos.toNat hi.1 (hpos ▸ hj.1)
  obtain ⟨_, hv, ha, _, hr, hs, hk⟩ := input_cm_binding P hc i j hcm
  refine ⟨hcm, hv, ha, hr, hs, ?_⟩
  rw [hi.2.1, hj.2.1, hcm, hk, hpos]

/-- **Nullifier determinism** (double-spend protection): the nullifier of a
valid spend is a function of the spent leaf (root, position). -/
theorem nullifier_determinism (P : NoteHashes F) (L : LmsHashes F) (hc : NoteCR P) (root s1 s2 : F)
    (i j : SpendInput F) (hi : InputValid P L root s1 i) (hj : InputValid P L root s2 j)
    (hpos : i.pos = j.pos) : i.nf = j.nf :=
  (input_binding P L hc root s1 s2 i j hi hj hpos).2.2.2.2.2

/-- Same commitment and position ⇒ same nullifier, with no reference to a
root (the faerie-gold / duplicate-commitment property, spec.md
§"Position-Dependent Nullifiers"). -/
theorem nullifier_of_cm_pos (P : NoteHashes F) (L : LmsHashes F) (hc : NoteCR P) (r1 r2 s1 s2 : F)
    (i j : SpendInput F) (hi : InputValid P L r1 s1 i) (hj : InputValid P L r2 s2 j)
    (hcm : i.cm P = j.cm P) (hpos : i.pos = j.pos) : i.nf = j.nf := by
  obtain ⟨_, _, _, _, _, _, hk⟩ := input_cm_binding P hc i j hcm
  rw [hi.2.1, hj.2.1, hcm, hk, hpos]

/-- Distinct nullifiers within one transaction ⇒ distinct spent positions:
no leaf is spent twice by one transaction. -/
theorem distinct_nf_distinct_pos (P : NoteHashes F) (L : LmsHashes F) (hc : NoteCR P)
    (root sighash : F) (ins : List (SpendInput F)) (hv : ∀ i ∈ ins, InputValid P L root sighash i)
    (hnd : (ins.map SpendInput.nf).Nodup) :
    (ins.map SpendInput.pos).Nodup := by
  induction ins with
  | nil => simp
  | cons i is ih =>
    simp only [List.map_cons, List.nodup_cons, List.mem_map] at hnd ⊢
    refine ⟨?_, ih (fun j hj => hv j (List.mem_cons_of_mem _ hj)) hnd.2⟩
    rintro ⟨j, hj, hpos⟩
    apply hnd.1
    exact ⟨j, hj, nullifier_determinism P L hc root sighash sighash j i
      (hv j (List.mem_cons_of_mem _ hj)) (hv i List.mem_cons_self) hpos⟩

end Tzel.Spec
