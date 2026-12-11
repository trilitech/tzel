import Tzel.Spec.Transfer

/-!
# Spec.Unshield — unshield safety predicate (multiasset)

Source: spec.md §"Unshield" (public outputs, circuit constraints 1–9),
§"Change output handling (unshield)", §"Sighash"; whitepaper §"Unshield".

Unshield consumes `N` notes, releases `v_pub` of `asset_pub` to an L1
`recipient`, and creates up to two change notes plus a tez producer-fee note.
Compared to the Rocq `Phi_unshield`:
* change slots are *optional*: a disabled slot publishes `cm = 0`,
  `memo = 0` and all its witness data is zero (spec constraint 5) — the Rocq
  model had three always-present outputs;
* the public-output / sighash order interleaves each `cm` with its memo hash;
* `asset_pub ∈ {ASSET_TEZ, A}` is part of `InPair`; the Rocq placeholder
  `phi_unshield_exit_asset_registered := True` is dropped (registry membership
  is a kernel check);
* each input carries Merkle membership and LMS authorization.
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type}

/-- The all-zero note: what a disabled change slot's witness must be. -/
def zeroNote (P : NoteHashes F) : Note F :=
  ⟨P.zero, 0, P.zero, P.zero, P.zero, P.zero, P.zero⟩

/-- An optional change slot (`has_change`). -/
structure ChangeSlot (F : Type) where
  enabled : Bool
  note : Note F
  memo : F

/-- spec.md constraints 3–5 for one slot against its published `(cm, memo)`. -/
def ChangeSlot.Valid (P : NoteHashes F) (cm memo : F) (c : ChangeSlot F) : Prop :=
  if c.enabled then cm = c.note.cm P ∧ memo = c.memo
  else cm = P.zero ∧ memo = P.zero ∧ c.memo = P.zero ∧ c.note = zeroNote P

/-- Value created by a slot (none if disabled). -/
def ChangeSlot.values (c : ChangeSlot F) : List (F × Nat) :=
  if c.enabled then [(c.note.asset, c.note.v.toNat)] else []

/-- Unshield public outputs (spec.md: `[auth_domain, root, nf_0..nf_{N-1},
v_pub, asset_pub, fee, recipient_id, cm_change, mh_change, cm_change_2,
mh_change_2, cm_fee, mh_fee]`). -/
structure UnshieldPublic (F : Type) where
  authDomain : F
  root : F
  nfs : List F
  vPub : UInt64
  assetPub : F
  fee : UInt64
  recipient : F
  cmC1 : F
  memoC1 : F
  cmC2 : F
  memoC2 : F
  cmFee : F
  memoFee : F

def UnshieldPublic.vector (P : NoteHashes F) (pub : UnshieldPublic F) : List F :=
  [pub.authDomain, pub.root] ++ pub.nfs ++
    [P.ofU64 pub.vPub, pub.assetPub, P.ofU64 pub.fee, pub.recipient,
     pub.cmC1, pub.memoC1, pub.cmC2, pub.memoC2, pub.cmFee, pub.memoFee]

/-- spec.md §"Sighash": `fold(0x02, <public outputs>)`. -/
def unshieldSighash (P : NoteHashes F) (pub : UnshieldPublic F) : F :=
  P.taggedFold tag_unshield (pub.vector P)

structure UnshieldWitness (F : Type) where
  inputs : List (SpendInput F)
  change1 : ChangeSlot F
  change2 : ChangeSlot F
  feeNote : Note F
  feeMemo : F
  primary : F

/-- Private values created: enabled change slots and the producer note. -/
def UnshieldWitness.outValues (w : UnshieldWitness F) : List (F × Nat) :=
  w.change1.values ++ w.change2.values ++ [(w.feeNote.asset, w.feeNote.v.toNat)]

/-- **Unshield safety predicate.** -/
structure UnshieldPhi [DecidableEq F] (P : NoteHashes F) (L : LmsHashes F)
    (pub : UnshieldPublic F) (w : UnshieldWitness F) : Prop where
  count : 1 ≤ w.inputs.length ∧ w.inputs.length ≤ max_inputs
  nfs : pub.nfs = w.inputs.map SpendInput.nf
  /-- constraint 1 -/
  inputs_valid : ∀ i ∈ w.inputs, InputValid P L pub.root (unshieldSighash P pub) i
  /-- constraints 3–5 -/
  change1 : w.change1.Valid P pub.cmC1 pub.memoC1
  change2 : w.change2.Valid P pub.cmC2 pub.memoC2
  /-- constraint 6: producer note well formed and tez -/
  fee_note : pub.cmFee = w.feeNote.cm P ∧ pub.memoFee = w.feeMemo ∧ w.feeNote.asset = P.tez
  /-- constraint 7 -/
  fee_pos : 0 < w.feeNote.v.toNat
  /-- constraint 9: the withdrawn amount is non-zero (guest `PublicAmountZero`) -/
  vpub_pos : 0 < pub.vPub.toNat
  /-- constraints 1–3: every asset (inputs, change, exit) in `{ASSET_TEZ, A}` -/
  in_pair_in : InPair P.tez w.primary (inValues w.inputs)
  in_pair_out : InPair P.tez w.primary w.outValues
  in_pair_pub : pub.assetPub = P.tez ∨ pub.assetPub = w.primary
  /-- constraint 8, semantic form: per-asset conservation with the public
  exit at `asset_pub` and the tez fee -/
  balance : ∀ a, sumAt a (inValues w.inputs) =
    sumAt a w.outValues + (if a = pub.assetPub then pub.vPub.toNat else 0) +
      (if a = P.tez then pub.fee.toNat else 0)
  nfs_nodup : pub.nfs.Nodup

section
variable [DecidableEq F] (P : NoteHashes F) (L : LmsHashes F)

theorem UnshieldPhi.no_inflation {pub : UnshieldPublic F} {w : UnshieldWitness F}
    (h : UnshieldPhi P L pub w) (a : F) :
    sumAt a w.outValues + (if a = pub.assetPub then pub.vPub.toNat else 0) ≤ sumAt a (inValues w.inputs) := by
  rw [h.balance a]; omega

theorem UnshieldPhi.distinct_positions (hc : NoteCR P) {pub : UnshieldPublic F}
    {w : UnshieldWitness F} (h : UnshieldPhi P L pub w) : (w.inputs.map SpendInput.pos).Nodup :=
  distinct_nf_distinct_pos P L hc _ _ _ h.inputs_valid (h.nfs ▸ h.nfs_nodup)

omit [DecidableEq F] in
/-- A disabled change slot publishes zeros and creates no value (spec
§"Change output handling": the kernel then appends nothing). -/
theorem ChangeSlot.disabled_zero {c : ChangeSlot F} {cm memo : F} (h : c.Valid P cm memo)
    (hd : c.enabled = false) : cm = P.zero ∧ memo = P.zero ∧ c.values = [] := by
  simp only [ChangeSlot.Valid, hd, Bool.false_eq_true, ite_false] at h
  exact ⟨h.1, h.2.1, by simp [ChangeSlot.values, hd]⟩

omit [DecidableEq F] in
/-- (CR) Sighash binding for unshield statements. -/
theorem unshield_sighash_binding (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (p1 p2 : UnshieldPublic F) (h : unshieldSighash P p1 = unshieldSighash P p2) : p1 = p2 := by
  obtain ⟨-, hv⟩ := taggedFold_binding P hS hT _ _ (by simp [tag_unshield]) (by simp [tag_unshield]) _ _ h
  have hlen := congrArg List.length hv
  simp only [UnshieldPublic.vector, List.length_append, List.length_cons, List.length_nil] at hlen
  have hn : p1.nfs.length = p2.nfs.length := by omega
  simp only [UnshieldPublic.vector, List.cons_append, List.nil_append, List.cons.injEq] at hv
  obtain ⟨ha, hr, hv⟩ := hv
  obtain ⟨hnf, hv⟩ := List.append_inj hv hn
  simp only [List.cons.injEq] at hv
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10⟩ := hv
  have h1 := hU h1
  have h3 := hU h3
  cases p1; cases p2
  simp_all

end

end Tzel.Spec
