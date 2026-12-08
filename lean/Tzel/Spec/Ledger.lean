import Tzel.Spec.Separation
import Mathlib.Data.Finsupp.Basic

/-!
# Spec.Ledger — the kernel ledger, and conservation over any run

ROADMAP A3, A4, A5, D2.  A state machine for the TzEL ledger as the TezosX
kernel runs it (`tezosx-tzel-runtime/src/apply.rs`, which calls
`tzel_core::apply_shield` / `apply_transfer` / `apply_unshield` in
`core/src/lib.rs`):

* an append-only commitment tree (`leaves`) and the prefix lengths at which
  roots were snapshotted (`rootLens`; the kernel accepts a window of them);
* the published nullifiers (`nfs`);
* deposit pools keyed by `(asset, pubkey_hash)` (`pools`);
* the per-asset `supply`: what entered the runtime (deposits) minus what
  left it (burned fees, unshield payouts).  `apply` keeps it in
  `path::supply`.

Two ghost fields record what the circuits prove but the kernel never sees:
`live` (position, asset and value of each unspent note) and `spent`
(positions spent so far).

**Main theorem** (`reachable_inv`): from the empty ledger, after any sequence
of accepted deposits, shields, transfers and unshields,

* for every asset, pool balances plus the value of unspent notes never
  exceed the supply (no inflation, A4/A5);
* no position is ever spent twice (A3).

Assumptions: the circuit statements (`ShieldPhi`, `TransferPhi`,
`UnshieldPhi`, i.e. leanVM soundness plus the guest-soundness theorems of
`Impl/*`), collision resistance of the note hashes (`NoteCR`), commitments
never equal to the empty-leaf value (`CommitNonzero`), and binding of the
kernel's tree root (`TreeBinding`, a property of the incremental Merkle tree
still to be proved against its implementation).
-/

set_option linter.unusedSectionVars false

namespace Tzel.Spec.Ledger

open Tzel.CR Tzel.Spec

variable {F : Type} [DecidableEq F]

/-- A note the circuits created and that is not spent yet (ghost). -/
structure LiveNote (F : Type) where
  pos : Nat
  asset : F
  v : Nat
  deriving DecidableEq

/-- Ledger state. -/
structure St (F : Type) where
  leaves : List F
  rootLens : List Nat
  nfs : List F
  pools : F × F →₀ ℕ
  supply : F → ℕ
  /-- ghost: unspent notes -/
  live : List (LiveNote F)
  /-- ghost: spent positions -/
  spent : List Nat

/-- The empty ledger. -/
def St.init : St F := ⟨[], [0], [], 0, fun _ => 0, [], []⟩

/-- Pool balances of asset `a`, summed over all pool keys. -/
noncomputable def poolSum (s : St F) (a : F) : ℕ := s.pools.sum fun k v => if k.1 = a then v else 0

/-- Value of unspent notes of asset `a`. -/
def privSum (s : St F) (a : F) : ℕ := sumAt a (s.live.map fun n => (n.asset, n.v))

/-! ## Assumptions on the hashes and the tree -/

/-- No commitment equals the empty-leaf value `P.zero` (finding one is a
preimage of zero). -/
def CommitNonzero (P : NoteHashes F) : Prop :=
  ∀ d v a r ar ps t, P.commitment d v a r ar ps t ≠ P.zero

/-- Binding of the kernel's tree root as a function of the leaf list: a
Merkle opening against the root of `l` opens to the leaf stored at that
position, or to the empty-leaf value. -/
def TreeBinding (P : NoteHashes F) (treeRoot : List F → F) : Prop :=
  ∀ l cm sibs pos, merkleVerify P.merkle cm (treeRoot l) sibs pos →
    l[pos]? = some cm ∨ cm = P.zero

/-! ## Transitions -/

/-- The kernel's shield pool debits (`PreparedShield::pool_debits`): a tez
shield takes `v + fee + producer_fee` from the tez pool; a shield of another
asset takes `v` from that asset's pool and `fee + producer_fee` from the tez
pool at the same pool key. -/
noncomputable def shieldDebits (P : NoteHashes F) (pub : ShieldPublic F) : F × F →₀ ℕ :=
  if pub.assetNew = P.tez then
    Finsupp.single (P.tez, pub.pubkeyHash) (pub.v.toNat + pub.fee.toNat + pub.producerFee.toNat)
  else
    Finsupp.single (pub.assetNew, pub.pubkeyHash) pub.v.toNat +
      Finsupp.single (P.tez, pub.pubkeyHash) (pub.fee.toNat + pub.producerFee.toNat)

/-- Live notes for outputs appended at positions `base, base+1, …`. -/
def mintAt : Nat → List (F × Nat) → List (LiveNote F)
  | _, [] => []
  | b, o :: os => ⟨b, o.1, o.2⟩ :: mintAt (b + 1) os

/-- Burn `x` of asset `a` from the supply. -/
def burn (supply : F → ℕ) (a : F) (x : ℕ) : F → ℕ := Function.update supply a (supply a - x)

/-- The kernel appends an unshield change note iff its commitment is non-zero. -/
def changeLeaves (P : NoteHashes F) (cm : F) : List F := if cm = P.zero then [] else [cm]

/-- Its ghost value, if appended. -/
def changeVals (P : NoteHashes F) (cm : F) (c : ChangeSlot F) : List (F × Nat) :=
  if cm = P.zero then [] else c.values

/-- Accepted transitions.  Each constructor lists the kernel's checks (root
in the window, fresh nullifiers, funded pools, supply covering what is
burned) and the circuit statement the verified proof gives. -/
inductive Step (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F) :
    St F → St F → Prop
  | deposit (s : St F) (a k : F) (amt : ℕ) :
      Step P L treeRoot s
        { s with pools := s.pools + Finsupp.single (a, k) amt,
                 supply := Function.update s.supply a (s.supply a + amt) }
  | shield (s : St F) (pub : ShieldPublic F) (w : ShieldWitness F)
      (hphi : ShieldPhi P L pub w)
      (hfund : shieldDebits P pub ≤ s.pools)
      (hsup : pub.fee.toNat ≤ s.supply P.tez) :
      Step P L treeRoot s
        { leaves := s.leaves ++ [pub.cmNew, pub.cmProducer]
          rootLens := s.rootLens ++ [s.leaves.length + 2]
          nfs := s.nfs
          pools := s.pools - shieldDebits P pub
          supply := burn s.supply P.tez pub.fee.toNat
          live := s.live ++ mintAt s.leaves.length
            [(pub.assetNew, pub.v.toNat), (P.tez, pub.producerFee.toNat)]
          spent := s.spent }
  | transfer (s : St F) (pub : TransferPublic F) (w : TransferWitness F)
      (hphi : TransferPhi P L pub w)
      (hroot : ∃ n ∈ s.rootLens, pub.root = treeRoot (s.leaves.take n))
      (hfresh : ∀ nf ∈ pub.nfs, nf ∉ s.nfs)
      (hsup : pub.fee.toNat ≤ s.supply P.tez) :
      Step P L treeRoot s
        { leaves := s.leaves ++ pub.cms
          rootLens := s.rootLens ++ [s.leaves.length + pub.cms.length]
          nfs := s.nfs ++ pub.nfs
          pools := s.pools
          supply := burn s.supply P.tez pub.fee.toNat
          live := s.live.filter (fun n => n.pos ∉ w.inputs.map (·.pos.toNat)) ++
            mintAt s.leaves.length (outValues w.outputs)
          spent := s.spent ++ w.inputs.map (·.pos.toNat) }
  | unshield (s : St F) (pub : UnshieldPublic F) (w : UnshieldWitness F)
      (hphi : UnshieldPhi P L pub w)
      (hroot : ∃ n ∈ s.rootLens, pub.root = treeRoot (s.leaves.take n))
      (hfresh : ∀ nf ∈ pub.nfs, nf ∉ s.nfs)
      (hfee : pub.cmFee ≠ P.zero)
      (hsup : pub.fee.toNat ≤ s.supply P.tez ∧
        pub.vPub.toNat ≤ burn s.supply P.tez pub.fee.toNat pub.assetPub) :
      Step P L treeRoot s
        { leaves := s.leaves ++ (changeLeaves P pub.cmC1 ++ changeLeaves P pub.cmC2 ++ [pub.cmFee])
          rootLens := s.rootLens ++ [s.leaves.length +
            (changeLeaves P pub.cmC1 ++ changeLeaves P pub.cmC2 ++ [pub.cmFee]).length]
          nfs := s.nfs ++ pub.nfs
          pools := s.pools
          supply := burn (burn s.supply P.tez pub.fee.toNat) pub.assetPub pub.vPub.toNat
          live := s.live.filter (fun n => n.pos ∉ w.inputs.map (·.pos.toNat)) ++
            mintAt s.leaves.length (changeVals P pub.cmC1 w.change1 ++
              changeVals P pub.cmC2 w.change2 ++ [(w.feeNote.asset, w.feeNote.v.toNat)])
          spent := s.spent ++ w.inputs.map (·.pos.toNat) }

/-- States reachable from the empty ledger. -/
inductive Reachable (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F) : St F → Prop
  | init : Reachable P L treeRoot St.init
  | step {s s' : St F} : Reachable P L treeRoot s → Step P L treeRoot s s' →
      Reachable P L treeRoot s'

/-! ## The invariant -/

/-- The ledger invariant. -/
structure Inv (P : NoteHashes F) (s : St F) : Prop where
  /-- no inflation: pools plus unspent notes are backed by the supply -/
  claims : ∀ a, poolSum s a + privSum s a ≤ s.supply a
  live_nodup : (s.live.map (·.pos)).Nodup
  /-- every live note is a leaf opening to its asset and value -/
  live_opened : ∀ n ∈ s.live, ∃ note : Note F,
    s.leaves[n.pos]? = some (note.cm P) ∧ note.asset = n.asset ∧ note.v.toNat = n.v
  /-- every leaf is live or spent -/
  covered : ∀ p < s.leaves.length, p ∈ s.live.map (·.pos) ∨ p ∈ s.spent
  /-- every spent position published the nullifier of its leaf -/
  spent_nf : ∀ p ∈ s.spent, ∃ i : SpendInput F, i.pos.toNat = p ∧
    s.leaves[p]? = some (i.cm P) ∧ i.nf = P.nullifier i.nkSpend (i.cm P) i.pos ∧ i.nf ∈ s.nfs
  live_lt : ∀ n ∈ s.live, n.pos < s.leaves.length
  roots_le : ∀ n ∈ s.rootLens, n ≤ s.leaves.length
  roots_ne : s.rootLens ≠ []

/-! ## Pool sums -/

section Pools

theorem poolSum_add (f g : F × F →₀ ℕ) (a : F) :
    ((f + g).sum fun k v => if k.1 = a then v else 0) =
      (f.sum fun k v => if k.1 = a then v else 0) + (g.sum fun k v => if k.1 = a then v else 0) := by
  apply Finsupp.sum_add_index'
  · intro k; split <;> rfl
  · intro k b c; split <;> simp

theorem poolSum_single (k : F × F) (m : ℕ) (a : F) :
    ((Finsupp.single k m).sum fun k v => if k.1 = a then v else 0) = if k.1 = a then m else 0 := by
  rw [Finsupp.sum_single_index]; split <;> rfl

theorem poolSum_sub (f g : F × F →₀ ℕ) (hle : g ≤ f) (a : F) :
    ((f - g).sum fun k v => if k.1 = a then v else 0) + (g.sum fun k v => if k.1 = a then v else 0) =
      (f.sum fun k v => if k.1 = a then v else 0) := by
  rw [← poolSum_add, tsub_add_cancel_of_le hle]

end Pools

/-! ## List accounting -/

theorem sumAt_filter_split {α : Type} (a : F) (f : α → F × Nat) (q : α → Bool) (xs : List α) :
    sumAt a (xs.map f) = sumAt a ((xs.filter q).map f) + sumAt a ((xs.filter (fun x => !q x)).map f) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    by_cases hq : q x = true
    · simp [hq, ih, Nat.add_assoc]
    · simp only [Bool.not_eq_true] at hq
      simp [hq, ih]; omega

theorem sumAt_perm (a : F) {xs ys : List (F × Nat)} (h : xs.Perm ys) : sumAt a xs = sumAt a ys := by
  unfold sumAt; exact (h.map _).sum_eq

theorem mintAt_map (base : Nat) (outs : List (F × Nat)) :
    (mintAt base outs).map (fun n => (n.asset, n.v)) = outs := by
  induction outs generalizing base with
  | nil => rfl
  | cons o os ih => simp [mintAt, ih]

theorem mem_mintAt {base : Nat} {outs : List (F × Nat)} {n : LiveNote F} :
    n ∈ mintAt base outs ↔ ∃ i, ∃ h : i < outs.length, n = ⟨base + i, outs[i].1, outs[i].2⟩ := by
  induction outs generalizing base with
  | nil => simp [mintAt]
  | cons o os ih =>
    simp only [mintAt, List.mem_cons, ih, List.length_cons]
    constructor
    · rintro (rfl | ⟨i, hi, rfl⟩)
      · exact ⟨0, by omega, by simp⟩
      · exact ⟨i + 1, by omega, by simp [Nat.add_assoc, Nat.add_comm 1 i]⟩
    · rintro ⟨i, hi, rfl⟩
      cases i with
      | zero => left; simp
      | succ i => right; exact ⟨i, by omega, by simp [Nat.add_assoc, Nat.add_comm 1 i]⟩

theorem mintAt_pos_ge {base : Nat} {outs : List (F × Nat)} {n : LiveNote F} (h : n ∈ mintAt base outs) :
    base ≤ n.pos ∧ n.pos < base + outs.length := by
  obtain ⟨i, hi, rfl⟩ := mem_mintAt.mp h
  exact ⟨by simp, by simp; omega⟩

theorem mintAt_pos_nodup (base : Nat) (outs : List (F × Nat)) :
    ((mintAt base outs).map (·.pos)).Nodup := by
  induction outs generalizing base with
  | nil => simp [mintAt]
  | cons o os ih =>
    simp only [mintAt, List.map_cons, List.nodup_cons, List.mem_map]
    refine ⟨?_, ih (base + 1)⟩
    rintro ⟨n, hn, hp⟩
    have := (mintAt_pos_ge hn).1
    omega

/-- Live note of a spend input. -/
def toLive (i : SpendInput F) : LiveNote F := ⟨i.pos.toNat, i.asset, i.v.toNat⟩

theorem eq_of_pos_eq {l : List (LiveNote F)} (hnd : (l.map (·.pos)).Nodup) {x y : LiveNote F}
    (hx : x ∈ l) (hy : y ∈ l) (h : x.pos = y.pos) : x = y :=
  List.inj_on_of_nodup_map hnd hx hy h

/-- **Removal accounting.** Removing the live notes of a set of inputs with
distinct positions, each of which is live, removes exactly their values. -/
theorem sumAt_remove (a : F) (l : List (LiveNote F)) (hnd : (l.map (·.pos)).Nodup)
    (ins : List (SpendInput F)) (hins : (ins.map (·.pos.toNat)).Nodup)
    (hlive : ∀ i ∈ ins, toLive i ∈ l) :
    sumAt a (l.map fun n => (n.asset, n.v)) =
      sumAt a ((l.filter fun n => n.pos ∉ ins.map (·.pos.toNat)).map fun n => (n.asset, n.v)) +
        sumAt a (inValues ins) := by
  rw [sumAt_filter_split a _ (fun n => decide (n.pos ∈ ins.map (·.pos.toNat))) l]
  have hperm : (l.filter fun n => decide (n.pos ∈ ins.map (·.pos.toNat))).Perm (ins.map toLive) := by
    apply (List.perm_ext_iff_of_nodup _ _).mpr
    · intro n
      simp only [List.mem_filter, decide_eq_true_eq, List.mem_map]
      constructor
      · rintro ⟨hn, i, hi, hp⟩
        exact ⟨i, hi, eq_of_pos_eq hnd (hlive i hi) hn hp⟩
      · rintro ⟨i, hi, rfl⟩
        exact ⟨hlive i hi, i, hi, rfl⟩
    · exact (hnd.sublist (List.Sublist.map _ List.filter_sublist)).of_map _
    · have : (ins.map toLive).map (·.pos) = ins.map (·.pos.toNat) := by simp [toLive, List.map_map]
      exact (this ▸ hins : ((ins.map toLive).map (·.pos)).Nodup).of_map _
  have h1 := sumAt_perm a (hperm.map fun n => (n.asset, n.v))
  have h2 : (ins.map toLive).map (fun n => (n.asset, n.v)) = inValues ins := by
    simp [toLive, inValues, List.map_map]
  rw [h1, h2, Nat.add_comm]
  congr 3

/-! ## Spending a live note -/

/-- An input's commitment opens like a note's: equal commitments, equal
asset and value (CR). -/
theorem input_note_binding (P : NoteHashes F) (hc : NoteCR P) (i : SpendInput F) (n : Note F)
    (h : i.cm P = n.cm P) : i.asset = n.asset ∧ i.v = n.v := by
  obtain ⟨-, h2, h3, -, -⟩ := hc.commit _ _ _ _ _ _ _ _ _ _ h
  exact ⟨h3, hc.ofU64 h2⟩

/-- **No double spend (core).** An input accepted against a root in the
window, whose nullifier is not yet published, opens the leaf at its position
and spends a live note: its position was never spent before. -/
theorem spend_live (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s : St F} (hinv : Inv P s) {root sh : F} {i : SpendInput F}
    (hv : InputValid P L root sh i)
    (hroot : ∃ n ∈ s.rootLens, root = treeRoot (s.leaves.take n))
    (hfresh : i.nf ∉ s.nfs) :
    s.leaves[i.pos.toNat]? = some (i.cm P) ∧ toLive i ∈ s.live ∧ i.pos.toNat ∉ s.spent := by
  obtain ⟨n, hn, rfl⟩ := hroot
  have hleaf : s.leaves[i.pos.toNat]? = some (i.cm P) := by
    rcases htree _ _ _ _ hv.1 with h | h
    · rw [List.getElem?_take] at h
      split at h
      · exact h
      · cases h
    · exact absurd h (hnz _ _ _ _ _ _ _)
  have hlt : i.pos.toNat < s.leaves.length := by
    by_contra hge
    rw [List.getElem?_eq_none (by omega)] at hleaf
    cases hleaf
  have hns : i.pos.toNat ∉ s.spent := by
    intro hsp
    obtain ⟨j, hjp, hjl, hjnf, hjmem⟩ := hinv.spent_nf _ hsp
    rw [hleaf] at hjl
    have hcm : j.cm P = i.cm P := (Option.some.inj hjl).symm
    obtain ⟨-, -, -, -, -, -, hnk⟩ := input_cm_binding P hc j i hcm
    have hpos : j.pos = i.pos := UInt64.toNat_inj.mp hjp
    apply hfresh
    rw [hv.2.1, ← hcm, ← hnk, ← hpos, ← hjnf]
    exact hjmem
  refine ⟨hleaf, ?_, hns⟩
  rcases hinv.covered _ hlt with hl | hs
  · obtain ⟨m, hm, hmp⟩ := List.mem_map.mp hl
    obtain ⟨note, hnl, hna, hnv⟩ := hinv.live_opened m hm
    rw [hmp, hleaf] at hnl
    obtain ⟨ha, hvv⟩ := input_note_binding P hc i note (Option.some.inj hnl)
    have : m = toLive i := by
      cases m; simp only [toLive] at *; subst hmp; simp [← hna, ← hnv, ha, hvv]
    exact this ▸ hm
  · exact absurd hs hns

/-! ## Invariant preservation -/

/-- A published commitment opening to `(asset, value)`. -/
def Opens (P : NoteHashes F) (cm : F) (val : F × Nat) : Prop :=
  ∃ note : Note F, cm = note.cm P ∧ (note.asset, note.v.toNat) = val

/-- Spending live inputs and appending opened outputs, with per-asset
balance `inputs = outputs + burned` and the supply reduced by what is
burned, preserves the invariant. -/
theorem inv_spend_mint (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s : St F} (hinv : Inv P s) (ins : List (SpendInput F)) {root sh : F}
    (hv : ∀ i ∈ ins, InputValid P L root sh i)
    (hroot : ∃ n ∈ s.rootLens, root = treeRoot (s.leaves.take n))
    (hfresh : ∀ i ∈ ins, i.nf ∉ s.nfs)
    (hnd : (ins.map (·.pos.toNat)).Nodup)
    (cms : List F) (vals : List (F × Nat)) (hop : List.Forall₂ (Opens P) cms vals)
    (pools' : F × F →₀ ℕ) (poolDelta : F → ℕ)
    (hpool : ∀ a, (pools'.sum fun k v => if k.1 = a then v else 0) + poolDelta a =
      (s.pools.sum fun k v => if k.1 = a then v else 0))
    (burnF : F → ℕ) (hbal : ∀ a, sumAt a (inValues ins) + poolDelta a = sumAt a vals + burnF a)
    (supply' : F → ℕ) (hsup : ∀ a, supply' a + burnF a = s.supply a) :
    Inv P { leaves := s.leaves ++ cms
            rootLens := s.rootLens ++ [s.leaves.length + cms.length]
            nfs := s.nfs ++ ins.map (·.nf)
            pools := pools'
            supply := supply'
            live := s.live.filter (fun n => n.pos ∉ ins.map (·.pos.toNat)) ++
              mintAt s.leaves.length vals
            spent := s.spent ++ ins.map (·.pos.toNat) } := by
  have hsp : ∀ i ∈ ins, s.leaves[i.pos.toNat]? = some (i.cm P) ∧ toLive i ∈ s.live ∧
      i.pos.toNat ∉ s.spent := fun i hi =>
    spend_live P L treeRoot hc hnz htree hinv (hv i hi) hroot (hfresh i hi)
  have hlen : cms.length = vals.length := hop.length_eq
  have hlt_of : ∀ p, s.leaves[p]? ≠ none → p < s.leaves.length := by
    intro p h; by_contra hge; exact h (List.getElem?_eq_none (by omega))
  constructor
  · -- claims
    intro a
    have hrem := sumAt_remove a s.live hinv.live_nodup ins hnd (fun i hi => (hsp i hi).2.1)
    have hold := hinv.claims a
    have hb := hbal a
    have hs := hsup a
    have hp := hpool a
    simp only [privSum, poolSum, List.map_append, sumAt_append, mintAt_map] at hold hrem ⊢
    omega
  · -- live_nodup
    rw [List.map_append, List.nodup_append]
    refine ⟨(hinv.live_nodup.sublist (List.Sublist.map _ List.filter_sublist)),
      mintAt_pos_nodup _ _, ?_⟩
    intro x hx y hy
    obtain ⟨n, hn, rfl⟩ := List.mem_map.mp hx
    obtain ⟨m, hm, rfl⟩ := List.mem_map.mp hy
    have h1 := hinv.live_lt n (List.mem_filter.mp hn).1
    have h2 := (mintAt_pos_ge hm).1
    omega
  · -- live_opened
    intro n hn
    rcases List.mem_append.mp hn with hn | hn
    · obtain ⟨note, hl, ha, hvv⟩ := hinv.live_opened n (List.mem_filter.mp hn).1
      refine ⟨note, ?_, ha, hvv⟩
      rw [List.getElem?_append_left (hinv.live_lt n (List.mem_filter.mp hn).1)]
      exact hl
    · obtain ⟨i, hi, rfl⟩ := mem_mintAt.mp hn
      have hic : i < cms.length := hlen ▸ hi
      obtain ⟨note, hcm, hval⟩ := (List.forall₂_iff_get.mp hop).2 i hic hi
      simp only [List.get_eq_getElem] at hval
      refine ⟨note, ?_, by rw [← hval], by rw [← hval]⟩
      show (s.leaves ++ cms)[s.leaves.length + i]? = _
      rw [List.getElem?_append_right (by omega), Nat.add_sub_cancel_left,
        List.getElem?_eq_getElem hic]
      simp only [List.get_eq_getElem] at hcm
      rw [hcm]
  · -- covered
    intro p hp
    simp only [List.length_append] at hp
    by_cases hpl : p < s.leaves.length
    · rcases hinv.covered p hpl with hl | hs
      · by_cases hin : p ∈ ins.map (·.pos.toNat)
        · exact Or.inr (List.mem_append_right _ hin)
        · left
          obtain ⟨n, hn, rfl⟩ := List.mem_map.mp hl
          exact List.mem_map.mpr ⟨n, List.mem_append_left _ (List.mem_filter.mpr ⟨hn, by simpa using hin⟩), rfl⟩
      · exact Or.inr (List.mem_append_left _ hs)
    · left
      refine List.mem_map.mpr ⟨⟨s.leaves.length + (p - s.leaves.length),
        (vals[p - s.leaves.length]'(by omega)).1, (vals[p - s.leaves.length]'(by omega)).2⟩,
        List.mem_append_right _ (mem_mintAt.mpr ⟨p - s.leaves.length, by omega, rfl⟩), by simp; omega⟩
  · -- spent_nf
    intro p hp
    rcases List.mem_append.mp hp with hp | hp
    · obtain ⟨i, hip, hil, hinf, himem⟩ := hinv.spent_nf p hp
      refine ⟨i, hip, ?_, hinf, List.mem_append_left _ himem⟩
      rw [List.getElem?_append_left (hlt_of p (by rw [hil]; simp))]
      exact hil
    · obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hp
      have hl := (hsp j hj).1
      refine ⟨j, rfl, ?_, (hv j hj).2.1, List.mem_append_right _ (List.mem_map_of_mem hj)⟩
      rw [List.getElem?_append_left (hlt_of _ (by rw [hl]; simp))]
      exact hl
  · -- live_lt
    intro n hn
    simp only [List.length_append]
    rcases List.mem_append.mp hn with hn | hn
    · have := hinv.live_lt n (List.mem_filter.mp hn).1; omega
    · have := (mintAt_pos_ge hn).2; omega
  · -- roots_le
    intro n hn
    simp only [List.length_append]
    rcases List.mem_append.mp hn with hn | hn
    · have := hinv.roots_le n hn; omega
    · simp at hn; omega
  · simp

/-! ## Each transition preserves the invariant -/

theorem inv_init (P : NoteHashes F) : Inv P (St.init : St F) where
  claims a := by simp [poolSum, privSum, St.init]
  live_nodup := by simp [St.init]
  live_opened := by simp [St.init]
  covered := by simp [St.init]
  spent_nf := by simp [St.init]
  live_lt := by simp [St.init]
  roots_le := by simp [St.init]
  roots_ne := by simp [St.init]

theorem burn_add (supply : F → ℕ) (a : F) (x : ℕ) (h : x ≤ supply a) (b : F) :
    burn supply a x b + (if b = a then x else 0) = supply b := by
  unfold burn
  by_cases hb : b = a
  · subst hb; simp; omega
  · simp [hb]

theorem inv_deposit (P : NoteHashes F) {s : St F} (hinv : Inv P s) (a k : F) (amt : ℕ) :
    Inv P { s with pools := s.pools + Finsupp.single (a, k) amt,
                   supply := Function.update s.supply a (s.supply a + amt) } := by
  refine ⟨?_, hinv.live_nodup, hinv.live_opened, hinv.covered, hinv.spent_nf, hinv.live_lt,
    hinv.roots_le, hinv.roots_ne⟩
  intro b
  have h := hinv.claims b
  simp only [poolSum, privSum] at h ⊢
  rw [poolSum_add, poolSum_single]
  by_cases hb : b = a
  · subst hb; simp; omega
  · have : ¬ a = b := fun e => hb e.symm
    simp [hb, this]; omega

theorem forall₂_outputs (P : NoteHashes F) (outs : List (OutputNote F))
    (h : ∀ o ∈ outs, o.cm = o.note.cm P) :
    List.Forall₂ (Opens P) (outs.map OutputNote.cm) (outValues outs) := by
  induction outs with
  | nil => exact List.Forall₂.nil
  | cons o os ih =>
    exact List.Forall₂.cons ⟨o.note, h o List.mem_cons_self, rfl⟩
      (ih fun o' ho' => h o' (List.mem_cons_of_mem _ ho'))

theorem inv_transfer (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s s' : St F} (hinv : Inv P s) (pub : TransferPublic F) (w : TransferWitness F)
    (hphi : TransferPhi P L pub w)
    (hroot : ∃ n ∈ s.rootLens, pub.root = treeRoot (s.leaves.take n))
    (hfresh : ∀ nf ∈ pub.nfs, nf ∉ s.nfs) (hsup : pub.fee.toNat ≤ s.supply P.tez)
    (hs' : s' = { leaves := s.leaves ++ pub.cms
                  rootLens := s.rootLens ++ [s.leaves.length + pub.cms.length]
                  nfs := s.nfs ++ pub.nfs
                  pools := s.pools
                  supply := burn s.supply P.tez pub.fee.toNat
                  live := s.live.filter (fun n => n.pos ∉ w.inputs.map (·.pos.toNat)) ++
                    mintAt s.leaves.length (outValues w.outputs)
                  spent := s.spent ++ w.inputs.map (·.pos.toNat) }) :
    Inv P s' := by
  have hnfs := hphi.nfs
  have hcms := hphi.cms
  subst hs'
  rw [hnfs]
  have hnd : (w.inputs.map (·.pos.toNat)).Nodup := by
    have := hphi.distinct_positions P L hc
    rw [show w.inputs.map (·.pos.toNat) = (w.inputs.map SpendInput.pos).map UInt64.toNat by
      simp [List.map_map]]
    exact this.map (fun a b h => UInt64.toNat_inj.mp h)
  have hop : List.Forall₂ (Opens P) pub.cms (outValues w.outputs) :=
    hcms ▸ forall₂_outputs P w.outputs hphi.outputs_valid
  have := inv_spend_mint P L treeRoot hc hnz htree hinv w.inputs hphi.inputs_valid hroot
    (fun i hi => hfresh _ (hnfs ▸ List.mem_map_of_mem hi)) hnd pub.cms (outValues w.outputs) hop
    s.pools (fun _ => 0) (fun _ => by simp)
    (fun a => if a = P.tez then pub.fee.toNat else 0) (fun a => by simp [hphi.balance a])
    (burn s.supply P.tez pub.fee.toNat) (burn_add s.supply P.tez _ hsup)
  exact this

theorem changeVals_eq (P : NoteHashes F) (hnz : CommitNonzero P) {cm memo : F} {c : ChangeSlot F}
    (h : c.Valid P cm memo) : changeVals P cm c = c.values := by
  unfold changeVals ChangeSlot.values
  unfold ChangeSlot.Valid at h
  by_cases he : c.enabled
  · simp only [he, ite_true] at h ⊢
    have : cm ≠ P.zero := by rw [h.1]; exact hnz _ _ _ _ _ _ _
    simp [this]
  · simp only [he, Bool.false_eq_true, ite_false] at h ⊢
    simp [h.1]

theorem forall₂_change (P : NoteHashes F) {cm memo : F} {c : ChangeSlot F} (h : c.Valid P cm memo) :
    List.Forall₂ (Opens P) (changeLeaves P cm) (changeVals P cm c) := by
  unfold changeLeaves changeVals
  by_cases hz : cm = P.zero
  · simp [hz]
  · simp only [hz, ite_false]
    unfold ChangeSlot.Valid at h
    unfold ChangeSlot.values
    by_cases he : c.enabled
    · simp only [he, ite_true] at h ⊢
      exact List.Forall₂.cons ⟨c.note, h.1, rfl⟩ List.Forall₂.nil
    · simp only [he, Bool.false_eq_true, ite_false] at h
      exact absurd h.1 hz

theorem inv_unshield (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s s' : St F} (hinv : Inv P s) (pub : UnshieldPublic F) (w : UnshieldWitness F)
    (hphi : UnshieldPhi P L pub w)
    (hroot : ∃ n ∈ s.rootLens, pub.root = treeRoot (s.leaves.take n))
    (hfresh : ∀ nf ∈ pub.nfs, nf ∉ s.nfs)
    (hsup : pub.fee.toNat ≤ s.supply P.tez ∧
        pub.vPub.toNat ≤ burn s.supply P.tez pub.fee.toNat pub.assetPub)
    (hs' : s' = { leaves := s.leaves ++ (changeLeaves P pub.cmC1 ++ changeLeaves P pub.cmC2 ++ [pub.cmFee])
                  rootLens := s.rootLens ++ [s.leaves.length +
                    (changeLeaves P pub.cmC1 ++ changeLeaves P pub.cmC2 ++ [pub.cmFee]).length]
                  nfs := s.nfs ++ pub.nfs
                  pools := s.pools
                  supply := burn (burn s.supply P.tez pub.fee.toNat) pub.assetPub pub.vPub.toNat
                  live := s.live.filter (fun n => n.pos ∉ w.inputs.map (·.pos.toNat)) ++
                    mintAt s.leaves.length (changeVals P pub.cmC1 w.change1 ++
                      changeVals P pub.cmC2 w.change2 ++ [(w.feeNote.asset, w.feeNote.v.toNat)])
                  spent := s.spent ++ w.inputs.map (·.pos.toNat) }) :
    Inv P s' := by
  have hnfs := hphi.nfs
  subst hs'
  rw [hnfs]
  have hnd : (w.inputs.map (·.pos.toNat)).Nodup := by
    have := hphi.distinct_positions P L hc
    rw [show w.inputs.map (·.pos.toNat) = (w.inputs.map SpendInput.pos).map UInt64.toNat by
      simp [List.map_map]]
    exact this.map (fun a b h => UInt64.toNat_inj.mp h)
  have hop : List.Forall₂ (Opens P)
      (changeLeaves P pub.cmC1 ++ changeLeaves P pub.cmC2 ++ [pub.cmFee])
      (changeVals P pub.cmC1 w.change1 ++ changeVals P pub.cmC2 w.change2 ++
        [(w.feeNote.asset, w.feeNote.v.toNat)]) :=
    List.rel_append (List.rel_append (forall₂_change P hphi.change1) (forall₂_change P hphi.change2))
      (List.Forall₂.cons ⟨w.feeNote, hphi.fee_note.1, rfl⟩ List.Forall₂.nil)
  have hvals : changeVals P pub.cmC1 w.change1 ++ changeVals P pub.cmC2 w.change2 ++
      [(w.feeNote.asset, w.feeNote.v.toNat)] = w.outValues := by
    rw [changeVals_eq P hnz hphi.change1, changeVals_eq P hnz hphi.change2]; rfl
  have hb2 := burn_add (burn s.supply P.tez pub.fee.toNat) pub.assetPub _ hsup.2
  have hb1 := burn_add s.supply P.tez _ hsup.1
  exact inv_spend_mint P L treeRoot hc hnz htree hinv w.inputs hphi.inputs_valid hroot
    (fun i hi => hfresh _ (hnfs ▸ List.mem_map_of_mem hi)) hnd _ _ hop
    s.pools (fun _ => 0) (fun _ => by simp)
    (fun a => (if a = pub.assetPub then pub.vPub.toNat else 0) + (if a = P.tez then pub.fee.toNat else 0))
    (fun a => by rw [hvals, hphi.balance a]; omega)
    _ (fun a => by have := hb2 a; have := hb1 a; omega)

theorem poolSum_shieldDebits (P : NoteHashes F) (pub : ShieldPublic F) (a : F) :
    ((shieldDebits P pub).sum fun k v => if k.1 = a then v else 0) =
      (if pub.assetNew = a then pub.v.toNat else 0) +
        (if P.tez = a then pub.fee.toNat + pub.producerFee.toNat else 0) := by
  unfold shieldDebits
  by_cases ht : pub.assetNew = P.tez
  · simp only [ht, ↓reduceIte]
    rw [poolSum_single]
    split <;> omega
  · simp only [ht, ↓reduceIte]
    rw [poolSum_add, poolSum_single, poolSum_single]

theorem inv_shield (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s : St F} (hinv : Inv P s) (pub : ShieldPublic F) (w : ShieldWitness F)
    (hphi : ShieldPhi P L pub w) (hfund : shieldDebits P pub ≤ s.pools)
    (hsup : pub.fee.toNat ≤ s.supply P.tez) :
    Inv P { leaves := s.leaves ++ [pub.cmNew, pub.cmProducer]
            rootLens := s.rootLens ++ [s.leaves.length + 2]
            nfs := s.nfs
            pools := s.pools - shieldDebits P pub
            supply := burn s.supply P.tez pub.fee.toNat
            live := s.live ++ mintAt s.leaves.length
              [(pub.assetNew, pub.v.toNat), (P.tez, pub.producerFee.toNat)]
            spent := s.spent } := by
  obtain ⟨n0, hn0⟩ := List.exists_mem_of_ne_nil _ hinv.roots_ne
  have hop : List.Forall₂ (Opens P) [pub.cmNew, pub.cmProducer]
      [(pub.assetNew, pub.v.toNat), (P.tez, pub.producerFee.toNat)] := by
    obtain ⟨hr1, hr2, hr3⟩ := hphi.recipient
    obtain ⟨hp1, hp2, hp3⟩ := hphi.producer
    exact List.Forall₂.cons ⟨w.recipient, hr1, by rw [hr2, hr3]⟩
      (List.Forall₂.cons ⟨w.producer, hp1, by rw [hp2, hp3]⟩ List.Forall₂.nil)
  have h := inv_spend_mint P L treeRoot hc hnz htree hinv [] (root := treeRoot (s.leaves.take n0))
    (sh := P.zero) (by simp) ⟨n0, hn0, rfl⟩ (by simp) (by simp) _ _ hop
    (s.pools - shieldDebits P pub) (fun a => (shieldDebits P pub).sum fun k v => if k.1 = a then v else 0)
    (fun a => poolSum_sub _ _ hfund a)
    (fun a => if a = P.tez then pub.fee.toNat else 0)
    (fun a => by
      rw [poolSum_shieldDebits]
      simp only [inValues, List.map_nil, sumAt_nil, sumAt_cons, zero_add]
      by_cases h1 : a = P.tez
      · subst h1; simp; omega
      · have : ¬ P.tez = a := fun e => h1 e.symm
        simp [h1, this])
    (burn s.supply P.tez pub.fee.toNat) (burn_add s.supply P.tez _ hsup)
  simpa using h

/-- Every accepted transition preserves the invariant. -/
theorem inv_step (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s s' : St F} (hinv : Inv P s) (h : Step P L treeRoot s s') : Inv P s' := by
  cases h with
  | deposit a k amt => exact inv_deposit P hinv a k amt
  | shield pub w hphi hfund hsup => exact inv_shield P L treeRoot hc hnz htree hinv pub w hphi hfund hsup
  | transfer pub w hphi hroot hfresh hsup =>
    exact inv_transfer P L treeRoot hc hnz htree hinv pub w hphi hroot hfresh hsup rfl
  | unshield pub w hphi hroot hfresh hfee hsup =>
    exact inv_unshield P L treeRoot hc hnz htree hinv pub w hphi hroot hfresh hsup rfl

/-- **Ledger safety over any run.** Every state reachable from the empty
ledger satisfies the invariant. -/
theorem reachable_inv (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s : St F} (h : Reachable P L treeRoot s) : Inv P s := by
  induction h with
  | init => exact inv_init P
  | step _ hs ih => exact inv_step P L treeRoot hc hnz htree ih hs

/-- **No inflation (A4, A5).** In every reachable state, for every asset,
deposit-pool balances plus the value of all unspent notes never exceed the
supply: TzEL can never owe more than entered it. -/
theorem no_inflation (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s : St F} (h : Reachable P L treeRoot s) (a : F) :
    poolSum s a + privSum s a ≤ s.supply a :=
  (reachable_inv P L treeRoot hc hnz htree h).claims a

/-- **No double spend (A3, D2).** In every accepted transfer or unshield
from a reachable state, each input spends a live note at a position never
spent before. -/
theorem no_double_spend (P : NoteHashes F) (L : LmsHashes F) (treeRoot : List F → F)
    (hc : NoteCR P) (hnz : CommitNonzero P) (htree : TreeBinding P treeRoot)
    {s : St F} (h : Reachable P L treeRoot s) {root sh : F} {i : SpendInput F}
    (hv : InputValid P L root sh i)
    (hroot : ∃ n ∈ s.rootLens, root = treeRoot (s.leaves.take n)) (hfresh : i.nf ∉ s.nfs) :
    toLive i ∈ s.live ∧ i.pos.toNat ∉ s.spent :=
  (spend_live P L treeRoot hc hnz htree (reachable_inv P L treeRoot hc hnz htree h) hv hroot hfresh).2

/-! ## The kernel's tree root, and `TreeBinding`

The kernel's commitment tree (`tezosx-tzel-runtime/src/state.rs`) is the
perfect binary tree of depth `DEPTH` over the appended leaves, padded with
`ZERO` (empty subtrees hash to `zero_hashes()`).  `fullRoot` is that root,
computed level by level.  `treeBinding_fullRoot` discharges `TreeBinding`
for it from collision resistance of the node hash alone.  That the kernel's
incremental frontier algorithm computes `fullRoot` is proved in
`Spec/Frontier.lean` (`kernel_root_eq_fullRoot`). -/

section Tree

variable (H : F → F → F)

/-- Node `i` of level `k` (level 0 = leaves `f`). -/
def lvl : Nat → (Nat → F) → Nat → F
  | 0, f, i => f i
  | k + 1, f, i => H (lvl k f (2 * i)) (lvl k f (2 * i + 1))

/-- The sibling of node `x` on its level. -/
def sib (x : Nat) : Nat := if x % 2 = 1 then x - 1 else x + 1

/-- The honest authentication path of leaf `pos`, from level `k`, `d` levels up. -/
def honestPath (f : Nat → F) (pos k : Nat) : Nat → List F
  | 0 => []
  | d + 1 => lvl H k f (sib (pos / 2 ^ k)) :: honestPath f pos (k + 1) d

theorem merkleRoot_honest (f : Nat → F) (pos : Nat) :
    ∀ d k, merkleRoot H (natToBits d (pos / 2 ^ k)) (honestPath H f pos k d) (lvl H k f (pos / 2 ^ k)) =
      lvl H (k + d) f (pos / 2 ^ (k + d)) := by
  intro d
  induction d with
  | zero => intro k; rfl
  | succ d ih =>
    intro k
    have hdiv : pos / 2 ^ k / 2 = pos / 2 ^ (k + 1) := by rw [Nat.div_div_eq_div_mul, ← pow_succ]
    simp only [natToBits, honestPath, merkleRoot_cons]
    have hstep : merkleStep H (pos / 2 ^ k % 2 == 1) (lvl H k f (pos / 2 ^ k))
        (lvl H k f (sib (pos / 2 ^ k))) = lvl H (k + 1) f (pos / 2 ^ (k + 1)) := by
      simp only [merkleStep, sib, lvl, ← hdiv]
      by_cases hp : pos / 2 ^ k % 2 = 1
      · simp only [hp, beq_self_eq_true, ite_true]
        congr 2 <;> omega
      · have : (pos / 2 ^ k % 2 == 1) = false := by simp [hp]
        simp only [this, Bool.false_eq_true, ite_false, hp]
        congr 2 <;> omega
    rw [hdiv, ← hdiv, hstep, hdiv, ih (k + 1)]
    rw [show k + 1 + d = k + (d + 1) by omega]

theorem honestPath_length (f : Nat → F) (pos : Nat) : ∀ d k, (honestPath H f pos k d).length = d := by
  intro d; induction d with
  | zero => intro k; rfl
  | succ d ih => intro k; simp [honestPath, ih]

/-- The kernel's root of a leaf list: depth `tree_depth`, padded with `zero`. -/
def fullRoot (zero : F) (l : List F) : F := lvl H tree_depth (fun p => l.getD p zero) 0

/-- **`TreeBinding` holds for the kernel's tree root**, given collision
resistance of the node hash. -/
theorem treeBinding_fullRoot (P : NoteHashes F) (hM : Inj2 P.merkle) :
    TreeBinding P (fullRoot P.merkle P.zero) := by
  intro l cm sibs pos hv
  have hlt : pos < 2 ^ tree_depth := hv.2.1
  have honest : merkleVerify P.merkle (l.getD pos P.zero) (fullRoot P.merkle P.zero l)
      (honestPath P.merkle (fun p => l.getD p P.zero) pos 0 tree_depth) pos := by
    refine ⟨honestPath_length _ _ _ _ _, hlt, ?_⟩
    have := merkleRoot_honest P.merkle (fun p => l.getD p P.zero) pos tree_depth 0
    rw [pow_zero, Nat.div_one, Nat.zero_add, Nat.div_eq_of_lt hlt] at this
    exact this
  have heq := merkleVerify_unique_leaf P.merkle hM _ _ _ _ _ _ hv honest
  by_cases hp : pos < l.length
  · left; rw [List.getElem?_eq_getElem hp, heq, List.getD_eq_getElem?_getD,
      List.getElem?_eq_getElem hp]; rfl
  · right; rw [heq, List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega)]; rfl

end Tree

/-- **No inflation, with the kernel's tree** (`TreeBinding` discharged). -/
theorem no_inflation_fullRoot (P : NoteHashes F) (L : LmsHashes F)
    (hc : NoteCR P) (hnz : CommitNonzero P)
    {s : St F} (h : Reachable P L (fullRoot P.merkle P.zero) s) (a : F) :
    poolSum s a + privSum s a ≤ s.supply a :=
  no_inflation P L _ hc hnz (treeBinding_fullRoot P hc.merkle) h a

/-- **No double spend, with the kernel's tree.** -/
theorem no_double_spend_fullRoot (P : NoteHashes F) (L : LmsHashes F)
    (hc : NoteCR P) (hnz : CommitNonzero P)
    {s : St F} (h : Reachable P L (fullRoot P.merkle P.zero) s) {root sh : F} {i : SpendInput F}
    (hv : InputValid P L root sh i)
    (hroot : ∃ n ∈ s.rootLens, root = fullRoot P.merkle P.zero (s.leaves.take n))
    (hfresh : i.nf ∉ s.nfs) :
    toLive i ∈ s.live ∧ i.pos.toNat ∉ s.spent :=
  no_double_spend P L _ hc hnz (treeBinding_fullRoot P hc.merkle) h hv hroot hfresh

end Tzel.Spec.Ledger
