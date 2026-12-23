import Tzel.Spec.Delegation

/-!
# Spec.Leakage — what a delegated prover can do (ROADMAP C5)

`Spec.Delegation` and `Spec.Theft` show what a delegated prover *cannot* do:
redirect funds, swap note data, or spend other notes of the address.  This
file states what it *can* do, as facts about what the witness determines.
They are deliberately modest: most are definitional, and they make the
leakage explicit rather than bound it.

**What the witness reveals.**
* `witness_reveals_inputs` — the spent note at each input's position: its
  value, asset, address `(auth_root, pub_seed, nk_tag)` and `rcm`. Under CR it
  is the only opening of that leaf, so these are the note's true contents.
* `witness_reveals_outputs` — the opening of every published output
  commitment (recipient note, change, producer note), with the same
  uniqueness.

**Spent state of the address.**  The witness holds `nk_spend`, and a note's
nullifier is `H_nf(nk_spend, H_nf(cm, pos))`, where `cm` and `pos` are public
(tree leaves).  So the prover can compute the nullifier of every note of the
address and watch the nullifier set:
* `prover_predicts_nullifier` — every valid spend of a note of the address
  publishes `addressNullifier nk_spend cm pos`;
* `nullifier_test_exact` — conversely (CR of `H_nf`), a valid spend publishing
  that value spends exactly the leaf `(cm, pos)` with key `nk_spend`;
* `prover_learns_spent_state` — together: for any list of valid spends (the
  kernel's nullifier set), the address's note at `(cm, pos)` was spent iff its
  predicted nullifier is in the set.

**Withholding is the only liveness power.**  A prover is a function of the
witness and its randomness (`Prover`, `prover_output_determined`, which is
definitional).  It may output nothing.  What it outputs, if accepted, is
constrained by C1: `owner_nullifier_consumed_only_by_intended` shows that the
only accepted transfer or unshield that publishes the nullifier of an owner's
note is one the owner intended, or there is a forgery under the owner's key
(or a hash break, the CR hypotheses).  So the prover cannot make the owner's
note unspendable by spending it elsewhere; it can only not submit, or submit
an intended statement when it chooses.

Not covered: timing and ordering (when an intended statement lands), fees the
owner intended to pay anyway, and anything about what an observer *without*
the witness learns (ROADMAP E5).  The nullifier set as kernel state is
modelled in `Spec/Ledger.lean`; here it is a list of valid spends.
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type} (P : NoteHashes F) (L : LmsHashes F)

/-! ## The witness reveals the notes it spends and creates -/

/-- The note an input opens: its contents and the address, with
`nk_tag = H_nktg(nk_spend)`. -/
def SpendInput.note (i : SpendInput F) : Note F :=
  ⟨i.d_j, i.v, i.asset, i.rseed, i.authRoot, i.pubSeed, P.nkTag i.nkSpend⟩

theorem SpendInput.note_cm (i : SpendInput F) : (i.note P).cm P = i.cm P := rfl

/-- (CR) A commitment opens to one note: same contents, same `rcm`, same address. -/
theorem note_cm_binding (hc : NoteCR P) (n m : Note F) (h : n.cm P = m.cm P) :
    n.d_j = m.d_j ∧ n.v = m.v ∧ n.asset = m.asset ∧ P.rcm n.rseed = P.rcm m.rseed ∧
      n.authRoot = m.authRoot ∧ n.pubSeed = m.pubSeed ∧ n.nkTag = m.nkTag := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := hc.commit _ _ _ _ _ _ _ _ _ _ h
  obtain ⟨o1, o2, o3⟩ := hc.owner _ _ _ _ _ _ h5
  exact ⟨h1, hc.ofU64 h2, h3, h4, o1, o2, o3⟩

/-- **The witness reveals each spent note.**  A valid input opens the leaf at
its position to `i.note`; under CR every note `n` stored at that leaf has the
same value, asset, `rcm` and address.  A delegated prover therefore learns
exactly what was spent. -/
theorem witness_reveals_inputs (hc : NoteCR P) {root sighash : F} {i : SpendInput F}
    (hi : InputValid P L root sighash i) (n : Note F) (sibs : List F)
    (hn : merkleVerify P.merkle (n.cm P) root sibs i.pos.toNat) :
    n.d_j = i.d_j ∧ n.v = i.v ∧ n.asset = i.asset ∧ P.rcm n.rseed = P.rcm i.rseed ∧
      n.authRoot = i.authRoot ∧ n.pubSeed = i.pubSeed ∧ n.nkTag = P.nkTag i.nkSpend :=
  note_cm_binding P hc n (i.note P)
    (merkleVerify_unique_leaf P.merkle hc.merkle _ _ root _ _ _ hn hi.1)

/-- **The witness reveals each output.**  In an accepted transfer, slot `k`'s
published commitment is the commitment of the witness note `o.note`, and
under CR every opening of it has the same value, asset, `rcm` and address. -/
theorem witness_reveals_outputs [DecidableEq F] (hc : NoteCR P) {pub : TransferPublic F}
    {w : TransferWitness F} (hphi : TransferPhi P L pub w) (k : Nat) (o : OutputNote F)
    (hk : w.outputs[k]? = some o) :
    pub.cms[k]? = some (o.note.cm P) ∧
      ∀ n : Note F, n.cm P = o.note.cm P →
        n.d_j = o.note.d_j ∧ n.v = o.note.v ∧ n.asset = o.note.asset ∧
          P.rcm n.rseed = P.rcm o.note.rseed ∧ n.authRoot = o.note.authRoot ∧
          n.pubSeed = o.note.pubSeed ∧ n.nkTag = o.note.nkTag := by
  refine ⟨?_, fun n hn => note_cm_binding P hc n o.note hn⟩
  rw [hphi.cms, List.getElem?_map, hk, Option.map_some,
    hphi.outputs_valid o (List.mem_of_getElem? hk)]

/-! ## The witness determines the address's spent state -/

/-- The nullifier the prover predicts for the leaf `(cm, pos)` from a
witness's `nk_spend`: a function of the witness and public data. -/
def addressNullifier (nk cm : F) (pos : UInt64) : F := P.nullifier nk cm pos

/-- **The prover predicts the address's nullifiers.**  Let `nk` be the
`nk_spend` in a witness, and `n` any note of the same address
(`n.nkTag = H_nktg(nk)`).  Every valid spend `j` of that note, in any later
transaction, against any root and for any sighash, publishes
`addressNullifier nk (cm n) j.pos`. -/
theorem prover_predicts_nullifier (hc : NoteCR P) (nk : F) (n : Note F)
    (hown : n.nkTag = P.nkTag nk) {root sighash : F} {j : SpendInput F}
    (hj : InputValid P L root sighash j) (hjn : j.cm P = n.cm P) :
    j.nf = addressNullifier P nk (n.cm P) j.pos := by
  have hk := (note_cm_binding P hc (j.note P) n hjn).2.2.2.2.2.2
  have hnk : j.nkSpend = nk := hc.nkTag (hk.trans hown)
  rw [hj.2.1, hjn, hnk]; rfl

/-- **The prediction has no false positives** (CR of `H_nf`): a valid spend
publishing `addressNullifier nk cm pos` spends the leaf `cm` at `pos` with
key `nk`. -/
theorem nullifier_test_exact (hnf : Inj2 P.nf) (hU : Function.Injective P.ofU64)
    {root sighash nk cm : F} {pos : UInt64} {j : SpendInput F}
    (hj : InputValid P L root sighash j) (h : j.nf = addressNullifier P nk cm pos) :
    j.nkSpend = nk ∧ j.cm P = cm ∧ j.pos = pos := by
  rw [hj.2.1] at h
  obtain ⟨h1, h2⟩ := hnf _ _ _ _ h
  obtain ⟨h3, h4⟩ := hnf _ _ _ _ h2
  exact ⟨h1, h3, hU h4⟩

/-- **The prover learns the address's spent state.**  Model the kernel's
nullifier set as the nullifiers of a list `spent` of valid spends.  For a note
`n` of the witness's address at position `pos`, the predicted nullifier is
in the set iff some spend in the list spent that leaf. -/
theorem prover_learns_spent_state (hc : NoteCR P) (hnf : Inj2 P.nf) (nk : F) (n : Note F)
    (hown : n.nkTag = P.nkTag nk) (pos : UInt64) (spent : List (F × F × SpendInput F))
    (hvalid : ∀ e ∈ spent, InputValid P L e.1 e.2.1 e.2.2) :
    addressNullifier P nk (n.cm P) pos ∈ spent.map (fun e => e.2.2.nf) ↔
      ∃ e ∈ spent, e.2.2.cm P = n.cm P ∧ e.2.2.pos = pos := by
  constructor
  · intro hm
    obtain ⟨e, he, hnfe⟩ := List.mem_map.mp hm
    obtain ⟨-, h2, h3⟩ := nullifier_test_exact P L hnf hc.ofU64 (hvalid e he) hnfe
    exact ⟨e, he, h2, h3⟩
  · rintro ⟨e, he, h1, h2⟩
    refine List.mem_map.mpr ⟨e, he, ?_⟩
    rw [prover_predicts_nullifier P L hc nk n hown (hvalid e he) h1, h2]

/-! ## Withholding is the only liveness power -/

/-- A delegated prover: from the owner's witness `W` and its own randomness `R`
it outputs a transaction, or withholds (`none`). -/
abbrev Prover (W R O : Type) := W → R → Option O

omit P L in
/-- The prover's output is a function of the witness and its randomness
(definitional: a prover is such a function). -/
theorem prover_output_determined {W R O : Type} (p : Prover W R O) {w w' : W} {r r' : R}
    (hw : w = w') (hr : r = r') : p w r = p w' r' := by
  subst hw; subst hr; rfl

/-- (CR) A valid input whose nullifier is that of the leaf `(cm n, pos)` under
some key signs under the key of `n`. -/
theorem spend_key_of_nullifier (hc : NoteCR P) (hnf : Inj2 P.nf) {root sighash nk : F}
    {pos : UInt64} {i : SpendInput F} (hi : InputValid P L root sighash i) (n : Note F)
    (h : i.nf = addressNullifier P nk (n.cm P) pos) :
    i.authRoot = n.authRoot ∧ i.pubSeed = n.pubSeed := by
  obtain ⟨-, hcm, -⟩ := nullifier_test_exact P L hnf hc.ofU64 hi h
  obtain ⟨-, -, -, -, h5, h6, -⟩ := note_cm_binding P hc (i.note P) n hcm
  exact ⟨h5, h6⟩

variable [DecidableEq F]

/-- **Only an intended transfer consumes an owner's note.**  If an accepted
transfer publishes the nullifier of the owner's note `n` at `pos` (under any
key `nk`), then the transfer is one the owner intended, or there is an LMS
forgery under the owner's key.  So the prover cannot make the owner's note
unspendable (by spending it in a statement the owner did not sign). -/
theorem owner_nullifier_consumed_only_by_intended (hc : NoteCR P) (hnf : Inj2 P.nf)
    (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : TransferPublic F} {w : TransferWitness F} (hphi : TransferPhi P L pub w)
    (n : Note F) (nk : F) (pos : UInt64) (hmem : addressNullifier P nk (n.cm P) pos ∈ pub.nfs) :
    Intended (.transfer pub) ∨ Forgery L n.pubSeed n.authRoot Signed := by
  rw [hphi.nfs] at hmem
  obtain ⟨i, hi, hinf⟩ := List.mem_map.mp hmem
  have hv := hphi.inputs_valid i hi
  obtain ⟨hr, hs⟩ := spend_key_of_nullifier P L hc hnf hv n hinf
  have hwf : (Statement.transfer pub).WF := by
    simp only [Statement.WF, hphi.cms, hphi.memos, List.length_map, hphi.outputs_len, and_self]
  have hsig := hv.2.2
  rw [hr, hs] at hsig
  exact intended_or_forgery P L hS hT hc.ofU64 hso (.transfer pub) hwf hsig

/-- **Only an intended unshield consumes an owner's note.** -/
theorem owner_nullifier_consumed_only_by_intended_unshield (hc : NoteCR P) (hnf : Inj2 P.nf)
    (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : UnshieldPublic F} {w : UnshieldWitness F} (hphi : UnshieldPhi P L pub w)
    (n : Note F) (nk : F) (pos : UInt64) (hmem : addressNullifier P nk (n.cm P) pos ∈ pub.nfs) :
    Intended (.unshield pub) ∨ Forgery L n.pubSeed n.authRoot Signed := by
  rw [hphi.nfs] at hmem
  obtain ⟨i, hi, hinf⟩ := List.mem_map.mp hmem
  have hv := hphi.inputs_valid i hi
  obtain ⟨hr, hs⟩ := spend_key_of_nullifier P L hc hnf hv n hinf
  have hsig := hv.2.2
  rw [hr, hs] at hsig
  exact intended_or_forgery P L hS hT hc.ofU64 hso (.unshield pub) trivial hsig

/-- **A prover's only choices are to withhold or to submit an intended
statement.**  For any prover `p`, witness and randomness: it withholds, or
every accepted transfer it outputs that publishes the nullifier of an owner's
note is intended (or there is a forgery). -/
theorem prover_withholds_or_intended (hc : NoteCR P) (hnf : Inj2 P.nf)
    (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {W R : Type} (p : Prover W R (TransferPublic F × TransferWitness F)) (wit : W) (r : R)
    (n : Note F) (nk : F) (pos : UInt64) :
    p wit r = none ∨
      ∀ pub w, p wit r = some (pub, w) → TransferPhi P L pub w →
        addressNullifier P nk (n.cm P) pos ∈ pub.nfs →
        Intended (.transfer pub) ∨ Forgery L n.pubSeed n.authRoot Signed := by
  cases p wit r with
  | none => exact Or.inl rfl
  | some _ => exact Or.inr fun pub w _ hphi hmem =>
      owner_nullifier_consumed_only_by_intended P L hc hnf hS hT hso hphi n nk pos hmem

end Tzel.Spec
