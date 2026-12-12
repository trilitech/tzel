import Tzel.Spec.Separation

/-!
# Spec.Delegation — a delegated prover cannot redirect funds

ROADMAP.md properties C1–C4.  A delegated prover holds the full witness of
the transactions it proves, including the owner's LMS signatures.  We show
that this does not let it move the owner's funds anywhere the owner did not
intend.

The owner's behaviour is described by two predicates:

* `Signed m`: the owner has signed message `m` under the address key
  `(auth_root, pub_seed)`;
* `Intended s`: the owner wants statement `s` executed.

The wallet discipline `SignsOnly` says the owner signs nothing but sighashes
of intended statements.  Then every accepted transaction that spends one of
the owner's notes (or draws from one of the owner's deposit pools) has a
public statement the owner intended — the whole statement: root, nullifiers,
fee, output commitments, memo hashes, and for unshield the amount, asset and
recipient — or the prover produced an LMS signature on a message the owner
never signed (`Forgery`).

`Forgery` is the event the EU-CMA security of LMS (ROADMAP B4, not yet
formalised) makes negligible, provided the owner never signs twice with one
LM-OTS index.  This file is the deterministic half of the argument; it uses
only collision resistance (`NoteCR`, `Inj2 P.sigh`, `TagFree`).
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type} (P : NoteHashes F) (L : LmsHashes F)

/-- A public statement of any of the three circuits. -/
inductive Statement (F : Type) where
  | transfer (p : TransferPublic F)
  | unshield (u : UnshieldPublic F)
  | shield (s : ShieldPublic F)

/-- The message an owner signs to authorize a statement. -/
def Statement.sighash : Statement F → F
  | .transfer p => transferSighash P p
  | .unshield u => unshieldSighash P u
  | .shield s => shieldSighash P s

/-- Well-formedness the circuits enforce on their own statements (a transfer
always publishes four output slots). -/
def Statement.WF : Statement F → Prop
  | .transfer p => p.cms.length = 4 ∧ p.memos.length = 4
  | .unshield _ => True
  | .shield _ => True

/-- (CR) A sighash determines the statement, across all three circuits. -/
theorem statement_binding (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    (s t : Statement F) (hs : s.WF) (ht : t.WF) (h : s.sighash P = t.sighash P) : s = t := by
  cases s with
  | transfer p =>
    cases t with
    | transfer q => exact congrArg _ (transfer_sighash_binding P hS hT hU p q hs ht h)
    | unshield u => exact absurd h (transfer_ne_unshield P hS hT hU p u)
    | shield x => exact absurd h (transfer_ne_shield P hS hT hU p x)
  | unshield u =>
    cases t with
    | transfer q => exact absurd h.symm (transfer_ne_unshield P hS hT hU q u)
    | unshield v => exact congrArg _ (unshield_sighash_binding P hS hT hU u v h)
    | shield x => exact absurd h (unshield_ne_shield P hS hT hU u x)
  | shield x =>
    cases t with
    | transfer q => exact absurd h.symm (transfer_ne_shield P hS hT hU q x)
    | unshield v => exact absurd h.symm (unshield_ne_shield P hS hT hU v x)
    | shield y => exact congrArg _ (shield_sighash_binding P hS hU x y h)

/-- The owner signs only sighashes of statements it intends. -/
def SignsOnly (Signed : F → Prop) (Intended : Statement F → Prop) : Prop :=
  ∀ m, Signed m → ∃ s : Statement F, Intended s ∧ s.WF ∧ m = s.sighash P

/-- An LMS signature, accepted by the TzEL verifier under the address key
`(pubSeed, authRoot)`, on a message the owner never signed. -/
def Forgery (pubSeed authRoot : F) (Signed : F → Prop) : Prop :=
  ∃ q msg sig sibs, ¬ Signed msg ∧ tzelLmsVerify L pubSeed q msg sig sibs authRoot

/-- An accepted signature over statement `s` under the owner's key means the
owner intended `s`, or it is a forgery. -/
theorem intended_or_forgery (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pubSeed authRoot : F} (s : Statement F) (hs : s.WF) {q : Nat} {sig sibs : List F}
    (hv : tzelLmsVerify L pubSeed q (s.sighash P) sig sibs authRoot) :
    Intended s ∨ Forgery L pubSeed authRoot Signed := by
  by_cases hsg : Signed (s.sighash P)
  · obtain ⟨t, ht, htw, heq⟩ := hso _ hsg
    rw [statement_binding P hS hT hU s t hs htw heq]
    exact Or.inl ht
  · exact Or.inr ⟨q, _, sig, sibs, hsg, hv⟩

/-- (CR) A valid spend of the leaf at `pos` signs under the key of the note
stored there. -/
theorem spend_key_of_leaf (hc : NoteCR P) {root sighash : F} {i : SpendInput F}
    (hi : InputValid P L root sighash i) (n : Note F) (sibs : List F)
    (hown : merkleVerify P.merkle (n.cm P) root sibs i.pos.toNat) :
    i.authRoot = n.authRoot ∧ i.pubSeed = n.pubSeed := by
  have hcm : i.cm P = n.cm P :=
    merkleVerify_unique_leaf P.merkle hc.merkle _ _ root _ _ _ hi.1 hown
  obtain ⟨-, -, -, -, h5⟩ := hc.commit _ _ _ _ _ _ _ _ _ _ hcm
  obtain ⟨o1, o2, -⟩ := hc.owner _ _ _ _ _ _ h5
  exact ⟨o1, o2⟩

variable [DecidableEq F]

/-- **C1 for transfer.** An accepted transfer that spends one of the owner's
notes (any input, at any position whose leaf is the owner's note `n`) has a
public statement the owner intended, or the prover forged an LMS signature
under the owner's address key. -/
theorem transfer_no_redirect (hc : NoteCR P) (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : TransferPublic F} {w : TransferWitness F} (hphi : TransferPhi P L pub w)
    {i : SpendInput F} (hi : i ∈ w.inputs) (n : Note F) (sibs : List F)
    (hown : merkleVerify P.merkle (n.cm P) pub.root sibs i.pos.toNat) :
    Intended (.transfer pub) ∨ Forgery L n.pubSeed n.authRoot Signed := by
  have hv := hphi.inputs_valid i hi
  obtain ⟨hr, hs⟩ := spend_key_of_leaf P L hc hv n sibs hown
  have hwf : (Statement.transfer pub).WF := by
    simp only [Statement.WF, hphi.cms, hphi.memos, List.length_map, hphi.outputs_len, and_self]
  have hsig := hv.2.2
  rw [hr, hs] at hsig
  exact intended_or_forgery P L hS hT hc.ofU64 hso (.transfer pub) hwf hsig

/-- **C1 for unshield.** Same, for the amount, asset and L1 recipient of the
withdrawal as well as the change and producer outputs. -/
theorem unshield_no_redirect (hc : NoteCR P) (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : UnshieldPublic F} {w : UnshieldWitness F} (hphi : UnshieldPhi P L pub w)
    {i : SpendInput F} (hi : i ∈ w.inputs) (n : Note F) (sibs : List F)
    (hown : merkleVerify P.merkle (n.cm P) pub.root sibs i.pos.toNat) :
    Intended (.unshield pub) ∨ Forgery L n.pubSeed n.authRoot Signed := by
  have hv := hphi.inputs_valid i hi
  obtain ⟨hr, hs⟩ := spend_key_of_leaf P L hc hv n sibs hown
  have hsig := hv.2.2
  rw [hr, hs] at hsig
  exact intended_or_forgery P L hS hT hc.ofU64 hso (.unshield pub) trivial hsig

omit [DecidableEq F] in
/-- **C4: shield.** An accepted shield drawing from the owner's deposit pool
(pool key `pubkeyHash dom authRoot pubSeed blind`) has a request the owner
intended, or the prover forged a signature under the pool's auth tree. -/
theorem shield_no_redirect (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : ShieldPublic F} {w : ShieldWitness F} (hphi : ShieldPhi P L pub w)
    {dom authRoot pubSeed blind : F} (hown : pub.pubkeyHash = pubkeyHash P dom authRoot pubSeed blind) :
    Intended (.shield pub) ∨ Forgery L pubSeed authRoot Signed := by
  have hk := hphi.pubkey.symm.trans hown
  simp only [pubkeyHash, NoteHashes.taggedFold] at hk
  obtain ⟨-, hv⟩ := fold_binding P hS _ _ _ _ (by simp) hk
  simp only [List.cons.injEq] at hv
  obtain ⟨-, hr, hs, -⟩ := hv
  have hsig := hphi.auth
  rw [hr, hs] at hsig
  exact intended_or_forgery P L hS hT hU hso (.shield pub) trivial hsig

/-! ## C3: posted note data is the owner's

The kernel accepts a transaction's posted note data (detection and memo
ciphertexts, tag, sender-recovery ciphertext) only if each output's data
hashes to the `memo_ct_hash` in the proved statement
(`tezosx-tzel-runtime` `decode_notes`, `tzel_core::memo_ct_hash`).  With C1,
the statement is one the owner intended, so the posted data is what the
owner encrypted, or `memo_ct_hash` has a collision. -/

section Notes

variable {B : Type}

/-- **C3 for transfer.** `encOf p` is the note data the owner encrypted for
an intended transfer `p` (so `(encOf p).map H = p.memos`); `posted` is what
the kernel accepted (`posted.map H = pub.memos`). -/
theorem transfer_notes_intended (hc : NoteCR P) (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : TransferPublic F} {w : TransferWitness F} (hphi : TransferPhi P L pub w)
    {i : SpendInput F} (hi : i ∈ w.inputs) (n : Note F) (sibs : List F)
    (hown : merkleVerify P.merkle (n.cm P) pub.root sibs i.pos.toNat)
    (H : B → F) (encOf : TransferPublic F → List B)
    (hIntent : ∀ p, Intended (.transfer p) → (encOf p).map H = p.memos)
    (posted : List B) (hK : posted.map H = pub.memos) :
    posted = encOf pub ∨ Forgery L n.pubSeed n.authRoot Signed ∨ ¬ Function.Injective H := by
  rcases transfer_no_redirect P L hc hS hT hso hphi hi n sibs hown with h | h
  · by_cases hH : Function.Injective H
    · exact Or.inl ((List.map_injective_iff.mpr hH) (hK.trans (hIntent pub h).symm))
    · exact Or.inr (Or.inr hH)
  · exact Or.inr (Or.inl h)

omit [DecidableEq F] in
/-- **C3 for shield.** -/
theorem shield_notes_intended (hS : Inj2 P.sigh) (hT : TagFree P) (hU : Function.Injective P.ofU64)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : ShieldPublic F} {w : ShieldWitness F} (hphi : ShieldPhi P L pub w)
    {dom authRoot pubSeed blind : F} (hown : pub.pubkeyHash = pubkeyHash P dom authRoot pubSeed blind)
    (H : B → F) (encOf : ShieldPublic F → List B)
    (hIntent : ∀ p, Intended (.shield p) → (encOf p).map H = [p.memo, p.producerMemo])
    (posted : List B) (hK : posted.map H = [pub.memo, pub.producerMemo]) :
    posted = encOf pub ∨ Forgery L pubSeed authRoot Signed ∨ ¬ Function.Injective H := by
  rcases shield_no_redirect P L hS hT hU hso hphi hown with h | h
  · by_cases hH : Function.Injective H
    · exact Or.inl ((List.map_injective_iff.mpr hH) (hK.trans (hIntent pub h).symm))
    · exact Or.inr (Or.inr hH)
  · exact Or.inr (Or.inl h)

/-- **C1/C3 for unshield: the payout and the posted notes.** The kernel
pays `v_pub` of `asset_pub` (both in the statement) to the recipient string
`r` it parsed, after checking `pub.recipient = Hr r` (`hash(recipient)` in
`apply.rs`); it accepts posted note data with `posted.map H = memosOf pub`
(`memosOf` lists the hashes of the notes present: change slots with a
non-zero commitment, then the fee note).  If the owner's intended unshields
carry the recipient `recipOf u` and the note data `encOf u`, then the payout
goes to the intended recipient and the posted notes are the intended ones,
or there is a forgery, or a collision of `Hr` or `H`. -/
theorem unshield_payout_intended (hc : NoteCR P) (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : UnshieldPublic F} {w : UnshieldWitness F} (hphi : UnshieldPhi P L pub w)
    {i : SpendInput F} (hi : i ∈ w.inputs) (n : Note F) (sibs : List F)
    (hown : merkleVerify P.merkle (n.cm P) pub.root sibs i.pos.toNat)
    {R : Type} (Hr : R → F) (recipOf : UnshieldPublic F → R)
    (H : B → F) (memosOf : UnshieldPublic F → List F) (encOf : UnshieldPublic F → List B)
    (hIntent : ∀ u, Intended (.unshield u) →
      u.recipient = Hr (recipOf u) ∧ (encOf u).map H = memosOf u)
    (r : R) (hr : pub.recipient = Hr r) (posted : List B) (hK : posted.map H = memosOf pub) :
    (r = recipOf pub ∧ posted = encOf pub) ∨ Forgery L n.pubSeed n.authRoot Signed ∨
      ¬ Function.Injective Hr ∨ ¬ Function.Injective H := by
  rcases unshield_no_redirect P L hc hS hT hso hphi hi n sibs hown with h | h
  · obtain ⟨h1, h2⟩ := hIntent pub h
    by_cases hR : Function.Injective Hr
    · by_cases hH : Function.Injective H
      · exact Or.inl ⟨hR (hr.symm.trans h1), (List.map_injective_iff.mpr hH) (hK.trans h2.symm)⟩
      · exact Or.inr (Or.inr (Or.inr hH))
    · exact Or.inr (Or.inr (Or.inl hR))
  · exact Or.inr (Or.inl h)

/-- The notes an unshield posts, as the kernel expects them
(`tezosx-tzel-runtime` `apply.rs` `expected_notes`): `(cm, memo_ct_hash)` of
each change slot whose commitment is non-zero, then the producer-fee note. -/
def unshieldExpectedNotes (pub : UnshieldPublic F) : List (F × F) :=
  (if pub.cmC1 = P.zero then [] else [(pub.cmC1, pub.memoC1)]) ++
  (if pub.cmC2 = P.zero then [] else [(pub.cmC2, pub.memoC2)]) ++ [(pub.cmFee, pub.memoFee)]

/-- **C3 for unshield.** The kernel's `decode_notes` accepts posted note data
`posted` only if, note by note, its commitment and its `memo_ct_hash` match
`unshieldExpectedNotes pub` (`hK`, which implies the memo-hash half used
here). If the owner encrypted `encOf u` for each intended unshield `u`, the
accepted data is the owner's, or there is a forgery under the owner's key, or a
`memo_ct_hash` collision. -/
theorem unshield_notes_intended (hc : NoteCR P) (hS : Inj2 P.sigh) (hT : TagFree P)
    {Signed : F → Prop} {Intended : Statement F → Prop} (hso : SignsOnly P Signed Intended)
    {pub : UnshieldPublic F} {w : UnshieldWitness F} (hphi : UnshieldPhi P L pub w)
    {i : SpendInput F} (hi : i ∈ w.inputs) (n : Note F) (sibs : List F)
    (hown : merkleVerify P.merkle (n.cm P) pub.root sibs i.pos.toNat)
    (H : B → F) (cmOf : B → F) (encOf : UnshieldPublic F → List B)
    (hIntent : ∀ u, Intended (.unshield u) → (encOf u).map H = (unshieldExpectedNotes P u).map Prod.snd)
    (posted : List B) (hK : posted.map (fun b => (cmOf b, H b)) = unshieldExpectedNotes P pub) :
    posted = encOf pub ∨ Forgery L n.pubSeed n.authRoot Signed ∨ ¬ Function.Injective H := by
  have hK' : posted.map H = (unshieldExpectedNotes P pub).map Prod.snd := by
    rw [← hK, List.map_map]; rfl
  rcases unshield_no_redirect P L hc hS hT hso hphi hi n sibs hown with h | h
  · by_cases hH : Function.Injective H
    · exact Or.inl ((List.map_injective_iff.mpr hH) (hK'.trans (hIntent pub h).symm))
    · exact Or.inr (Or.inr hH)
  · exact Or.inr (Or.inl h)

end Notes

end Tzel.Spec
