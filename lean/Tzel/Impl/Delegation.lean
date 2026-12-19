import Tzel.Impl.Soundness
import Tzel.Spec.Delegation

/-!
# Impl.Delegation — the delegated prover cannot redirect funds (guest)

`Spec.Delegation` instantiated with the concrete guest, in the
hypothesis-free `property ∨ break` form of `Impl.Soundness`: every accepted
guest transaction that spends one of the owner's notes, or draws from one of
the owner's deposit pools, has a public statement the owner intended, or
there is an LMS forgery under the owner's key, or a named hash break.
-/

namespace Tzel.Impl

open Tzel Tzel.Spec Tzel.CR

/-- A break of a sighash hash: a collision of `H_sigh`, or an output equal to
a tag constant. -/
def SighashBreak : Prop := ¬ Inj2 sighashFold ∨ ¬ TagFree notePrims

/-- **C1 (guest transfer).** -/
theorem transfer_no_redirect_or_break (h : TransferHeader) (inputs : List InputNoteWitness)
    (hwf : h.WF) (hiwf : ∀ i ∈ inputs, i.WF) (hv : h.verify inputs = .ok ())
    {Signed : Felt → Prop} {Intended : Statement Felt → Prop}
    (hso : SignsOnly notePrims Signed Intended)
    {i : InputNoteWitness} (hi : i ∈ inputs) (n : Note Felt) (sibs : List Felt)
    (hown : Spec.merkleVerify notePrims.merkle (n.cm notePrims) h.root sibs i.cmPathIdx.toNat) :
    Intended (.transfer (h.pub inputs)) ∨ Forgery lmsPrims n.pubSeed n.authRoot Signed ∨
      NoteBreak ∨ SighashBreak := by
  rcases noteCR_or_break with hc | hb
  · by_cases hS : Inj2 sighashFold
    · by_cases hT : TagFree notePrims
      · have r := Spec.transfer_no_redirect notePrims lmsPrims hc hS hT hso
          (transfer_sound h inputs hwf hiwf hv) (List.mem_map_of_mem hi) n sibs hown
        rcases r with r | r
        · exact Or.inl r
        · exact Or.inr (Or.inl r)
      · exact Or.inr (Or.inr (Or.inr (Or.inr hT)))
    · exact Or.inr (Or.inr (Or.inr (Or.inl hS)))
  · exact Or.inr (Or.inr (Or.inl hb))

/-- **C1 (guest unshield).** -/
theorem unshield_no_redirect_or_break (h : UnshieldHeader) (inputs : List InputNoteWitness)
    (hiwf : ∀ i ∈ inputs, i.WF) (r : Felt × Felt × Felt) (hv : h.verify inputs = .ok r)
    {Signed : Felt → Prop} {Intended : Statement Felt → Prop}
    (hso : SignsOnly notePrims Signed Intended)
    {i : InputNoteWitness} (hi : i ∈ inputs) (n : Note Felt) (sibs : List Felt)
    (hown : Spec.merkleVerify notePrims.merkle (n.cm notePrims) h.root sibs i.cmPathIdx.toNat) :
    Intended (.unshield (h.pub inputs)) ∨ Forgery lmsPrims n.pubSeed n.authRoot Signed ∨
      NoteBreak ∨ SighashBreak := by
  rcases noteCR_or_break with hc | hb
  · by_cases hS : Inj2 sighashFold
    · by_cases hT : TagFree notePrims
      · have r := Spec.unshield_no_redirect notePrims lmsPrims hc hS hT hso
          (unshield_sound h inputs hiwf r hv).2 (List.mem_map_of_mem hi) n sibs hown
        rcases r with r | r
        · exact Or.inl r
        · exact Or.inr (Or.inl r)
      · exact Or.inr (Or.inr (Or.inr (Or.inr hT)))
    · exact Or.inr (Or.inr (Or.inr (Or.inl hS)))
  · exact Or.inr (Or.inr (Or.inl hb))

/-- **C4 (guest shield).** -/
theorem shield_no_redirect_or_break (t : ShieldTx) (hwf : t.WF) (out : List Felt)
    (hv : t.verify = .ok out)
    {Signed : Felt → Prop} {Intended : Statement Felt → Prop}
    (hso : SignsOnly notePrims Signed Intended)
    {dom authRoot pubSeed blind : Felt}
    (hown : t.pubkeyHash = pubkeyHash notePrims dom authRoot pubSeed blind) :
    Intended (.shield t.pub) ∨ Forgery lmsPrims pubSeed authRoot Signed ∨ SighashBreak := by
  by_cases hS : Inj2 sighashFold
  · by_cases hT : TagFree notePrims
    · have r := Spec.shield_no_redirect notePrims lmsPrims hS hT Felt.ofU64_injective hso
        (shield_sound t hwf out hv).2 (pub := t.pub) hown
      rcases r with r | r
      · exact Or.inl r
      · exact Or.inr (Or.inl r)
    · exact Or.inr (Or.inr (Or.inr hT))
  · exact Or.inr (Or.inr (Or.inl hS))

end Tzel.Impl
