import Tzel.Impl.Soundness
import Tzel.Spec.Frontier

/-!
# Impl.Ledger — the ledger theorems for the concrete guest

`Spec.Ledger` runs on circuit statements.  Here the transitions carry guest
inputs that the guest's `verify` accepts (the kernel's proof check, with
leanVM soundness), and the kernel's own checks.  Every guest run is a run of
the spec ledger (`GuestReachable.reachable`, via the soundness theorems), so
no inflation and no double spend hold for the guest, in `property ∨ break`
form: or a note-hash collision, or a commitment equal to zero.
-/

namespace Tzel.Impl.Ledger

open Tzel Tzel.Spec Tzel.Spec.Ledger Tzel.Impl Tzel.CR

/-- The kernel's tree root over guest felts. -/
def guestRoot : List Felt → Felt := fullRoot notePrims.merkle notePrims.zero

/-- Transitions with guest-accepted proofs. -/
inductive GuestStep : St Felt → St Felt → Prop
  | deposit (s : St Felt) (a k : Felt) (amt : ℕ) :
      GuestStep s { s with pools := s.pools + Finsupp.single (a, k) amt,
                           supply := Function.update s.supply a (s.supply a + amt) }
  | shield (s : St Felt) (t : ShieldTx) (out : List Felt) (hwf : t.WF) (hv : t.verify = .ok out)
      (hfund : shieldDebits notePrims t.pub ≤ s.pools)
      (hsup : t.pub.fee.toNat ≤ s.supply notePrims.tez) :
      GuestStep s
        { leaves := s.leaves ++ [t.pub.cmNew, t.pub.cmProducer]
          rootLens := s.rootLens ++ [s.leaves.length + 2]
          nfs := s.nfs
          pools := s.pools - shieldDebits notePrims t.pub
          supply := burn s.supply notePrims.tez t.pub.fee.toNat
          live := s.live ++ mintAt s.leaves.length
            [(t.pub.assetNew, t.pub.v.toNat), (notePrims.tez, t.pub.producerFee.toNat)]
          spent := s.spent }
  | transfer (s : St Felt) (h : TransferHeader) (inputs : List InputNoteWitness)
      (hwf : h.WF) (hiwf : ∀ i ∈ inputs, i.WF) (hv : h.verify inputs = .ok ())
      (hroot : ∃ n ∈ s.rootLens, (h.pub inputs).root = guestRoot (s.leaves.take n))
      (hfresh : ∀ nf ∈ (h.pub inputs).nfs, nf ∉ s.nfs)
      (hsup : (h.pub inputs).fee.toNat ≤ s.supply notePrims.tez) :
      GuestStep s
        { leaves := s.leaves ++ (h.pub inputs).cms
          rootLens := s.rootLens ++ [s.leaves.length + (h.pub inputs).cms.length]
          nfs := s.nfs ++ (h.pub inputs).nfs
          pools := s.pools
          supply := burn s.supply notePrims.tez (h.pub inputs).fee.toNat
          live := s.live.filter (fun n => n.pos ∉ (h.wit inputs).inputs.map (·.pos.toNat)) ++
            mintAt s.leaves.length (outValues (h.wit inputs).outputs)
          spent := s.spent ++ (h.wit inputs).inputs.map (·.pos.toNat) }
  | unshield (s : St Felt) (h : UnshieldHeader) (inputs : List InputNoteWitness)
      (r : Felt × Felt × Felt) (hiwf : ∀ i ∈ inputs, i.WF) (hv : h.verify inputs = .ok r)
      (hroot : ∃ n ∈ s.rootLens, (h.pub inputs).root = guestRoot (s.leaves.take n))
      (hfresh : ∀ nf ∈ (h.pub inputs).nfs, nf ∉ s.nfs)
      (hfee : (h.pub inputs).cmFee ≠ notePrims.zero)
      (hsup : (h.pub inputs).fee.toNat ≤ s.supply notePrims.tez ∧
        (h.pub inputs).vPub.toNat ≤
          burn s.supply notePrims.tez (h.pub inputs).fee.toNat (h.pub inputs).assetPub) :
      GuestStep s
        { leaves := s.leaves ++ (changeLeaves notePrims (h.pub inputs).cmC1 ++
            changeLeaves notePrims (h.pub inputs).cmC2 ++ [(h.pub inputs).cmFee])
          rootLens := s.rootLens ++ [s.leaves.length + (changeLeaves notePrims (h.pub inputs).cmC1 ++
            changeLeaves notePrims (h.pub inputs).cmC2 ++ [(h.pub inputs).cmFee]).length]
          nfs := s.nfs ++ (h.pub inputs).nfs
          pools := s.pools
          supply := burn (burn s.supply notePrims.tez (h.pub inputs).fee.toNat)
            (h.pub inputs).assetPub (h.pub inputs).vPub.toNat
          live := s.live.filter (fun n => n.pos ∉ (h.wit inputs).inputs.map (·.pos.toNat)) ++
            mintAt s.leaves.length (changeVals notePrims (h.pub inputs).cmC1 (h.wit inputs).change1 ++
              changeVals notePrims (h.pub inputs).cmC2 (h.wit inputs).change2 ++
              [((h.wit inputs).feeNote.asset, (h.wit inputs).feeNote.v.toNat)])
          spent := s.spent ++ (h.wit inputs).inputs.map (·.pos.toNat) }

/-- Every guest transition is a spec transition. -/
theorem GuestStep.step {s s' : St Felt} (h : GuestStep s s') : Step notePrims lmsPrims guestRoot s s' := by
  cases h with
  | deposit a k amt => exact Step.deposit s a k amt
  | shield t out hwf hv hfund hsup =>
    exact Step.shield s t.pub t.wit (shield_sound t hwf out hv).2 hfund hsup
  | transfer hd inputs hwf hiwf hv hroot hfresh hsup =>
    exact Step.transfer s (hd.pub inputs) (hd.wit inputs) (transfer_sound hd inputs hwf hiwf hv)
      hroot hfresh hsup
  | unshield hd inputs r hiwf hv hroot hfresh hfee hsup =>
    exact Step.unshield s (hd.pub inputs) (hd.wit inputs) (unshield_sound hd inputs hiwf r hv).2
      hroot hfresh hfee hsup

/-- States reachable by guest transitions. -/
inductive GuestReachable : St Felt → Prop
  | init : GuestReachable St.init
  | step {s s' : St Felt} : GuestReachable s → GuestStep s s' → GuestReachable s'

theorem GuestReachable.reachable {s : St Felt} (h : GuestReachable s) :
    Reachable notePrims lmsPrims guestRoot s := by
  induction h with
  | init => exact Reachable.init
  | step _ hs ih => exact Reachable.step ih hs.step

/-- A commitment equal to the zero leaf: a preimage of zero. -/
def ZeroBreak : Prop := ¬ CommitNonzero notePrims

/-- **No inflation for the guest.** -/
theorem guest_no_inflation {s : St Felt} (h : GuestReachable s) (a : Felt) :
    poolSum s a + privSum s a ≤ s.supply a ∨ NoteBreak ∨ ZeroBreak := by
  rcases noteCR_or_break with hc | hb
  · by_cases hz : CommitNonzero notePrims
    · exact Or.inl (no_inflation_fullRoot notePrims lmsPrims hc hz h.reachable a)
    · exact Or.inr (Or.inr hz)
  · exact Or.inr (Or.inl hb)

/-- **No double spend for the guest.** An input the guest accepts, against a
root in the window, with a fresh nullifier, spends a live never-spent note. -/
theorem guest_no_double_spend {s : St Felt} (h : GuestReachable s) {root sh primary : Felt}
    {i : InputNoteWitness} (hwf : i.WF) {r : Nat × Nat} (hv : i.verify root sh primary = .ok r)
    (hroot : ∃ n ∈ s.rootLens, root = guestRoot (s.leaves.take n)) (hfresh : i.nf ∉ s.nfs) :
    (toLive i.toSpec ∈ s.live ∧ i.cmPathIdx.toNat ∉ s.spent) ∨ NoteBreak ∨ ZeroBreak := by
  rcases noteCR_or_break with hc | hb
  · by_cases hz : CommitNonzero notePrims
    · exact Or.inl (no_double_spend_fullRoot notePrims lmsPrims hc hz h.reachable
        (InputNoteWitness.verify_sound i root sh primary r hwf hv).1 hroot hfresh)
    · exact Or.inr (Or.inr hz)
  · exact Or.inr (Or.inl hb)

end Tzel.Impl.Ledger
