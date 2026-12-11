import Tzel.Impl.Theft
import Tzel.Spec.Redirect

/-!
# Impl.Redirect — C1, C2 and C4 end to end for the concrete guest

`Spec.Redirect.redirect_bound` and `unintended_bound` instantiated with the
guest: the adversary outputs *guest* inputs that the guest's `verify`
accepts, together with the owner's note it spends (and its Merkle path), or
the owner's pool it draws from.  The step from guest acceptance to the
circuit statements is the soundness theorems; the rest is `Spec.Redirect`.
-/

namespace Tzel.Impl.Redirect

open Tzel Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.Theft Tzel.Spec.Redirect Tzel.Impl
  Tzel.Impl.Theft SyncSignatureAlg OracleSpec OracleComp ENNReal

/-- What a guest-level redirect adversary outputs. -/
inductive GuestOwnerClaim where
  | transfer (h : TransferHeader) (inputs : List InputNoteWitness) (i : InputNoteWitness)
      (n : Note Felt) (sibs : List Felt)
  | unshield (h : UnshieldHeader) (inputs : List InputNoteWitness) (r : Felt × Felt × Felt)
      (i : InputNoteWitness) (n : Note Felt) (sibs : List Felt)
  | shield (t : ShieldTx) (out : List Felt) (dom blind : Felt)

/-- The guest accepts the claim, and it spends the owner's note (in the tree at
the spent position) or draws from the owner's pool. -/
def GuestAccepted (pk : PK Felt) : GuestOwnerClaim → Prop
  | .transfer h inputs i n sibs => h.WF ∧ (∀ j ∈ inputs, j.WF) ∧ h.verify inputs = .ok () ∧
      i ∈ inputs ∧ Spec.merkleVerify notePrims.merkle (n.cm notePrims) h.root sibs i.cmPathIdx.toNat ∧
      n.authRoot = pk.root ∧ n.pubSeed = pk.seed
  | .unshield h inputs r i n sibs => (∀ j ∈ inputs, j.WF) ∧ h.verify inputs = .ok r ∧
      i ∈ inputs ∧ Spec.merkleVerify notePrims.merkle (n.cm notePrims) h.root sibs i.cmPathIdx.toNat ∧
      n.authRoot = pk.root ∧ n.pubSeed = pk.seed
  | .shield t out dom blind => t.WF ∧ t.verify = .ok out ∧
      t.pubkeyHash = pubkeyHash notePrims dom pk.root pk.seed blind

/-- The spec view of a guest claim. -/
def GuestOwnerClaim.toOwnerClaim : GuestOwnerClaim → OwnerClaim Felt
  | .transfer h inputs i n sibs => .transfer (h.pub inputs) (h.wit inputs) i.toSpec n sibs
  | .unshield h inputs _ i n sibs => .unshield (h.pub inputs) (h.wit inputs) i.toSpec n sibs
  | .shield t _ dom blind => .shield t.pub t.wit dom blind

theorem accepted_of_guestAccepted (pk : PK Felt) (c : GuestOwnerClaim) (h : GuestAccepted pk c) :
    c.toOwnerClaim.Accepted notePrims lmsPrims pk := by
  cases c with
  | transfer hd inputs i n sibs =>
    obtain ⟨hwf, hiwf, hv, hi, hown, hr, hs⟩ := h
    exact ⟨transfer_sound hd inputs hwf hiwf hv, List.mem_map_of_mem hi, hown, hr, hs⟩
  | unshield hd inputs r i n sibs =>
    obtain ⟨hiwf, hv, hi, hown, hr, hs⟩ := h
    exact ⟨(unshield_sound hd inputs hiwf r hv).2, List.mem_map_of_mem hi, hown, hr, hs⟩
  | shield t out dom blind =>
    obtain ⟨hwf, hv, hown⟩ := h
    exact ⟨(shield_sound t hwf out hv).2, hown⟩

/-- A guest-level redirect adversary. -/
structure GuestRedirectAdversary where
  run : PK Felt → OracleComp (unifSpec + signingSpec Ep (WStmt Felt) (Sig Felt)) GuestOwnerClaim

def GuestRedirectAdversary.toSpec (A : GuestRedirectAdversary) : RedirectAdversary Felt :=
  ⟨fun pk => GuestOwnerClaim.toOwnerClaim <$> A.run pk⟩

/-- Key generation and the guest adversary's run against the statement-signing oracle. -/
def guestRun (alg : SyncSignatureAlg ProbComp Felt (PK Felt) (GXMSS.SecretKey Felt Felt gH gV)
    (Sig Felt) Ep) (A : GuestRedirectAdversary) :
    ProbComp (PK Felt × GuestOwnerClaim × History Ep (WStmt Felt) (Sig Felt)) := do
  let (pk, sk) ← alg.keygen
  let (c, hist) ← runWithSigningKernel (fun ep s => alg.sign sk ep (stmtMsg notePrims s))
    (A.run pk) emptyHistory
  pure (pk, c, hist)

theorem redirectRun_toSpec (alg : SyncSignatureAlg ProbComp Felt (PK Felt)
    (GXMSS.SecretKey Felt Felt gH gV) (Sig Felt) Ep) (A : GuestRedirectAdversary) :
    redirectRun notePrims alg A.toSpec =
      (fun out => (out.1, out.2.1.toOwnerClaim, out.2.2)) <$> guestRun alg A := by
  simp only [redirectRun, guestRun, GuestRedirectAdversary.toSpec, map_bind, map_pure]
  refine bind_congr fun ks => ?_
  rw [runWithSigningKernel, simulateQ_map, StateT.run_map]
  simp only [bind_map_left]
  rfl

open scoped Classical in
/-- The guest redirect experiment. -/
noncomputable def guestRedirectExperiment (alg : SyncSignatureAlg ProbComp Felt (PK Felt)
    (GXMSS.SecretKey Felt Felt gH gV) (Sig Felt) Ep) (A : GuestRedirectAdversary) : ProbComp Bool :=
  (fun out => decide (GuestAccepted out.1 out.2.1 ∧
    ¬ SignedStmt out.2.2 out.2.1.toOwnerClaim.stmt)) <$> guestRun alg A

open scoped Classical in
/-- The guest C1/C4 experiment, for the owner's intent predicate. -/
noncomputable def guestUnintendedExperiment (Intended : Statement Felt → Prop)
    (alg : SyncSignatureAlg ProbComp Felt (PK Felt) (GXMSS.SecretKey Felt Felt gH gV) (Sig Felt) Ep)
    (A : GuestRedirectAdversary) : ProbComp Bool :=
  (fun out => decide (GuestAccepted out.1 out.2.1 ∧ SignedOnlyIntended Intended out.2.2 ∧
    ¬ Intended out.2.1.toOwnerClaim.stmt)) <$> guestRun alg A

/-- **C2 end to end, guest.** Pr[a guest-level prover with the owner's public
key and a statement-signing oracle gets the guest to accept a transaction
spending the owner's note, or drawing from the owner's pool, whose statement
the owner never signed] ≤ the GXMSS strong-unforgeability advantage of the
explicit reduction + Pr[hash break] (`Spec.Redirect.break_hash`). -/
theorem guest_redirect_bound (junk : Felt → Tw → In Felt → Felt) (sg : ProbComp Felt) (K : ℕ)
    (A : GuestRedirectAdversary) :
    𝒟[guestRedirectExperiment (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K) A] {true} ≤
      (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K).strongUnforgeableAdvantage
          ProbCompRuntime.probComp (redirectReduction notePrims A.toSpec) +
        𝒟[breakExperiment notePrims lmsPrims
          (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K) A.toSpec] {true} := by
  classical
  refine le_trans ?_ (redirect_bound notePrims lmsPrims junk sg K lmsPrims_coef_length
    lmsPrims_coef_range A.toSpec)
  unfold guestRedirectExperiment redirectExperiment
  rw [redirectRun_toSpec, Functor.map_map]
  let _ : MeasurableSpace (PK Felt × GuestOwnerClaim × History Ep (WStmt Felt) (Sig Felt)) := ⊤
  rw [evalDist_map _ Measurable.of_discrete, evalDist_map _ Measurable.of_discrete,
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true)]
  apply MeasureTheory.measure_mono
  intro out hout
  simp only [Set.mem_preimage, Set.mem_singleton_iff, decide_eq_true_eq] at hout ⊢
  exact ⟨accepted_of_guestAccepted _ _ hout.1, hout.2⟩

/-- **C1 and C4 end to end, guest.** -/
theorem guest_unintended_bound (junk : Felt → Tw → In Felt → Felt) (sg : ProbComp Felt) (K : ℕ)
    (Intended : Statement Felt → Prop) (A : GuestRedirectAdversary) :
    𝒟[guestUnintendedExperiment Intended
        (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K) A] {true} ≤
      (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K).strongUnforgeableAdvantage
          ProbCompRuntime.probComp (redirectReduction notePrims A.toSpec) +
        𝒟[breakExperiment notePrims lmsPrims
          (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K) A.toSpec] {true} := by
  classical
  refine le_trans ?_ (guest_redirect_bound junk sg K A)
  unfold guestUnintendedExperiment guestRedirectExperiment
  let _ : MeasurableSpace (PK Felt × GuestOwnerClaim × History Ep (WStmt Felt) (Sig Felt)) := ⊤
  rw [evalDist_map _ Measurable.of_discrete, evalDist_map _ Measurable.of_discrete,
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true)]
  apply MeasureTheory.measure_mono
  intro out hout
  simp only [Set.mem_preimage, Set.mem_singleton_iff, decide_eq_true_eq] at hout ⊢
  obtain ⟨ha, hso, hni⟩ := hout
  refine ⟨ha, ?_⟩
  rintro ⟨ep, t, σ, ht, he⟩
  exact hni (he ▸ hso _ _ _ ht)

end Tzel.Impl.Redirect
