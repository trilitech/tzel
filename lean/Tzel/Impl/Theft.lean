import Tzel.Impl.Soundness
import Tzel.Spec.Theft

/-!
# Impl.Theft — the theft bound for the concrete guest

`Spec.Theft.claim_theft_bound` instantiated with the guest: felts are
`[u64; 4]`, the LMS hashes are the guest's (`lmsPrims`), and the adversary
outputs *guest* inputs — a `TransferHeader` with its input witnesses, an
`UnshieldHeader` with its inputs and committed result, or a `ShieldTx` — that
the guest's `verify` accepts.  The probability that such an adversary spends
under the owner's key on a never-signed sighash is at most the GXMSS
strong-unforgeability advantage of an explicit reduction.

The step from guest acceptance to the circuit statements is the soundness
theorems (`transfer_sound`, `unshield_sound`, `shield_sound`); the rest is
`Spec.Theft`.
-/

namespace Tzel.Impl.Theft

open Tzel Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.Theft Tzel.Impl SyncSignatureAlg OracleSpec
  OracleComp ENNReal

/-- `Felt` is finite: four `UInt64` words. -/
noncomputable instance : Fintype Felt :=
  Fintype.ofEquiv (UInt64 × UInt64 × UInt64 × UInt64)
    ⟨fun p => ⟨p.1, p.2.1, p.2.2.1, p.2.2.2⟩, fun f => (f.w0, f.w1, f.w2, f.w3),
      fun _ => rfl, fun _ => rfl⟩

/-- Uniform sampling of felts. -/
noncomputable instance : SampleableType Felt := SampleableType.ofFintype Felt

/-- What a guest-level adversary outputs. -/
inductive GuestClaim where
  | transfer (h : TransferHeader) (inputs : List InputNoteWitness) (i : InputNoteWitness)
  | unshield (h : UnshieldHeader) (inputs : List InputNoteWitness) (r : Felt × Felt × Felt)
      (i : InputNoteWitness)
  | shield (t : ShieldTx) (out : List Felt)

/-- The guest accepts the claim, it is authorized by the owner's key, and its
sighash was never signed. -/
def GuestTheft (pk : PK Felt) (hist : History Ep Felt (Sig Felt)) : GuestClaim → Prop
  | .transfer h inputs i => h.WF ∧ (∀ j ∈ inputs, j.WF) ∧ h.verify inputs = .ok () ∧ i ∈ inputs ∧
      i.authRoot = pk.root ∧ i.authPubSeed = pk.seed ∧
      ∀ ep m ans, hist ep = some (m, ans) → m ≠ transferSighash notePrims (h.pub inputs)
  | .unshield h inputs r i => (∀ j ∈ inputs, j.WF) ∧ h.verify inputs = .ok r ∧ i ∈ inputs ∧
      i.authRoot = pk.root ∧ i.authPubSeed = pk.seed ∧
      ∀ ep m ans, hist ep = some (m, ans) → m ≠ unshieldSighash notePrims (h.pub inputs)
  | .shield t out => t.WF ∧ t.verify = .ok out ∧ t.authRoot = pk.root ∧ t.authPubSeed = pk.seed ∧
      ∀ ep m ans, hist ep = some (m, ans) → m ≠ shieldSighash notePrims t.pub

/-- The spec view of a guest claim. -/
def GuestClaim.toClaim : GuestClaim → Claim Felt
  | .transfer h inputs i => .transfer (h.pub inputs) (h.wit inputs) i.toSpec
  | .unshield h inputs _ i => .unshield (h.pub inputs) (h.wit inputs) i.toSpec
  | .shield t _ => .shield t.pub t.wit

theorem claimTheft_of_guestTheft (pk : PK Felt) (hist : History Ep Felt (Sig Felt)) (c : GuestClaim)
    (h : GuestTheft pk hist c) : ClaimTheft notePrims lmsPrims pk hist c.toClaim := by
  cases c with
  | transfer hd inputs i =>
    obtain ⟨hwf, hiwf, hv, hi, hr, hs, hns⟩ := h
    exact ⟨transfer_sound hd inputs hwf hiwf hv, List.mem_map_of_mem hi, hr, hs, hns⟩
  | unshield hd inputs r i =>
    obtain ⟨hiwf, hv, hi, hr, hs, hns⟩ := h
    exact ⟨(unshield_sound hd inputs hiwf r hv).2, List.mem_map_of_mem hi, hr, hs, hns⟩
  | shield t out =>
    obtain ⟨hwf, hv, hr, hs, hns⟩ := h
    exact ⟨(shield_sound t hwf out hv).2, hr, hs, hns⟩

/-- A guest-level theft adversary. -/
structure GuestAdversary where
  run : PK Felt → OracleComp (unifSpec + signingSpec Ep Felt (Sig Felt)) GuestClaim

open scoped Classical in
noncomputable def guestExperiment
    (alg : SyncSignatureAlg ProbComp Felt (PK Felt) (GXMSS.SecretKey Felt Felt gH gV) (Sig Felt) Ep)
    (A : GuestAdversary) : ProbComp Bool := do
  let (pk, sk) ← alg.keygen
  let (c, hist) ← alg.runWithSigningOracle sk (A.run pk) emptyHistory
  pure (decide (GuestTheft pk hist c))

/-- The spec-level adversary of a guest adversary. -/
def GuestAdversary.toClaimAdversary (A : GuestAdversary) : ClaimAdversary Felt :=
  ⟨fun pk => GuestClaim.toClaim <$> A.run pk⟩

/-- **Theft bound for the guest.** For any junk completion and identifier
sampler of the GXMSS instance built from the guest's LMS hashes, the
probability that a guest-level adversary steals is at most the GXMSS
strong-unforgeability advantage of the reduction. -/
theorem guest_theft_bound (junk : Felt → Tw → In Felt → Felt) (sg : ProbComp Felt) (K : ℕ)
    (A : GuestAdversary) :
    𝒟[guestExperiment (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K) A] {true} ≤
      (GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K).strongUnforgeableAdvantage
        ProbCompRuntime.probComp (claimReduction notePrims A.toClaimAdversary) := by
  classical
  refine le_trans ?_ (claim_theft_bound notePrims lmsPrims junk sg K lmsPrims_coef_length
    lmsPrims_coef_range A.toClaimAdversary)
  let alg := GXMSS.scheme (inst lmsPrims junk sg) (enc lmsPrims sg) K
  let base : ProbComp (PK Felt × GuestClaim × History Ep Felt (Sig Felt)) := do
    let (pk, sk) ← alg.keygen
    let (c, hist) ← alg.runWithSigningOracle sk (A.run pk) emptyHistory
    pure (pk, c, hist)
  have h1 : guestExperiment alg A =
      (fun out : PK Felt × GuestClaim × History Ep Felt (Sig Felt) =>
        decide (GuestTheft out.1 out.2.2 out.2.1)) <$> base := by
    simp only [guestExperiment, base, map_bind, map_pure]
  have h2 : claimExperiment notePrims lmsPrims alg A.toClaimAdversary =
      (fun out : PK Felt × GuestClaim × History Ep Felt (Sig Felt) =>
        decide (ClaimTheft notePrims lmsPrims out.1 out.2.2 out.2.1.toClaim)) <$> base := by
    simp only [claimExperiment, GuestAdversary.toClaimAdversary, base,
      runWithSigningOracle_map', map_bind, map_pure, bind_map_left, Prod.map]
    rfl
  rw [h1, h2]
  let _ : MeasurableSpace (PK Felt × GuestClaim × History Ep Felt (Sig Felt)) := ⊤
  rw [evalDist_map _ Measurable.of_discrete, evalDist_map _ Measurable.of_discrete,
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true)]
  apply MeasureTheory.measure_mono
  intro out hout
  simp only [Set.mem_preimage, Set.mem_singleton_iff, decide_eq_true_eq] at hout ⊢
  exact claimTheft_of_guestTheft _ _ _ hout

end Tzel.Impl.Theft
