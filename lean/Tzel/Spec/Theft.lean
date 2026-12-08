import Tzel.Spec.LmsGxmss
import Tzel.Spec.Delegation

/-!
# Spec.Theft — Pr[a delegated prover steals] ≤ the LMS unforgeability bound

ROADMAP C1/C2 end to end.  `Spec.Delegation` shows deterministically that an
accepted spend of the owner's note is intended, or carries an LMS signature
under the owner's key on a message the owner never signed.  This file turns
that into a probability bound.

**The theft game.**  The owner's LMS key pair is generated (GXMSS key
generation of the TzEL instance, `Spec.LmsGxmss`).  The adversary, a prover
(or anyone), gets the public key and an oracle that signs any message it
asks for at an unused one-time index: this over-approximates the owner,
who signs only what it intends.  It outputs a transfer statement, a witness
and one of the witness's inputs.  It wins (`Theft`) when the transfer
satisfies the circuit statement (`TransferPhi`), the input spends under the
owner's key, and the transfer's sighash was never signed.

**The bound** (`transfer_theft_bound`): the winning probability is at most
the strong-unforgeability advantage of an explicit reduction against the
GXMSS instance, hence (`transfer_theft_bound_hash`) at most the sum of the
six hash-property advantages of `tzel_lms_strong_unforgeability`.  The
adversary's own note data (nullifier key, note opening, Merkle path) is its
choice, so the bound holds even if the prover knows all of it.
-/

set_option linter.dupNamespace false
set_option linter.unusedSectionVars false

namespace Tzel.Spec.Theft

open Tzel.Spec Tzel.Spec.Gxmss SyncSignatureAlg OracleSpec OracleComp ENNReal

variable {F : Type} [DecidableEq F] [Inhabited F]

/-- Owner key pair type, epochs, signatures of the TzEL instance. -/
abbrev PK (F : Type) := GXMSS.PublicKey F F
abbrev Ep := Fin (2 ^ gH)
abbrev Sig (F : Type) := GXMSS.Signature F F gH gV

/-- What a theft adversary outputs. -/
structure TransferClaim (F : Type) where
  pub : TransferPublic F
  w : TransferWitness F
  i : SpendInput F

/-- A theft adversary: given the owner's public key and a signing oracle,
output a transfer claim. -/
structure TheftAdversary (F : Type) where
  run : PK F → OracleComp (unifSpec + signingSpec Ep F (Sig F)) (TransferClaim F)

/-- The adversary wins: the transfer is accepted (circuit statement), spends
under the owner's key, and its sighash was never signed. -/
def Theft (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) (c : TransferClaim F)
    (hist : History Ep F (Sig F)) : Prop :=
  TransferPhi P L c.pub c.w ∧ c.i ∈ c.w.inputs ∧ c.i.authRoot = pk.root ∧ c.i.pubSeed = pk.seed ∧
    ∀ ep m ans, hist ep = some (m, ans) → m ≠ transferSighash P c.pub

variable [SampleableType F]

open scoped Classical in
/-- The theft experiment against the scheme `alg`. -/
noncomputable def theftExperiment (P : NoteHashes F) (L : LmsHashes F)
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (A : TheftAdversary F) : ProbComp Bool := do
  let (pk, sk) ← alg.keygen
  let (c, hist) ← alg.runWithSigningOracle sk (A.run pk) emptyHistory
  pure (decide (Theft P L pk c hist))

/-- The one-time index as an epoch. -/
def epochOf (n : Nat) : Ep := if h : n < 2 ^ gH then ⟨n, h⟩ else 0

/-- The forgery the reduction extracts: the spent input's signature on the
transfer's sighash. -/
def extract (P : NoteHashes F) (c : TransferClaim F) : SyncSignatureAlg.Forgery Ep F (Sig F) :=
  (epochOf c.i.authIdx, transferSighash P c.pub, toSig c.i.authSig c.i.authSiblings)

/-- The reduction: run the theft adversary, extract the forgery. -/
def reduction (P : NoteHashes F) (A : TheftAdversary F) : UnforgeableAdversary unifSpec (PK F) Ep F (Sig F) :=
  ⟨fun pk => extract P <$> A.run pk⟩

theorem runWithSigningOracle_map'
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (sk : GXMSS.SecretKey F F gH gV) {α β : Type} (f : α → β)
    (oa : OracleComp (unifSpec + signingSpec Ep F (Sig F)) α) (h : History Ep F (Sig F)) :
    alg.runWithSigningOracle sk (f <$> oa) h = (Prod.map f id) <$> alg.runWithSigningOracle sk oa h := by
  simp [runWithSigningOracle, runWithSigningKernel]
  rfl

omit [DecidableEq F] [Inhabited F] in
theorem scheme_verify {PP T X H M R : Type} {h w v : ℕ} [SampleableType H] [SampleableType R]
    [DecidableEq H] (hash : GXMSS.HashInstance PP T X H h w v)
    (enc : _root_.IncomparableEncoding PP M R (Fin (2 ^ h)) v (2 ^ w)) (K : ℕ) :
    (GXMSS.scheme hash enc K).verify = GXMSS.verify hash enc := rfl

/-- A theft is a strong GXMSS forgery of the reduction. -/
theorem strongValid_of_theft (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (pk : PK F) (c : TransferClaim F) (hist : History Ep F (Sig F))
    (h : Theft P L pk c hist) :
    (GXMSS.scheme (inst L junk sg) (enc L sg) K).strongValid (spec := unifSpec)
      (pk, extract P c, hist) = true := by
  obtain ⟨hphi, hi, hr, hs, hns⟩ := h
  have hv := (hphi.inputs_valid c.i hi).2.2
  rw [hr, hs] at hv
  have hg := tzel_verify_gxmss L junk sg hcl hcr _ _ _ _ _ _ hv
  have hep : epochOf c.i.authIdx = ⟨c.i.authIdx, hv.1⟩ := by
    unfold epochOf
    split
    · rfl
    · exact absurd hv.1 ‹_›
  unfold strongValid
  rw [Bool.and_eq_true]
  refine ⟨?_, ?_⟩
  · rw [scheme_verify]
    dsimp only [extract]
    rw [hep]
    exact hg
  · unfold strongFresh
    rw [decide_eq_true_eq]
    intro he
    exact hns _ _ _ he rfl

/-- **Theft bound.** The probability that a theft adversary steals from the
owner is at most the GXMSS strong-unforgeability advantage of the
reduction. -/
theorem transfer_theft_bound (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (A : TheftAdversary F) :
    𝒟[theftExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} ≤
      (GXMSS.scheme (inst L junk sg) (enc L sg) K).strongUnforgeableAdvantage
        ProbCompRuntime.probComp (reduction P A) := by
  classical
  let alg := GXMSS.scheme (inst L junk sg) (enc L sg) K
  let base : ProbComp (PK F × TransferClaim F × History Ep F (Sig F)) := do
    let (pk, sk) ← alg.keygen
    let (c, hist) ← alg.runWithSigningOracle sk ((reduction P A).forge pk |> fun _ => A.run pk) emptyHistory
    pure (pk, c, hist)
  have h1 : theftExperiment P L alg A =
      (fun out : PK F × TransferClaim F × History Ep F (Sig F) =>
        decide (Theft P L out.1 out.2.1 out.2.2)) <$> base := by
    simp only [theftExperiment, base, map_bind, map_pure]
  have h2 : alg.strongUnforgeableExperiment (spec := unifSpec) (reduction P A) =
      (fun out : PK F × TransferClaim F × History Ep F (Sig F) =>
        alg.strongValid (spec := unifSpec) (out.1, extract P out.2.1, out.2.2)) <$> base := by
    simp only [strongUnforgeableExperiment, interaction, reduction, base,
      runWithSigningOracle_map', map_bind, map_pure, bind_map_left, Prod.map]
    rfl
  simp only [strongUnforgeableAdvantage, ProbCompRuntime.probComp_evalDist]
  rw [h1, h2]
  let _ : MeasurableSpace (PK F × TransferClaim F × History Ep F (Sig F)) := ⊤
  rw [evalDist_map _ Measurable.of_discrete, evalDist_map _ Measurable.of_discrete,
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true)]
  apply MeasureTheory.measure_mono
  intro out hout
  simp only [Set.mem_preimage, Set.mem_singleton_iff, decide_eq_true_eq] at hout ⊢
  exact strongValid_of_theft P L junk sg K hcl hcr _ _ _ hout

/-- The theft adversary makes at most `qs` signing queries. -/
def TheftQueryBound (qs : ℕ) (A : TheftAdversary F) : Prop :=
  ∀ pk, (A.run pk).IsQueryBoundP (fun q : ℕ ⊕ (Ep × F) => Sum.isRight q = true) qs

theorem reduction_queryBound (P : NoteHashes F) {qs : ℕ} {A : TheftAdversary F}
    (h : TheftQueryBound qs A) : SigningQueryBound qs (reduction P A) := by
  intro pk
  exact (OracleComp.isQueryBoundP_map_iff (p := fun q : ℕ ⊕ (Ep × F) => Sum.isRight q = true) _ _ _).mpr (h pk)

open GXMSS GXMSS.Unforgeability GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle
  GXMSS.Reductions GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain TweakableHash in
/-- **Theft bound, in hash properties.** A prover making at most `qs`
signing requests steals with probability at most the six hash-property
advantages of TzEL's LMS (DKKW25 Theorem 1, `tzel_lms_strong_unforgeability`)
for the reduction. -/
theorem transfer_theft_bound_hash (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K qs : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (A : TheftAdversary F) (hq : TheftQueryBound qs A) :
    𝒟[theftExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} ≤
      powerOfTwoReductionBound gH gW gV
        (SM_DT_TCR_Advantage (merkleTargetCollisionAdversary (inst L junk sg) (enc L sg) K
          (Interval.full gH) (reduction P A)))
        (IncomparableEncoding.TargetCollisionResistance.advantage
          (GXMSS.Interval.Reductions.encodingTargetCollisionReduction
            (inst L junk sg) (enc L sg) qs K (Interval.full gH) (reduction P A)))
        (SM_DT_TCR_Advantage (sameMessageRandomizerChainTargetCollisionReduction
          (inst L junk sg) (enc L sg) K (Interval.full gH) (reduction P A)))
        (SM_DT_TCR_Advantage (chainCutTargetCollisionReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (reduction P A)))
        (SM_DT_UD_Advantage (chainUndetectabilityReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (by decide) (by decide) (reduction P A)))
        (SM_DT_PRE_Advantage (chainPreimageReduction (inst L junk sg) (enc L sg) K
          (Interval.full gH) (by decide) (by decide) (reduction P A))) :=
  (transfer_theft_bound P L junk sg K hcl hcr A).trans
    (tzel_lms_strong_unforgeability L junk sg K qs (reduction P A) (reduction_queryBound P hq))

/-! ## Unshield and shield

The proof above uses only one fact about the transfer: the circuit statement
contains an LMS signature, accepted by the TzEL verifier under the owner's
key, on the statement's sighash.  Unshield and shield have the same shape, so
the bound is stated once for a generic claim and instantiated. -/

/-- A generic claim: a message with an accepted owner signature on it. -/
structure SigClaim (F : Type) where
  msg : F
  idx : Nat
  sig : List F
  sibs : List F

/-- A circuit claim of any kind: the statement, its witness, and (for spends)
the input spent under the owner's key. -/
inductive Claim (F : Type) where
  | transfer (pub : TransferPublic F) (w : TransferWitness F) (i : SpendInput F)
  | unshield (pub : UnshieldPublic F) (w : UnshieldWitness F) (i : SpendInput F)
  | shield (pub : ShieldPublic F) (w : ShieldWitness F)

/-- The adversary wins with a claim: accepted by its circuit, authorized by
the owner's key (a spent input under it, or a draw from a pool keyed by it),
and its sighash never signed. -/
def ClaimTheft (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) (hist : History Ep F (Sig F)) :
    Claim F → Prop
  | .transfer pub w i => TransferPhi P L pub w ∧ i ∈ w.inputs ∧ i.authRoot = pk.root ∧
      i.pubSeed = pk.seed ∧ ∀ ep m ans, hist ep = some (m, ans) → m ≠ transferSighash P pub
  | .unshield pub w i => UnshieldPhi P L pub w ∧ i ∈ w.inputs ∧ i.authRoot = pk.root ∧
      i.pubSeed = pk.seed ∧ ∀ ep m ans, hist ep = some (m, ans) → m ≠ unshieldSighash P pub
  | .shield pub w => ShieldPhi P L pub w ∧ w.recipient.authRoot = pk.root ∧
      w.recipient.pubSeed = pk.seed ∧ ∀ ep m ans, hist ep = some (m, ans) → m ≠ shieldSighash P pub

/-- The signature a claim carries. -/
def Claim.sigClaim (P : NoteHashes F) : Claim F → SigClaim F
  | .transfer pub _ i => ⟨transferSighash P pub, i.authIdx, i.authSig, i.authSiblings⟩
  | .unshield pub _ i => ⟨unshieldSighash P pub, i.authIdx, i.authSig, i.authSiblings⟩
  | .shield pub w => ⟨shieldSighash P pub, w.authIdx, w.authSig, w.authSiblings⟩

/-- Every claim theft carries an accepted owner signature on an unsigned message. -/
theorem claimTheft_sig (P : NoteHashes F) (L : LmsHashes F) (pk : PK F) (hist : History Ep F (Sig F))
    (c : Claim F) (h : ClaimTheft P L pk hist c) :
    tzelLmsVerify L pk.seed (c.sigClaim P).idx (c.sigClaim P).msg (c.sigClaim P).sig
        (c.sigClaim P).sibs pk.root ∧
      ∀ ep m ans, hist ep = some (m, ans) → m ≠ (c.sigClaim P).msg := by
  cases c with
  | transfer pub w i =>
    obtain ⟨hphi, hi, hr, hs, hns⟩ := h
    have hv := (hphi.inputs_valid i hi).2.2
    rw [hr, hs] at hv
    exact ⟨hv, hns⟩
  | unshield pub w i =>
    obtain ⟨hphi, hi, hr, hs, hns⟩ := h
    have hv := (hphi.inputs_valid i hi).2.2
    rw [hr, hs] at hv
    exact ⟨hv, hns⟩
  | shield pub w =>
    obtain ⟨hphi, hr, hs, hns⟩ := h
    have hv := hphi.auth
    rw [hr, hs] at hv
    exact ⟨hv, hns⟩

/-- A theft adversary producing claims of any kind. -/
structure ClaimAdversary (F : Type) where
  run : PK F → OracleComp (unifSpec + signingSpec Ep F (Sig F)) (Claim F)

open scoped Classical in
noncomputable def claimExperiment (P : NoteHashes F) (L : LmsHashes F)
    (alg : SyncSignatureAlg ProbComp F (PK F) (GXMSS.SecretKey F F gH gV) (Sig F) Ep)
    (A : ClaimAdversary F) : ProbComp Bool := do
  let (pk, sk) ← alg.keygen
  let (c, hist) ← alg.runWithSigningOracle sk (A.run pk) emptyHistory
  pure (decide (ClaimTheft P L pk hist c))

def claimExtract (P : NoteHashes F) (c : Claim F) : SyncSignatureAlg.Forgery Ep F (Sig F) :=
  let s := c.sigClaim P
  (epochOf s.idx, s.msg, toSig s.sig s.sibs)

def claimReduction (P : NoteHashes F) (A : ClaimAdversary F) :
    UnforgeableAdversary unifSpec (PK F) Ep F (Sig F) :=
  ⟨fun pk => claimExtract P <$> A.run pk⟩

theorem strongValid_of_claimTheft (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (pk : PK F) (c : Claim F) (hist : History Ep F (Sig F)) (h : ClaimTheft P L pk hist c) :
    (GXMSS.scheme (inst L junk sg) (enc L sg) K).strongValid (spec := unifSpec)
      (pk, claimExtract P c, hist) = true := by
  obtain ⟨hv, hns⟩ := claimTheft_sig P L pk hist c h
  have hg := tzel_verify_gxmss L junk sg hcl hcr _ _ _ _ _ _ hv
  have hep : epochOf (c.sigClaim P).idx = ⟨(c.sigClaim P).idx, hv.1⟩ := by
    unfold epochOf
    split
    · rfl
    · exact absurd hv.1 ‹_›
  unfold strongValid
  rw [Bool.and_eq_true]
  refine ⟨?_, ?_⟩
  · rw [scheme_verify]
    dsimp only [claimExtract]
    rw [hep]
    exact hg
  · unfold strongFresh
    rw [decide_eq_true_eq]
    intro he
    exact hns _ _ _ he rfl

/-- **Theft bound for all three circuits.** -/
theorem claim_theft_bound (P : NoteHashes F) (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (K : ℕ)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (A : ClaimAdversary F) :
    𝒟[claimExperiment P L (GXMSS.scheme (inst L junk sg) (enc L sg) K) A] {true} ≤
      (GXMSS.scheme (inst L junk sg) (enc L sg) K).strongUnforgeableAdvantage
        ProbCompRuntime.probComp (claimReduction P A) := by
  classical
  let alg := GXMSS.scheme (inst L junk sg) (enc L sg) K
  let base : ProbComp (PK F × Claim F × History Ep F (Sig F)) := do
    let (pk, sk) ← alg.keygen
    let (c, hist) ← alg.runWithSigningOracle sk (A.run pk) emptyHistory
    pure (pk, c, hist)
  have h1 : claimExperiment P L alg A =
      (fun out : PK F × Claim F × History Ep F (Sig F) =>
        decide (ClaimTheft P L out.1 out.2.2 out.2.1)) <$> base := by
    simp only [claimExperiment, base, map_bind, map_pure]
  have h2 : alg.strongUnforgeableExperiment (spec := unifSpec) (claimReduction P A) =
      (fun out : PK F × Claim F × History Ep F (Sig F) =>
        alg.strongValid (spec := unifSpec) (out.1, claimExtract P out.2.1, out.2.2)) <$> base := by
    simp only [strongUnforgeableExperiment, interaction, claimReduction, base,
      runWithSigningOracle_map', map_bind, map_pure, bind_map_left, Prod.map]
    rfl
  simp only [strongUnforgeableAdvantage, ProbCompRuntime.probComp_evalDist]
  rw [h1, h2]
  let _ : MeasurableSpace (PK F × Claim F × History Ep F (Sig F)) := ⊤
  rw [evalDist_map _ Measurable.of_discrete, evalDist_map _ Measurable.of_discrete,
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true),
    MeasureTheory.Measure.map_apply Measurable.of_discrete (MeasurableSet.singleton true)]
  apply MeasureTheory.measure_mono
  intro out hout
  simp only [Set.mem_preimage, Set.mem_singleton_iff, decide_eq_true_eq] at hout ⊢
  exact strongValid_of_claimTheft P L junk sg K hcl hcr _ _ _ hout

end Tzel.Spec.Theft
