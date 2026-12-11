import Tzel.Spec.NoteEncCCA
import Tzel.Common.UntilBad

/-!
# The DEM chosen-ciphertext term from IND-CPA and ciphertext integrity (ROADMAP E1)

`demAdvantage` (one-time DEM IND-CCA) is bounded by a one-time IND-CPA advantage plus two
integrity terms, one per challenge message (`dem_cca_le`). The hybrid replaces the decryption
oracle by one that rejects everything; the two runs are identical until the adversary submits a
ciphertext, other than the challenge, that decrypts. That event is the integrity term
`intAdvantage`: the probability that, given one encryption of a message of its choice, the
adversary submits a valid new ciphertext (multi-query INT-CTXT, the oracle answering `none`).
The identical-until-bad step is VCV-io's `AgreeUntilBad`, vendored in `Tzel/Common/UntilBad.lean`.
-/

namespace Tzel.Spec.NoteEncCCA

open OracleSpec OracleComp ENNReal MeasureTheory

variable {K M CD : Type} [DecidableEq CD] [SampleableType K]

/-- The decryption oracle's answer on `e'` after challenge `e` under key `k`. -/
def dO (dem : DemR K M CD) (k : K) (e e' : CD) : Option M :=
  if e' = e then none else dem.dec k e'

/-- One-time IND-CPA experiment of the DEM: the decryption oracle rejects everything, so the
adversary could answer it itself. -/
def cpaExp (dem : DemR K M CD) (B : DemAdversary M CD) (c : Bool) : ProbComp Bool := do
  let x ← B.choose
  let k ← $ᵗ K
  let e ← dem.enc k (pick c x)
  simulateQ (decImpl fun _ => pure none) (B.guess x.2.2 e)

/-- One-time IND-CPA advantage of the DEM. -/
noncomputable def cpaAdvantage (dem : DemR K M CD) (B : DemAdversary M CD) : ℝ≥0∞ :=
  𝒟[cpaExp dem B true].boolDist 𝒟[cpaExp dem B false]

/-- Sampling queries, forwarded, state unchanged. -/
def unifS : QueryImpl unifSpec (StateT Bool ProbComp) :=
  ⟨fun t s => (fun u => (u, s)) <$> (liftM (unifSpec.query t) : ProbComp (unifSpec.Range t))⟩

/-- Real decryption oracle, raising the flag on a valid new ciphertext. -/
def implR (dem : DemR K M CD) (k : K) (e : CD) : QueryImpl (ccaSpec CD M) (StateT Bool ProbComp) :=
  QueryImpl.add unifS ⟨fun e' s => pure (dO dem k e e', s || (dO dem k e e').isSome)⟩

/-- Rejecting decryption oracle, raising the same flag. -/
def implI (dem : DemR K M CD) (k : K) (e : CD) : QueryImpl (ccaSpec CD M) (StateT Bool ProbComp) :=
  QueryImpl.add unifS ⟨fun e' s => pure (none, s || (dO dem k e e').isSome)⟩

/-- The integrity experiment: the flag after the rejecting run. -/
def forgeExp (dem : DemR K M CD) (B : DemAdversary M CD) (c : Bool) : ProbComp Bool := do
  let x ← B.choose
  let k ← $ᵗ K
  let e ← dem.enc k (pick c x)
  let z ← (simulateQ (implI dem k e) (B.guess x.2.2 e)).run false
  pure z.2

/-- One-time INT-CTXT advantage: the probability that some decryption query, other than the
challenge, is a valid ciphertext. -/
noncomputable def intAdvantage (dem : DemR K M CD) (B : DemAdversary M CD) (c : Bool) : ℝ≥0∞ :=
  𝒟[forgeExp dem B c] {true}

/-- A stateful handler whose answers are those of a stateless one runs as it. -/
theorem fst_run_eq {ι : Type} {spec : OracleSpec ι} (h : QueryImpl spec ProbComp)
    (impl : QueryImpl spec (StateT Bool ProbComp))
    (himpl : ∀ t, ∃ f : Bool → spec.Range t → Bool,
      ∀ s, (impl t).run s = (fun a => (a, f s a)) <$> h t)
    {α : Type} (oa : OracleComp spec α) (s : Bool) :
    Prod.fst <$> (simulateQ impl oa).run s = simulateQ h oa := by
  induction oa using OracleComp.inductionOn generalizing s with
  | pure x => simp
  | query_bind t k ih =>
    obtain ⟨f, hf⟩ := himpl t
    simp only [simulateQ_query_bind, OracleQuery.input_query, OracleQuery.cont_query, id_eq]
    change Prod.fst <$> ((impl t).run s >>= fun a => (simulateQ impl (k a.1)).run a.2) =
      (h t : ProbComp _) >>= fun u => simulateQ h (k u)
    rw [hf, map_bind, bind_map_left]
    exact bind_congr fun a => ih a _

omit [DecidableEq CD] [SampleableType K] in
theorem unifS_run (t : ℕ) (s : Bool) :
    (unifS t).run s = (fun a => (a, s)) <$> (liftM (unifSpec.query t) : ProbComp _) := rfl

omit [SampleableType K] in
theorem implR_fst (dem : DemR K M CD) (k : K) (e : CD) {α : Type}
    (oa : OracleComp (ccaSpec CD M) α) (s : Bool) :
    Prod.fst <$> (simulateQ (implR dem k e) oa).run s =
      simulateQ (decImpl fun e' => pure (dO dem k e e')) oa := by
  refine fst_run_eq _ _ (fun t => ?_) oa s
  rcases t with t | e'
  · exact ⟨fun s _ => s, fun s => by
      simp only [implR, decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl]
      rfl⟩
  · exact ⟨fun s _ => s || (dO dem k e e').isSome, fun s => by
      simp only [implR, decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
      simp only [map_pure]
      rfl⟩

omit [SampleableType K] in
theorem implI_fst (dem : DemR K M CD) (k : K) (e : CD) {α : Type}
    (oa : OracleComp (ccaSpec CD M) α) (s : Bool) :
    Prod.fst <$> (simulateQ (implI dem k e) oa).run s =
      simulateQ (decImpl fun _ => pure none) oa := by
  refine fst_run_eq _ _ (fun t => ?_) oa s
  rcases t with t | e'
  · exact ⟨fun s _ => s, fun s => by
      simp only [implI, decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl]
      rfl⟩
  · exact ⟨fun s _ => s || (dO dem k e e').isSome, fun s => by
      simp only [implI, decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
      simp only [map_pure]
      rfl⟩

omit [SampleableType K] in
theorem agree (dem : DemR K M CD) (k : K) (e : CD) :
    QueryImpl.AgreeUntilBad (implR dem k e) (implI dem k e) (fun s => s = true) := by
  refine QueryImpl.AgreeUntilBad.of_run_eq_or_bad fun t s hs => ?_
  rcases t with t | e'
  · left; rfl
  · simp only [implR, implI, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
    cases h : dO dem k e e' with
    | none => left; rfl
    | some m =>
      right
      constructor <;> intro z hz <;> simp_all [StateT.run]

omit [SampleableType K] in
theorem preserves_R (dem : DemR K M CD) (k : K) (e : CD) :
    QueryImpl.PreservesInv (implR dem k e) (fun s => s = true) := by
  intro t s hs z hz
  subst hs
  rcases t with t | e'
  · have h : (implR dem k e (.inl t)).run true =
        (fun a => (a, true)) <$> (liftM (unifSpec.query t) : ProbComp _) := rfl
    rw [h, support_map] at hz
    obtain ⟨u, -, rfl⟩ := hz
    rfl
  · have h : (implR dem k e (.inr e')).run true = pure (dO dem k e e', true) := by
      change pure _ = _
      simp
    rw [h, support_pure] at hz
    rw [hz]

omit [SampleableType K] in
theorem preserves_I (dem : DemR K M CD) (k : K) (e : CD) :
    QueryImpl.PreservesInv (implI dem k e) (fun s => s = true) := by
  intro t s hs z hz
  subst hs
  rcases t with t | e'
  · have h : (implI dem k e (.inl t)).run true =
        (fun a => (a, true)) <$> (liftM (unifSpec.query t) : ProbComp _) := rfl
    rw [h, support_map] at hz
    obtain ⟨u, -, rfl⟩ := hz
    rfl
  · have h : (implI dem k e (.inr e')).run true = pure (none, true) := by
      change pure _ = _
      simp
    rw [h, support_pure] at hz
    rw [hz]

/-- The real and rejecting experiments at the same bit are within the integrity term. -/
theorem demExp_cpaExp_le (dem : DemR K M CD) (B : DemAdversary M CD) (c : Bool) :
    𝒟[demExp dem B c].boolDist 𝒟[cpaExp dem B c] ≤ intAdvantage dem B c := by
  have e1 : ∀ mx : ProbComp (Bool × Bool),
      𝒟[Prod.fst <$> mx] {true} = Pr{let z ← mx}[z.1 = true] := by
    intro mx
    rw [← prEvent_eq_evalDist_singleton, prEvent_map]
  have e2 : ∀ mx : ProbComp (Bool × Bool),
      𝒟[mx >>= fun z => pure z.2] {true} = Pr{let z ← mx}[z.2 = true] := by
    intro mx
    rw [← prEvent_eq_evalDist_singleton, bind_pure_comp, prEvent_map]
  have hR : ∀ x k e, simulateQ (decImpl fun e' => pure (dO dem k e e')) (B.guess x e) =
      Prod.fst <$> (simulateQ (implR dem k e) (B.guess x e)).run false :=
    fun x k e => (implR_fst dem k e _ false).symm
  have hI : ∀ x k e, simulateQ (decImpl fun _ => pure none) (B.guess x e) =
      Prod.fst <$> (simulateQ (implI dem k e) (B.guess x e)).run false :=
    fun x k e => (implI_fst dem k e _ false).symm
  have hdem : demExp dem B c = (do
      let x ← B.choose
      let k ← $ᵗ K
      let e ← dem.enc k (pick c x)
      Prod.fst <$> (simulateQ (implR dem k e) (B.guess x.2.2 e)).run false) := by
    simp only [demExp, ← hR, dO]
  have hcpa : cpaExp dem B c = (do
      let x ← B.choose
      let k ← $ᵗ K
      let e ← dem.enc k (pick c x)
      Prod.fst <$> (simulateQ (implI dem k e) (B.guess x.2.2 e)).run false) := by
    simp only [cpaExp, ← hI]
  rw [hdem, hcpa, intAdvantage, forgeExp, Measure.boolDist, ENNReal.absDiff_le_iff]
  constructor
  · refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun x _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun k _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun e _ => ?_
    rw [e1, e1, e2]
    exact (agree dem k e).prEvent_simulateQ_run_le_add_bad_right (preserves_I dem k e) _ _ _
  · refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun x _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun k _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun e _ => ?_
    rw [e1, e1, e2]
    exact (agree dem k e).symm.prEvent_simulateQ_run_le_add_bad_left (preserves_I dem k e) _ _ _

/-- **DEM one-time IND-CCA from IND-CPA and INT-CTXT.** -/
theorem dem_cca_le (dem : DemR K M CD) (B : DemAdversary M CD) :
    demAdvantage dem B ≤ intAdvantage dem B true + cpaAdvantage dem B + intAdvantage dem B false := by
  rw [demAdvantage, cpaAdvantage]
  refine (Measure.boolDist_triangle _ 𝒟[cpaExp dem B false] _).trans
    (add_le_add ((Measure.boolDist_triangle _ 𝒟[cpaExp dem B true] _).trans
      (add_le_add (demExp_cpaExp_le dem B true) le_rfl)) ?_)
  rw [Measure.boolDist_comm]
  exact demExp_cpaExp_le dem B false

/-- **TzEL note encryption, IND-CCA from standard terms.** Twice FrodoKEM's correctness error,
two IND-CCA advantages of the KEM followed by the KDF, one one-time IND-CPA advantage of
derived-nonce ChaCha20-Poly1305, and two of its one-time INT-CTXT advantages. -/
theorem noteEnc_cca_le_int {SS PK SK CK Key Nonce Pt CT : Type} [DecidableEq CK]
    [DecidableEq Nonce] [DecidableEq CT] [SampleableType Key]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (A : CCAAdversary PK Pt (CK × (Nonce × CT))) :
    let D := demRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A
    ccaAdvantage (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A ≤
      𝒟[kemFail kem] {true} +
        (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A true) +
        (intAdvantage (tzDemR mnon aead aeadDec) D true +
          cpaAdvantage (tzDemR mnon aead aeadDec) D +
          intAdvantage (tzDemR mnon aead aeadDec) D false) +
        (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A false) +
        𝒟[kemFail kem] {true} := by
  intro D
  refine (noteEnc_cca_le_fail kem kdf mnon aead aeadDec A).trans ?_
  exact add_le_add (add_le_add (add_le_add le_rfl (dem_cca_le _ D)) le_rfl) le_rfl

end Tzel.Spec.NoteEncCCA
