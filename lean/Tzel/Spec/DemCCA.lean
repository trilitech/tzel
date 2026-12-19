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

The CCA bound then shares the CPA bound's assumptions (`Spec/NoteEnc.lean`):
* `cpaAdvantage_le`: the DEM IND-CPA term is at most the AEAD's one-time IND-CPA advantage plus
  twice the derived-nonce advantage, through `tzDem_ind_cpa_le`;
* `tzKem_ind_cca_le`: IND-CCA of the KEM followed by the KDF is at most IND-CCA of the KEM plus
  the PRG advantage of the KDF;
* `noteEnc_cca_le_base` puts it together: KEM correctness error and IND-CCA, KDF PRG, AEAD
  one-time IND-CPA and INT-CTXT, derived nonce.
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

/-! ## The DEM IND-CPA term in terms of the CPA bound's assumptions -/

section ToCPA

variable {Key Nonce Pt CT : Type} [DecidableEq Nonce] [DecidableEq CT] [SampleableType Key]
  [Inhabited Pt]

/-- The decryption `Spec/NoteEnc.lean`'s `tzDem` carries; encryption does not use it. -/
def dec0 : Key → Nonce → CT → Pt := fun _ _ _ => default

/-- A DEM adversary of the rejecting-oracle experiment, as a one-time IND-CPA adversary of
`tzDem`: it answers its own decryption queries with `none`. -/
def toCpa (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (B : DemAdversary Pt (Nonce × CT)) :
    (NoteEnc.tzDem mnon aead (dec0 (Key := Key))).IND_CPA_OneTime_Adversary where
  State := B.State
  chooseMessages := B.choose
  distinguish st e := simulateQ (decImpl fun _ => pure none) (B.guess st e)

omit [DecidableEq Nonce] [DecidableEq CT] [Inhabited Pt] in
theorem cpaAdvantage_eq (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) [Inhabited Pt] (B : DemAdversary Pt (Nonce × CT)) :
    cpaAdvantage (tzDemR mnon aead aeadDec) B =
      (NoteEnc.tzDem mnon aead (dec0 (Key := Key))).IND_CPA_OneTime_Advantage
        ProbCompRuntime.probComp (toCpa mnon aead B) := by
  let E : Bool → ProbComp Bool := fun b => do
    let k ← $ᵗ Key
    let x ← B.choose
    let c ← (NoteEnc.tzDem mnon aead (dec0 (Key := Key))).encrypt k (if b then x.2.1 else x.1)
    simulateQ (decImpl fun _ => pure none) (B.guess x.2.2 c)
  have hg : DEMScheme.IND_CPA_OneTime_Game ProbCompRuntime.probComp (toCpa mnon aead B) =
      (do
        let b ← ($ᵗ Bool : ProbComp Bool)
        let z ← if b then E true else E false
        pure (b == z)) := by
    simp only [DEMScheme.IND_CPA_OneTime_Game, ProbCompRuntime.probComp_liftProbComp, toCpa, E,
      bind_assoc]
    refine bind_congr fun b => ?_
    cases b <;> simp
  have hE : ∀ b, E b =ᵈ cpaExp (tzDemR mnon aead aeadDec) B (!b) := by
    intro b
    simp only [E, cpaExp]
    refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
    refine EvalDistEq.bind_right _ fun x => EvalDistEq.bind_right _ fun k => ?_
    cases b <;> rfl
  rw [DEMScheme.IND_CPA_OneTime_Advantage, ProbCompRuntime.probComp_evalDist, hg,
    evalDist_boolBias_bind_uniformBool, (hE true).evalDist_eq, (hE false).evalDist_eq,
    cpaAdvantage, Measure.boolDist_comm]
  rfl

omit [DecidableEq Nonce] [DecidableEq CT] in
/-- **The DEM IND-CPA term of the CCA bound, from the CPA bound's assumptions:** the AEAD's
one-time IND-CPA advantage plus twice the derived-nonce advantage (`Spec/NoteEnc.lean`). -/
theorem cpaAdvantage_le [Countable Key] [SampleableType Nonce] (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (B : DemAdversary Pt (Nonce × CT)) :
    cpaAdvantage (tzDemR mnon aead aeadDec) B ≤
      NoteEnc.aeadAdvantage (Key := Key) aead
          (NoteEnc.aeadReduction mnon aead dec0 (toCpa mnon aead B)) +
        2 * NoteEnc.nonceAdvantage mnon aead
          (NoteEnc.nonceReduction mnon aead dec0 (toCpa mnon aead B)) := by
  rw [cpaAdvantage_eq mnon aead aeadDec B]
  exact NoteEnc.tzDem_ind_cpa_le mnon aead dec0 (toCpa mnon aead B)

/-- **TzEL note encryption, IND-CCA, on the CPA bound's assumptions.** Twice FrodoKEM's
correctness error, two IND-CCA advantages of the KEM followed by the KDF, two one-time INT-CTXT
advantages of ChaCha20-Poly1305, and the CPA bound's DEM terms: the AEAD's one-time IND-CPA
advantage and twice the derived-nonce advantage (`Spec/NoteEnc.lean`). -/
theorem noteEnc_cca_le_std {SS PK SK CK : Type} [DecidableEq CK] [Countable Key]
    [SampleableType Nonce] (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (A : CCAAdversary PK Pt (CK × (Nonce × CT))) :
    let D := demRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A
    ccaAdvantage (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A ≤
      𝒟[kemFail kem] {true} +
        (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A true) +
        (intAdvantage (tzDemR mnon aead aeadDec) D true +
          (NoteEnc.aeadAdvantage (Key := Key) aead
              (NoteEnc.aeadReduction mnon aead dec0 (toCpa mnon aead D)) +
            2 * NoteEnc.nonceAdvantage mnon aead
              (NoteEnc.nonceReduction mnon aead dec0 (toCpa mnon aead D))) +
          intAdvantage (tzDemR mnon aead aeadDec) D false) +
        (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A false) +
        𝒟[kemFail kem] {true} := by
  intro D
  refine (noteEnc_cca_le_int kem kdf mnon aead aeadDec A).trans ?_
  exact add_le_add (add_le_add (add_le_add le_rfl
    (add_le_add (add_le_add le_rfl (cpaAdvantage_le mnon aead aeadDec D)) le_rfl)) le_rfl) le_rfl

end ToCPA

/-! ## The KEM-then-KDF term from the KEM and the KDF -/

section KDF

variable {SS PK SK CK Key : Type} [DecidableEq CK]

/-- Decapsulation queries of the KEM-then-KDF adversary, answered through `kdf`. -/
def kdfImpl (kdf : SS → Key) :
    QueryImpl (unifSpec + (CK →ₒ Option Key)) (OracleComp (unifSpec + (CK →ₒ Option SS))) :=
  QueryImpl.add ⟨fun t => (unifSpec + (CK →ₒ Option SS)).query (Sum.inl t)⟩
    ⟨fun c => Option.map kdf <$> (unifSpec + (CK →ₒ Option SS)).query (Sum.inr c)⟩

/-- The KEM IND-CCA adversary: run `B`, hashing the challenge shared secret and the answers of
the decapsulation oracle with `kdf`. -/
def kemCcaRed (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (B : (NoteEnc.tzKem kem kdf).IND_CCA_Adversary) : kem.IND_CCA_Adversary where
  State := B.State
  preChallenge pk := simulateQ (kdfImpl kdf) (B.preChallenge pk)
  postChallenge st c ss := simulateQ (kdfImpl kdf) (B.postChallenge st c (kdf ss))

omit [DecidableEq CK] in
theorem kdf_sim (kdf : SS → Key)
    (dec : CK → ProbComp (Option SS)) {α : Type}
    (oa : OracleComp (unifSpec + (CK →ₒ Option Key)) α) :
    simulateQ (QueryImpl.add unifSpec.passthrough ⟨dec⟩) (simulateQ (kdfImpl kdf) oa) =
      simulateQ (QueryImpl.add unifSpec.passthrough ⟨fun (c : CK) => Option.map kdf <$> dec c⟩) oa := by
  refine QueryImpl.simulateQ_simulateQ_eq_of_apply (fun t => ?_) oa
  rcases t with t | c
  · simp only [kdfImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl]
    erw [simulateQ_spec_query]
    simp
  · simp only [kdfImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
    erw [simulateQ_map, simulateQ_spec_query]
    rfl

/-- The PRG distinguisher against `kdf`: the KEM-then-KDF experiment with challenge key `y`. -/
def kdfCcaRed (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (B : (NoteEnc.tzKem kem kdf).IND_CCA_Adversary) : PRGScheme.PRGAdversary Key := fun y => do
  let ks ← kem.keygen
  let st ← simulateQ ((NoteEnc.tzKem kem kdf).IND_CCA_preChallengeImpl ks.2) (B.preChallenge ks.1)
  let ck ← kem.encaps ks.1
  simulateQ ((NoteEnc.tzKem kem kdf).IND_CCA_postChallengeImpl ks.2 ck.1) (B.postChallenge st ck.1 y)

/-- **KDF step under CCA.** IND-CCA of the KEM followed by the KDF is at most IND-CCA of the KEM
plus the PRG advantage of the KDF. -/
theorem tzKem_ind_cca_le [SampleableType SS] [SampleableType Key]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (B : (NoteEnc.tzKem kem kdf).IND_CCA_Adversary) :
    (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp B ≤
      kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemCcaRed kem kdf B) +
        PRGScheme.prgAdvantage ⟨kdf⟩ (kdfCcaRed kem kdf B) := by
  have hpre : ∀ pk sk, simulateQ (kem.IND_CCA_preChallengeImpl sk)
      ((kemCcaRed kem kdf B).preChallenge pk) =
        simulateQ ((NoteEnc.tzKem kem kdf).IND_CCA_preChallengeImpl sk) (B.preChallenge pk) := by
    intro pk sk
    refine (kdf_sim kdf (kem.decaps sk) _).trans ?_
    simp only [KEMScheme.IND_CCA_preChallengeImpl, NoteEnc.tzKem, map_eq_bind_pure_comp,
      Function.comp_def]
    rfl
  have hpost : ∀ sk st c ss, simulateQ (kem.IND_CCA_postChallengeImpl sk c)
      ((kemCcaRed kem kdf B).postChallenge st c ss) =
        simulateQ ((NoteEnc.tzKem kem kdf).IND_CCA_postChallengeImpl sk c)
          (B.postChallenge st c (kdf ss)) := by
    intro sk st c ss
    refine (kdf_sim kdf (fun c' => if c' = c then pure none else kem.decaps sk c') _).trans ?_
    simp only [KEMScheme.IND_CCA_postChallengeImpl, NoteEnc.tzKem, map_eq_bind_pure_comp,
      Function.comp_def]
    congr 2
    refine QueryImpl.ext fun c' => ?_
    by_cases h : c' = c <;> simp [h]
  have hT : kemExp kem (kemCcaRed kem kdf B) true =ᵈ kemExp (NoteEnc.tzKem kem kdf) B true := by
    simp only [kemExp, hpre, hpost, ite_true]
    refine EvalDistEq.bind_right _ fun ks => EvalDistEq.bind_right _ fun st => ?_
    simp only [NoteEnc.tzKem, bind_assoc, pure_bind]
    refine EvalDistEq.bind_right _ fun ck => ?_
    exact (OracleComp.EvalDistEq.bind_const _ _).trans (OracleComp.EvalDistEq.bind_const _ _).symm
  have hR : kemExp kem (kemCcaRed kem kdf B) false =ᵈ
      PRGScheme.prgRealExperiment ⟨kdf⟩ (kdfCcaRed kem kdf B) := by
    simp only [kemExp, hpre, hpost, Bool.false_eq_true, ite_false,
      PRGScheme.prgRealExperiment, kdfCcaRed]
    refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
    refine EvalDistEq.bind_right _ fun ks => ?_
    refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
    refine EvalDistEq.bind_right _ fun st => ?_
    refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
    exact EvalDistEq.rfl
  have hI : kemExp (NoteEnc.tzKem kem kdf) B false =ᵈ
      PRGScheme.prgIdealExperiment (kdfCcaRed kem kdf B) := by
    simp only [kemExp, Bool.false_eq_true, ite_false, PRGScheme.prgIdealExperiment, kdfCcaRed]
    refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
    refine EvalDistEq.bind_right _ fun ks => ?_
    refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
    refine EvalDistEq.bind_right _ fun st => ?_
    refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
    simp only [NoteEnc.tzKem, bind_assoc, pure_bind]
    exact EvalDistEq.rfl
  rw [kem_advantage_eq, kem_advantage_eq, PRGScheme.prgAdvantage, ← hT.evalDist_eq,
    ← hR.evalDist_eq, ← hI.evalDist_eq]
  exact Measure.boolDist_triangle _ _ _

end KDF

/-- **TzEL note encryption, IND-CCA, on base assumptions only:** FrodoKEM's correctness error
and IND-CCA, the KDF as a PRG, ChaCha20-Poly1305's one-time IND-CPA and INT-CTXT, and the
derived-nonce term, each for a named reduction. The DEM terms are those of the CPA bound
(`Spec/NoteEnc.lean` `noteEnc_ind_cpa_le`), which has the KEM's IND-CPA where this has IND-CCA. -/
theorem noteEnc_cca_le_base {SS PK SK CK Key Nonce Pt CT : Type} [DecidableEq CK]
    [DecidableEq Nonce] [DecidableEq CT] [SampleableType SS] [SampleableType Key] [Countable Key]
    [SampleableType Nonce] [Inhabited Pt]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (A : CCAAdversary PK Pt (CK × (Nonce × CT))) :
    let D := demRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A
    let Kt := kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A true
    let Kf := kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A false
    ccaAdvantage (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A ≤
      𝒟[kemFail kem] {true} +
        (kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemCcaRed kem kdf Kt) +
          PRGScheme.prgAdvantage ⟨kdf⟩ (kdfCcaRed kem kdf Kt)) +
        (intAdvantage (tzDemR mnon aead aeadDec) D true +
          (NoteEnc.aeadAdvantage (Key := Key) aead
              (NoteEnc.aeadReduction mnon aead dec0 (toCpa mnon aead D)) +
            2 * NoteEnc.nonceAdvantage mnon aead
              (NoteEnc.nonceReduction mnon aead dec0 (toCpa mnon aead D))) +
          intAdvantage (tzDemR mnon aead aeadDec) D false) +
        (kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemCcaRed kem kdf Kf) +
          PRGScheme.prgAdvantage ⟨kdf⟩ (kdfCcaRed kem kdf Kf)) +
        𝒟[kemFail kem] {true} := by
  intro D Kt Kf
  refine (noteEnc_cca_le_std kem kdf mnon aead aeadDec A).trans ?_
  exact add_le_add (add_le_add (add_le_add (add_le_add le_rfl (tzKem_ind_cca_le kem kdf Kt))
    le_rfl) (tzKem_ind_cca_le kem kdf Kf)) le_rfl

end Tzel.Spec.NoteEncCCA
