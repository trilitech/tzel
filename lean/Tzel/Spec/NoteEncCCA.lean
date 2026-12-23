import Tzel.Spec.NoteEnc

/-!
# Note encryption under chosen-ciphertext attack (ROADMAP E1)

The KEM/DEM IND-CCA game, written here because VCV-io's `AsymmEncAlg/INDCCA` module is not
among the prebuilt packages: the adversary has a decryption oracle before and after the
challenge, and after it the oracle refuses the challenge ciphertext. Decryption may reject: the
KEM's `decaps` and the DEM's tag check both return `option`s, as `decrypt_memo` in
`core/src/lib.rs` does.

`cca_le` is the standard KEM/DEM composition: with a perfectly correct KEM, the advantage is at
most two KEM IND-CCA advantages (VCV-io's `KEMScheme.IND_CCA_Advantage`, one per challenge
message) plus one one-time DEM IND-CCA advantage. `noteEnc_cca_le` instantiates it with TzEL's
KEM-then-KDF and derived-nonce ChaCha20-Poly1305.

`cca_le_fail` drops perfect correctness: the bound gains twice the correctness error
`𝒟[kemFail kem] {true}` (an honest encapsulation not decapsulating to its key; FrodoKEM's δ).
`noteEnc_cca_le_fail` is the TzEL instance, with the error of the KEM before the KDF.
`Spec/DemCCA.lean` bounds the DEM term by one-time IND-CPA plus two INT-CTXT terms.

Limits:
* one ciphertext to one recipient here; `Spec/NoteEncMultiCCA.lean` lifts it to many notes to
  many recipients, adaptively;
* the random-oracle treatment of the KDF and nonce derivation (BLAKE2s) is not joint with the
  AEAD; the KEM-then-KDF advantage is the hypothesis.
-/

namespace Tzel.Spec.NoteEncCCA

open OracleSpec OracleComp ENNReal MeasureTheory

variable {K PK SK CK M CD : Type}

/-- A DEM whose decryption may reject (`none`): for TzEL, ChaCha20-Poly1305 with the tag check. -/
structure DemR (K M CD : Type) where
  /-- Encryption. -/
  enc : K → M → ProbComp CD
  /-- Decryption; `none` when the ciphertext is rejected. -/
  dec : K → CD → Option M

/-- The oracles of a chosen-ciphertext adversary: uniform sampling and decryption. -/
abbrev ccaSpec (CT M : Type) := unifSpec + (CT →ₒ Option M)

/-- Decryption oracle from a decryption function; sampling queries are forwarded. -/
def decImpl {CT : Type} (dec : CT → ProbComp (Option M)) : QueryImpl (ccaSpec CT M) ProbComp :=
  QueryImpl.add unifSpec.passthrough ⟨dec⟩

/-- KEM/DEM encryption: `(c, k) ← encaps pk`, `e ← enc k m`, ciphertext `(c, e)`. -/
def pkeEnc (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (pk : PK) (m : M) :
    ProbComp (CK × CD) := do
  let ck ← kem.encaps pk
  let e ← dem.enc ck.2 m
  pure (ck.1, e)

/-- KEM/DEM decryption: decapsulate, then decrypt; either step may reject. -/
def pkeDec (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (sk : SK) (ct : CK × CD) :
    ProbComp (Option M) := do
  let k? ← kem.decaps sk ct.1
  pure (k?.bind fun k => dem.dec k ct.2)

/-- An IND-CCA adversary against the KEM/DEM scheme. -/
structure CCAAdversary (PK M CT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- With a decryption oracle, choose two messages. -/
  choose : PK → OracleComp (ccaSpec CT M) (M × M × State)
  /-- With a decryption oracle that refuses the challenge, guess. -/
  guess : State → CT → OracleComp (ccaSpec CT M) Bool

/-- A sampling-only computation, lifted into a sum spec, runs as itself under a handler that
forwards sampling. -/
theorem sim_lift {ι : Type} {spec₂ : OracleSpec ι} (impl₂ : QueryImpl spec₂ ProbComp) {α : Type}
    (oa : ProbComp α) :
    simulateQ (QueryImpl.add unifSpec.passthrough impl₂)
      (liftM oa : OracleComp (unifSpec + spec₂) α) = oa := by
  rw [QueryImpl.add_eq_hAdd, QueryImpl.simulateQ_add_liftM_left]
  induction oa using OracleComp.inductionOn with
  | pure x => simp
  | query_bind t k ih => simp

variable [DecidableEq CK] [DecidableEq CD]

/-! ## The KEM reduction -/

/-- The oracles of the KEM adversary. -/
abbrev kemSpec (CK K : Type) := unifSpec + (CK →ₒ Option K)

/-- Pre-challenge: answer a decryption query by a decapsulation query, then DEM decryption. -/
def bPreImpl (dem : DemR K M CD) : QueryImpl (ccaSpec (CK × CD) M) (OracleComp (kemSpec CK K)) :=
  QueryImpl.add ⟨fun t => (kemSpec CK K).query (Sum.inl t)⟩
    ⟨fun c => do
      let k? ← (kemSpec CK K).query (Sum.inr c.1)
      pure (k?.bind fun k => dem.dec k c.2)⟩

omit [DecidableEq CK] [DecidableEq CD] in
theorem pre_sim (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (sk : SK) {α : Type}
    (oa : OracleComp (ccaSpec (CK × CD) M) α) :
    simulateQ (kem.IND_CCA_preChallengeImpl sk) (simulateQ (bPreImpl dem) oa) =
      simulateQ (decImpl (pkeDec kem dem sk)) oa := by
  refine QueryImpl.simulateQ_simulateQ_eq_of_apply (fun t => ?_) oa
  rcases t with t | c
  · simp only [bPreImpl, decImpl, KEMScheme.IND_CCA_preChallengeImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl]
    erw [simulateQ_spec_query]
    simp
  · simp only [bPreImpl, decImpl, KEMScheme.IND_CCA_preChallengeImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
    erw [simulateQ_bind, simulateQ_spec_query]
    rfl

/-- The post-challenge decryption oracle of the hybrids: the challenge is refused; a ciphertext
with the challenge's KEM part is DEM-decrypted under the challenge key `k`; any other ciphertext
is decrypted normally. -/
def postDec (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (sk : SK) (cs : CK) (k : K)
    (e : CD) (c : CK × CD) : ProbComp (Option M) :=
  if c = (cs, e) then pure none else if c.1 = cs then pure (dem.dec k c.2) else pkeDec kem dem sk c

/-- Post-challenge: the challenge KEM ciphertext is answered with the challenge key. -/
def bPostImpl (dem : DemR K M CD) (cs : CK) (k : K) (e : CD) :
    QueryImpl (ccaSpec (CK × CD) M) (OracleComp (kemSpec CK K)) :=
  QueryImpl.add ⟨fun t => (kemSpec CK K).query (Sum.inl t)⟩
    ⟨fun c => if c = (cs, e) then pure none else if c.1 = cs then pure (dem.dec k c.2) else do
      let k? ← (kemSpec CK K).query (Sum.inr c.1)
      pure (k?.bind fun k => dem.dec k c.2)⟩

theorem post_sim (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (sk : SK) (cs : CK)
    (k : K) (e : CD) {α : Type} (oa : OracleComp (ccaSpec (CK × CD) M) α) :
    simulateQ (kem.IND_CCA_postChallengeImpl sk cs) (simulateQ (bPostImpl dem cs k e) oa) =
      simulateQ (decImpl (postDec kem dem sk cs k e)) oa := by
  refine QueryImpl.simulateQ_simulateQ_eq_of_apply (fun t => ?_) oa
  rcases t with t | c
  · simp only [bPostImpl, decImpl, KEMScheme.IND_CCA_postChallengeImpl, QueryImpl.add_eq_hAdd,
      QueryImpl.add_apply_inl]
    erw [simulateQ_spec_query]
    simp
  · simp only [bPostImpl, decImpl, postDec, KEMScheme.IND_CCA_postChallengeImpl,
      QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
    by_cases h₁ : c = (cs, e)
    · simp only [h₁, ite_true]
      rfl
    · by_cases h₂ : c.1 = cs
      · simp only [h₁, h₂, ite_true, ite_false]
        rfl
      · simp only [h₁, h₂, ite_false]
        erw [simulateQ_bind, simulateQ_spec_query]
        simp only [QueryImpl.add_apply_inr, h₂, ite_false]
        rfl

/-- The KEM IND-CCA game with the bit fixed: the challenge key is real (`true`) or uniform. -/
def kemExp [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK) (B : kem.IND_CCA_Adversary)
    (real : Bool) : ProbComp Bool := do
  let ks ← kem.keygen
  let st ← simulateQ (kem.IND_CCA_preChallengeImpl ks.2) (B.preChallenge ks.1)
  let ck ← kem.encaps ks.1
  let kr ← $ᵗ K
  simulateQ (kem.IND_CCA_postChallengeImpl ks.2 ck.1) (B.postChallenge st ck.1 (if real then ck.2 else kr))

theorem kem_advantage_eq [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK)
    (B : kem.IND_CCA_Adversary) :
    kem.IND_CCA_Advantage ProbCompRuntime.probComp B =
      𝒟[kemExp kem B true].boolDist 𝒟[kemExp kem B false] := by
  rw [KEMScheme.IND_CCA_Advantage, ProbCompRuntime.probComp_evalDist,
    ← evalDist_boolBias_bind_uniformBool]
  congr 1
  refine EvalDistEq.evalDist_eq ?_
  have hc : (do
      let b ← ($ᵗ Bool : ProbComp Bool)
      let z ← if b then kemExp kem B true else kemExp kem B false
      pure (b == z)) = (do
      let b ← ($ᵗ Bool : ProbComp Bool)
      let z ← kemExp kem B b
      pure (b == z)) := by
    refine bind_congr fun b => ?_
    cases b <;> rfl
  rw [hc]
  simp only [KEMScheme.IND_CCA_Game, kemExp, ProbCompRuntime.probComp_liftProbComp, bind_assoc]
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
  refine EvalDistEq.bind_right _ fun ks => ?_
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
  refine EvalDistEq.bind_right _ fun st => ?_
  refine EvalDistEq.bind_right _ fun b => ?_
  rfl

/-- The message of the challenge: the first (`true`) or the second. -/
def pick {α : Type} (c : Bool) (x : M × M × α) : M := if c then x.1 else x.2.1

/-- The scheme's IND-CCA experiment with the challenge bit fixed to `c`. -/
def ccaExp (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) (c : Bool) : ProbComp Bool := do
  let ks ← kem.keygen
  let x ← simulateQ (decImpl (pkeDec kem dem ks.2)) (A.choose ks.1)
  let cs ← pkeEnc kem dem ks.1 (pick c x)
  simulateQ (decImpl fun c' => if c' = cs then pure none else pkeDec kem dem ks.2 c')
    (A.guess x.2.2 cs)

/-- IND-CCA advantage of the KEM/DEM scheme: distance between the two fixed-bit experiments
(equal to the bias of the hidden-bit game, `ccaAdvantage_eq_bias`). -/
noncomputable def ccaAdvantage (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) : ℝ≥0∞ :=
  𝒟[ccaExp kem dem A true].boolDist 𝒟[ccaExp kem dem A false]

theorem ccaAdvantage_eq_bias (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) :
    ccaAdvantage kem dem A = 𝒟[do
      let b ← ($ᵗ Bool : ProbComp Bool)
      let z ← ccaExp kem dem A b
      pure (b == z)].boolBias := by
  rw [ccaAdvantage, ← evalDist_boolBias_bind_uniformBool]
  congr 2
  refine bind_congr fun b => ?_
  cases b <;> rfl

/-- A one-time chosen-ciphertext adversary against the DEM: after the challenge it may ask
for the decryption of any other DEM ciphertext under the challenge key. -/
structure DemAdversary (M CD : Type) where
  /-- State carried to the guess. -/
  State : Type
  /-- Choose two messages. -/
  choose : ProbComp (M × M × State)
  /-- Guess, with a decryption oracle that refuses the challenge. -/
  guess : State → CD → OracleComp (ccaSpec CD M) Bool

/-- The DEM one-time IND-CCA experiment with the bit fixed to `c`. -/
def demExp [SampleableType K] (dem : DemR K M CD) (B : DemAdversary M CD) (c : Bool) :
    ProbComp Bool := do
  let x ← B.choose
  let k ← $ᵗ K
  let e ← dem.enc k (pick c x)
  simulateQ (decImpl fun e' => pure (if e' = e then none else dem.dec k e')) (B.guess x.2.2 e)

/-- One-time IND-CCA advantage of the DEM (for an AEAD: implied by one-time IND-CPA plus
ciphertext integrity). -/
noncomputable def demAdvantage [SampleableType K] (dem : DemR K M CD) (B : DemAdversary M CD) :
    ℝ≥0∞ :=
  𝒟[demExp dem B true].boolDist 𝒟[demExp dem B false]

/-- The hybrid: the challenge is DEM-encrypted under the encapsulated key (`real`) or a uniform
one, and decryption queries sharing the challenge's KEM part use that key. -/
def world [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) (real c : Bool) : ProbComp Bool := do
  let ks ← kem.keygen
  let x ← simulateQ (decImpl (pkeDec kem dem ks.2)) (A.choose ks.1)
  let ck ← kem.encaps ks.1
  let kr ← $ᵗ K
  let e ← dem.enc (if real then ck.2 else kr) (pick c x)
  simulateQ (decImpl (postDec kem dem ks.2 ck.1 (if real then ck.2 else kr) e))
    (A.guess x.2.2 (ck.1, e))

/-- The KEM adversary for message `c`: it answers decryption queries with its decapsulation
oracle and DEM-encrypts the chosen message under the challenge key. -/
def kemRed (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) (c : Bool) : kem.IND_CCA_Adversary where
  State := M × M × A.State
  preChallenge pk := simulateQ (bPreImpl dem) (A.choose pk)
  postChallenge st cs k := do
    let e ← (liftM (dem.enc k (pick c st)) : OracleComp (kemSpec CK K) CD)
    simulateQ (bPostImpl dem cs k e) (A.guess st.2.2 (cs, e))

theorem kemExp_kemRed [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK)
    (dem : DemR K M CD) (A : CCAAdversary PK M (CK × CD)) (real c : Bool) :
    kemExp kem (kemRed kem dem A c) real = world kem dem A real c := by
  simp only [kemExp, world, kemRed, pre_sim]
  refine bind_congr fun ks => bind_congr fun x => bind_congr fun ck => bind_congr fun kr => ?_
  simp only [KEMScheme.IND_CCA_postChallengeImpl]
  erw [simulateQ_bind, sim_lift]
  refine bind_congr fun e => ?_
  exact post_sim kem dem ks.2 ck.1 _ e _

/-- The DEM adversary: it plays the KEM part itself, with the secret key, and forwards
decryption queries sharing the challenge's KEM part to its DEM oracle. -/
def demRed (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) : DemAdversary M CD where
  State := SK × CK × A.State
  choose := do
    let ks ← kem.keygen
    let x ← simulateQ (decImpl (pkeDec kem dem ks.2)) (A.choose ks.1)
    let ck ← kem.encaps ks.1
    pure (x.1, x.2.1, ks.2, ck.1, x.2.2)
  guess st e := simulateQ (QueryImpl.add ⟨fun t => (ccaSpec CD M).query (Sum.inl t)⟩
      ⟨fun (ct : CK × CD) => if ct.1 = st.2.1 then
        (liftM ((ccaSpec CD M).query (Sum.inr ct.2)) : OracleComp (ccaSpec CD M) (Option M)) else
        (liftM (pkeDec kem dem st.1 ct) : OracleComp (ccaSpec CD M) (Option M))⟩) (A.guess st.2.2 (st.2.1, e))

theorem demExp_demRed [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK)
    (dem : DemR K M CD) (A : CCAAdversary PK M (CK × CD)) (c : Bool) :
    demExp dem (demRed kem dem A) c = world kem dem A false c := by
  simp only [demExp, world, demRed, bind_assoc, pure_bind]
  refine bind_congr fun ks => bind_congr fun x => bind_congr fun ck => bind_congr fun kr => ?_
  refine bind_congr fun e => ?_
  simp only [ite_false, Bool.false_eq_true]
  refine QueryImpl.simulateQ_simulateQ_eq_of_apply (fun t => ?_) _
  rcases t with t | ct
  · simp only [decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl]
    erw [simulateQ_spec_query]
    simp
  · simp only [decImpl, postDec, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
    by_cases h₂ : ct.1 = ck.1
    · simp only [h₂, ite_true]
      erw [simulateQ_spec_query]
      by_cases h₁ : ct.2 = e
      · simp [h₁, Prod.ext_iff, h₂]
      · simp [h₁, Prod.ext_iff, h₂]
    · have h₁ : ¬ct = (ck.1, e) := fun h => h₂ (by rw [h])
      simp only [h₂, h₁, ite_false]
      rw [← QueryImpl.add_eq_hAdd]
      exact sim_lift _ _

/-- Perfect KEM correctness on honestly generated keys and encapsulations. -/
def KemCorrect (kem : KEMScheme ProbComp K PK SK CK) : Prop :=
  ∀ ks ∈ support kem.keygen, ∀ ck ∈ support (kem.encaps ks.1), kem.decaps ks.2 ck.1 = pure (some ck.2)

/-- When the challenge decapsulates correctly, the game's decryption oracle is the hybrid's. -/
theorem handler_eq (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (ks : PK × SK)
    (ck : CK × K) (e : CD) (hgood : kem.decaps ks.2 ck.1 = pure (some ck.2)) :
    (fun c' => if c' = (ck.1, e) then pure none else pkeDec kem dem ks.2 c') =
      postDec kem dem ks.2 ck.1 ck.2 e := by
  funext ct
  by_cases h₁ : ct = (ck.1, e)
  · simp [h₁, postDec]
  · by_cases h₂ : ct.1 = ck.1
    · simp [h₁, h₂, pkeDec, postDec, hgood]
    · simp [h₁, h₂, postDec]

theorem ccaExp_eq_world [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK)
    (dem : DemR K M CD) (A : CCAAdversary PK M (CK × CD)) (hcorr : KemCorrect kem) (c : Bool) :
    ccaExp kem dem A c =ᵈ world kem dem A true c := by
  simp only [ccaExp, world, pkeEnc, ite_true, bind_assoc, pure_bind]
  refine OracleComp.EvalDistEq.bind_congr_of_support _ fun ks hks => ?_
  refine EvalDistEq.bind_right _ fun x => ?_
  refine OracleComp.EvalDistEq.bind_congr_of_support _ fun ck hck => ?_
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_const _ _).symm
  refine EvalDistEq.bind_right _ fun e => ?_
  rw [congrArg decImpl (handler_eq kem dem ks ck e (hcorr ks hks ck hck))]

open Classical in
/-- The KEM's decryption-failure experiment: an honest encapsulation does not decapsulate to its
key. Its probability of `true` is the correctness error δ. -/
noncomputable def kemFail (kem : KEMScheme ProbComp K PK SK CK) : ProbComp Bool := do
  let ks ← kem.keygen
  let ck ← kem.encaps ks.1
  pure (decide (kem.decaps ks.2 ck.1 ≠ pure (some ck.2)))

/-- The real-key hybrid is the game up to the correctness error. -/
theorem ccaExp_world_le [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK)
    (dem : DemR K M CD) (A : CCAAdversary PK M (CK × CD)) (c : Bool) :
    𝒟[ccaExp kem dem A c].boolDist 𝒟[world kem dem A true c] ≤ 𝒟[kemFail kem] {true} := by
  classical
  let G : PK × SK → M × M × A.State → CK × K → ProbComp Bool := fun ks x ck => do
    let e ← dem.enc ck.2 (pick c x)
    simulateQ (decImpl (postDec kem dem ks.2 ck.1 ck.2 e)) (A.guess x.2.2 (ck.1, e))
  let F : PK × SK → M × M × A.State → CK × K → ProbComp Bool := fun ks x ck => do
    let e ← dem.enc ck.2 (pick c x)
    simulateQ (decImpl fun c' => if c' = (ck.1, e) then pure none else pkeDec kem dem ks.2 c')
      (A.guess x.2.2 (ck.1, e))
  let Bd : PK × SK → CK × K → ProbComp Bool := fun ks ck =>
    pure (decide (kem.decaps ks.2 ck.1 ≠ pure (some ck.2)))
  have hc : ccaExp kem dem A c = (do
      let ks ← kem.keygen
      let x ← simulateQ (decImpl (pkeDec kem dem ks.2)) (A.choose ks.1)
      let ck ← kem.encaps ks.1
      F ks x ck) := by
    simp only [ccaExp, pkeEnc, bind_assoc, pure_bind, F]
  have hw : world kem dem A true c =ᵈ (do
      let ks ← kem.keygen
      let x ← simulateQ (decImpl (pkeDec kem dem ks.2)) (A.choose ks.1)
      let ck ← kem.encaps ks.1
      G ks x ck) := by
    simp only [world, ite_true, G]
    refine EvalDistEq.bind_right _ fun ks => EvalDistEq.bind_right _ fun x =>
      EvalDistEq.bind_right _ fun ck => OracleComp.EvalDistEq.bind_const _ _
  have hf : kemFail kem =ᵈ (do
      let ks ← kem.keygen
      let x ← simulateQ (decImpl (pkeDec kem dem ks.2)) (A.choose ks.1)
      let ck ← kem.encaps ks.1
      Bd ks ck) := by
    simp only [kemFail, Bd]
    refine EvalDistEq.bind_right _ fun ks => (OracleComp.EvalDistEq.bind_const _ _).symm
  have step : ∀ (ks : PK × SK) (x : M × M × A.State) (ck : CK × K), ∀ (P Q : ProbComp Bool),
      (kem.decaps ks.2 ck.1 = pure (some ck.2) → P = Q) →
      𝒟[P] {true} ≤ 𝒟[Q] {true} + 𝒟[Bd ks ck] {true} := by
    intro ks x ck P Q hPQ
    by_cases hg : kem.decaps ks.2 ck.1 = pure (some ck.2)
    · rw [hPQ hg]
      exact le_self_add
    · have : 𝒟[Bd ks ck] {true} = 1 := by simp [Bd, hg]
      rw [this]
      exact prob_le_one.trans le_add_self
  rw [hc, hw.evalDist_eq, hf.evalDist_eq, Measure.boolDist, ENNReal.absDiff_le_iff]
  constructor
  · refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun ks _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun x _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun ck _ => ?_
    exact step ks x ck _ _ fun hg => by simp only [F, G, congrArg decImpl (handler_eq kem dem ks ck _ hg)]
  · refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun ks _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun x _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun ck _ => ?_
    exact step ks x ck _ _ fun hg => by simp only [F, G, congrArg decImpl (handler_eq kem dem ks ck _ hg)]

/-- **KEM/DEM IND-CCA.** With a perfectly correct KEM, the IND-CCA advantage against the
KEM/DEM scheme is at most two KEM IND-CCA advantages plus one one-time DEM IND-CCA advantage. -/
theorem cca_le [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) (hcorr : KemCorrect kem) :
    ccaAdvantage kem dem A ≤
      kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemRed kem dem A true) +
        demAdvantage dem (demRed kem dem A) +
        kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemRed kem dem A false) := by
  rw [ccaAdvantage, (ccaExp_eq_world kem dem A hcorr true).evalDist_eq,
    (ccaExp_eq_world kem dem A hcorr false).evalDist_eq, kem_advantage_eq, kem_advantage_eq,
    demAdvantage, demExp_demRed, demExp_demRed, kemExp_kemRed, kemExp_kemRed, kemExp_kemRed,
    kemExp_kemRed, Measure.boolDist_comm 𝒟[world kem dem A true false]]
  exact (Measure.boolDist_triangle _ 𝒟[world kem dem A false false] _).trans
    (add_le_add (Measure.boolDist_triangle _ _ _) le_rfl)

/-- **KEM/DEM IND-CCA with a δ-correct KEM.** As `cca_le`, plus twice the correctness error
`𝒟[kemFail kem] {true}`. -/
theorem cca_le_fail [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : CCAAdversary PK M (CK × CD)) :
    ccaAdvantage kem dem A ≤
      𝒟[kemFail kem] {true} +
        kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemRed kem dem A true) +
        demAdvantage dem (demRed kem dem A) +
        kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemRed kem dem A false) +
        𝒟[kemFail kem] {true} := by
  rw [ccaAdvantage, kem_advantage_eq, kem_advantage_eq, demAdvantage, demExp_demRed,
    demExp_demRed, kemExp_kemRed, kemExp_kemRed, kemExp_kemRed, kemExp_kemRed,
    Measure.boolDist_comm 𝒟[world kem dem A true false]]
  have h1 := ccaExp_world_le kem dem A true
  have h2 := ccaExp_world_le kem dem A false
  rw [Measure.boolDist_comm] at h2
  calc _ ≤ 𝒟[ccaExp kem dem A true].boolDist 𝒟[world kem dem A true true] +
        𝒟[world kem dem A true true].boolDist 𝒟[world kem dem A false true] +
        𝒟[world kem dem A false true].boolDist 𝒟[world kem dem A false false] +
        𝒟[world kem dem A false false].boolDist 𝒟[world kem dem A true false] +
        𝒟[world kem dem A true false].boolDist 𝒟[ccaExp kem dem A false] := by
        refine (Measure.boolDist_triangle _ 𝒟[world kem dem A true false] _).trans
          (add_le_add ?_ le_rfl)
        refine (Measure.boolDist_triangle _ 𝒟[world kem dem A false false] _).trans
          (add_le_add ?_ le_rfl)
        refine (Measure.boolDist_triangle _ 𝒟[world kem dem A false true] _).trans
          (add_le_add ?_ le_rfl)
        exact Measure.boolDist_triangle _ _ _
    _ ≤ _ := by gcongr

section TzEL

variable {SS Key Nonce Pt CT : Type}

/-- TzEL's DEM with the Poly1305 tag check: decryption returns `none` on a bad tag, as
`decrypt_memo` in `core/src/lib.rs` does. The nonce is derived from key and plaintext. -/
def tzDemR (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) : DemR Key Pt (Nonce × CT) where
  enc k pt := pure (mnon k pt, aead k (mnon k pt) pt)
  dec k c := aeadDec k c.1 c.2

omit [DecidableEq CK] [DecidableEq CD] in
theorem tzKem_correct (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (h : KemCorrect kem) : KemCorrect (NoteEnc.tzKem kem kdf) := by
  intro ks hks ck hck
  simp only [NoteEnc.tzKem, support_bind, support_pure, Set.mem_iUnion,
    Set.mem_singleton_iff] at hks hck ⊢
  obtain ⟨⟨c, ss⟩, hcs, rfl⟩ := hck
  simp [h ks hks (c, ss) hcs]

/-- **TzEL note encryption is IND-CCA**, given a perfectly correct KEM: at most two IND-CCA
advantages of the KEM followed by the KDF, plus one one-time IND-CCA advantage of
derived-nonce ChaCha20-Poly1305. -/
theorem noteEnc_cca_le [DecidableEq Nonce] [DecidableEq CT] [SampleableType Key]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (hcorr : KemCorrect kem) (A : CCAAdversary PK Pt (CK × (Nonce × CT))) :
    ccaAdvantage (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A ≤
      (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A true) +
        demAdvantage (tzDemR mnon aead aeadDec)
          (demRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A) +
        (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A false) :=
  cca_le _ _ A (tzKem_correct kem kdf hcorr)

omit [DecidableEq CK] [DecidableEq CD] in
/-- Applying the KDF after decapsulation does not add decryption failures. -/
theorem kemFail_tzKem_le (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) :
    𝒟[kemFail (NoteEnc.tzKem kem kdf)] {true} ≤ 𝒟[kemFail kem] {true} := by
  classical
  have e : kemFail (NoteEnc.tzKem kem kdf) = (kem.keygen >>= fun ks => kem.encaps ks.1 >>= fun ck =>
      pure (decide ((Option.map kdf <$> kem.decaps ks.2 ck.1) ≠ pure (some (kdf ck.2))))) := by
    simp only [kemFail, NoteEnc.tzKem, bind_assoc, pure_bind, map_eq_bind_pure_comp,
      Function.comp_def]
    exact bind_congr fun ks => bind_congr fun ck => congrArg pure (by congr 1)
  have e' : kemFail kem = (kem.keygen >>= fun ks => kem.encaps ks.1 >>= fun ck =>
      pure (decide (kem.decaps ks.2 ck.1 ≠ pure (some ck.2)))) := rfl
  rw [e, e']
  have h0 : 𝒟[kem.keygen >>= fun (ks : PK × SK) =>
      kem.encaps ks.1 >>= fun _ => (pure false : ProbComp Bool)] {true} = 0 := by
    rw [← prEvent_eq_evalDist_singleton]
    simp
  refine (OracleComp.evalDist_bind_apply_le_add_of_support _ _
    (fun (ks : PK × SK) => kem.encaps ks.1 >>= fun ck =>
      (pure (decide (kem.decaps ks.2 ck.1 ≠ pure (some ck.2))) : ProbComp Bool))
    (fun (ks : PK × SK) => kem.encaps ks.1 >>= fun _ => (pure false : ProbComp Bool))
    (measurableSet_singleton true) fun ks _ =>
      OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ (fun _ => pure false)
        (measurableSet_singleton true) fun ck _ => ?_).trans (by rw [h0, add_zero])
  by_cases hg : kem.decaps ks.2 ck.1 = pure (some ck.2)
  · simp [hg]
  · simp only [hg, ne_eq, not_false_eq_true, decide_true]
    refine prob_le_one.trans ?_
    simp

/-- **TzEL note encryption is IND-CCA with a δ-correct KEM.** As `noteEnc_cca_le`, with the
correctness error of the underlying KEM (FrodoKEM) added twice. -/
theorem noteEnc_cca_le_fail [DecidableEq Nonce] [DecidableEq CT] [SampleableType Key]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (A : CCAAdversary PK Pt (CK × (Nonce × CT))) :
    ccaAdvantage (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A ≤
      𝒟[kemFail kem] {true} +
        (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A true) +
        demAdvantage (tzDemR mnon aead aeadDec)
          (demRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A) +
        (NoteEnc.tzKem kem kdf).IND_CCA_Advantage ProbCompRuntime.probComp
          (kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) A false) +
        𝒟[kemFail kem] {true} := by
  have h := kemFail_tzKem_le kem kdf
  refine (cca_le_fail _ _ A).trans ?_
  exact add_le_add (add_le_add (add_le_add (add_le_add h le_rfl) le_rfl) le_rfl) h

end TzEL

end Tzel.Spec.NoteEncCCA
