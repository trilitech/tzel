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

Limits:
* perfect KEM correctness is a hypothesis; FrodoKEM has a negligible failure probability, which
  this statement does not account for;
* the one-time DEM IND-CCA term is left as an assumption; for an AEAD it follows from IND-CPA
  and ciphertext integrity, a reduction not done here;
* one ciphertext to one recipient; the many-note hybrid (`NoteEncMulti`) is IND-CPA only;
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

theorem ccaExp_eq_world [SampleableType K] (kem : KEMScheme ProbComp K PK SK CK)
    (dem : DemR K M CD) (A : CCAAdversary PK M (CK × CD)) (hcorr : KemCorrect kem) (c : Bool) :
    ccaExp kem dem A c =ᵈ world kem dem A true c := by
  simp only [ccaExp, world, pkeEnc, ite_true, bind_assoc, pure_bind]
  refine OracleComp.EvalDistEq.bind_congr_of_support _ fun ks hks => ?_
  refine EvalDistEq.bind_right _ fun x => ?_
  refine OracleComp.EvalDistEq.bind_congr_of_support _ fun ck hck => ?_
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_const _ _).symm
  refine EvalDistEq.bind_right _ fun e => ?_
  have h : (decImpl fun c' => if c' = (ck.1, e) then pure none else pkeDec kem dem ks.2 c') =
      decImpl (postDec kem dem ks.2 ck.1 ck.2 e) := by
    simp only [decImpl]
    congr 2
    funext ct
    by_cases h₁ : ct = (ck.1, e)
    · simp [h₁, postDec]
    · by_cases h₂ : ct.1 = ck.1
      · simp [h₁, h₂, pkeDec, postDec, hcorr ks hks ck hck]
      · simp [h₁, h₂, postDec]
  rw [h]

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

end TzEL

end Tzel.Spec.NoteEncCCA
