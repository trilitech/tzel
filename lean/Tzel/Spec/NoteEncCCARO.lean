import Tzel.Spec.NoteEncMultiRO
import Tzel.Spec.DemCCA

/-!
# Spec.NoteEncCCARO — note encryption under chosen-ciphertext attack, random-oracle model

The IND-CCA game of `Spec/NoteEncCCA.lean` with `H_mnon` a random oracle that the adversary
queries before and after the challenge, alongside the decryption oracle (`roCcaExp`). The
challenge nonce is `H_mnon(k, m_c)`; decryption uses the posted nonce, as `decrypt_memo` does.

The proof averages the standard-model hops over a uniformly drawn table of `H_mnon`:
* `lazy_eager`: the lazy random oracle from the empty cache is a uniform table (VCV-io proves
  this in a module the project does not build, so it is proved here, by induction);
* `roCcaExp_eager`: the game is the standard game of `fixA g A` (the adversary with `H_mnon`
  answered from `g`) for `mnon = g`, averaged over `g`;
* correctness hops: `ccaExp_world_le` for each table, so the failure term is unchanged;
* KEM hops: `kemExp_kemRedRO_eq`: the KEM IND-CCA game of `kemRedRO`, which simulates
  `H_mnon` lazily with its own cache, is the averaged hybrid world;
* DEM hop (`roDem_le`): `demExp_cpaExp_le` for each table gives two INT-CTXT terms in the
  random-oracle model (`roIntAdvantage`); the remaining rejecting-oracle game, averaged, is the
  random-oracle DEM game of `Spec/NonceRO.lean` (`cpaExp_eager`), bounded there by IND$ and
  `|Key| / |CT|`.

`roCca_le` is the generic bound, `noteEnc_cca_ro_le` the one for TzEL's KEM-then-KDF on base
assumptions. Both need `Key × Pt` finite (`FinEnum`), which holds for TzEL's byte strings.
-/

namespace Tzel.Spec.CCARO

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.NoteEncCCA Tzel.Spec.NonceRO
  Tzel.Spec.NoteEncMulti

variable {Key Pt Nonce CT PK SK CK : Type} [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce]

/-- `H_mnon` answered from the complete table `g`; sampling forwarded. -/
abbrev tab (g : Key × Pt → Nonce) : QueryImpl (RSpec Key Pt Nonce) ProbComp :=
  unifFwdAnswerImpl (QueryImpl.ofFn (spec := HSpec Key Pt Nonce) g)

/-- A uniform table of `H_mnon`. -/
def tableU [FinEnum (Key × Pt)] : ProbComp (Key × Pt → Nonce) :=
  FinEnum.mPi fun _ : Key × Pt => $ᵗ Nonce

/-- The table `g` with the cache's answers on top. -/
def fill (c : Cache Key Pt Nonce) (g : Key × Pt → Nonce) : Key × Pt → Nonce :=
  fun x => (c x).getD (g x)

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem fill_empty (g : Key × Pt → Nonce) : fill ∅ g = g := by
  funext x; simp [fill]

omit [SampleableType Nonce] in
theorem fill_cacheQuery (c : Cache Key Pt Nonce) (x : Key × Pt) (v : Nonce) (hx : c x = none)
    (g : Key × Pt → Nonce) : fill c (Function.update g x v) = fill (c.cacheQuery x v) g := by
  funext y
  by_cases hy : y = x
  · subst hy; simp [fill, hx]
  · simp [fill, hy]

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem tab_query_bind {α : Type} (g : Key × Pt → Nonce) (x : Key × Pt)
    (k : Nonce → OracleComp (RSpec Key Pt Nonce) α) :
    simulateQ (tab g) (liftM ((RSpec Key Pt Nonce).query (Sum.inr x)) >>= k) =
      simulateQ (tab g) (k (g x)) := by
  simp [tab, unifFwdAnswerImpl]
  rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem tab_unif_bind {α : Type} (g : Key × Pt → Nonce) (t : unifSpec.Domain)
    (k : unifSpec.Range t → OracleComp (RSpec Key Pt Nonce) α) :
    simulateQ (tab g) (liftM ((RSpec Key Pt Nonce).query (Sum.inl t)) >>= k) =
      (query t : ProbComp _) >>= fun u => simulateQ (tab g) (k u) := by
  simp [tab, unifFwdAnswerImpl]

theorem lazy_fill [FinEnum (Key × Pt)] {α : Type} (oa : OracleComp (RSpec Key Pt Nonce) α)
    (c : Cache Key Pt Nonce) :
    (simulateQ roImpl oa).run' c =ᵈ (tableU >>= fun g => simulateQ (tab (fill c g)) oa) := by
  induction oa using OracleComp.inductionOn generalizing c with
  | pure a =>
      simp only [simulateQ_pure, StateT.run'_eq, StateT.run_pure, map_pure]
      exact (OracleComp.EvalDistEq.bind_const _ _).symm
  | query_bind t k ih =>
      rcases t with t | x
      · have hl : (simulateQ roImpl (liftM ((RSpec Key Pt Nonce).query (Sum.inl t)) >>= k)).run' c =
            (query t : ProbComp (unifSpec.Range t)) >>= fun u => (simulateQ roImpl (k u)).run' c := by
          rw [simulateQ_bind, StateT.run'_eq, StateT.run_bind]
          simp [roImpl, unif_run]
        rw [hl]
        simp only [tab_unif_bind]
        refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
        exact EvalDistEq.bind_right _ fun u => ih u c
      · have hl : (simulateQ roImpl (liftM ((RSpec Key Pt Nonce).query (Sum.inr x)) >>= k)).run' c =
            (((HSpec Key Pt Nonce).randomOracle x).run c >>= fun w =>
              (simulateQ roImpl (k w.1)).run' w.2) := by
          rw [simulateQ_bind, StateT.run'_eq, StateT.run_bind]
          simp [roImpl, StateT.run'_eq]
        rw [hl, randomOracle.run_eq]
        simp only [tab_query_bind]
        cases hx : c x with
        | some v =>
            simp only [pure_bind]
            refine (ih v c).trans (EvalDistEq.bind_right _ fun g => ?_)
            simp [fill, hx]
        | none =>
            simp only [bind_assoc, pure_bind]
            refine EvalDistEq.trans ?_ ((finEnum_mPi_resample (fun _ : Key × Pt => $ᵗ Nonce) x).bind_left
              fun g => simulateQ (tab (fill c g)) (k (fill c g x)))
            simp only [bind_assoc, pure_bind]
            refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
            refine EvalDistEq.bind_right _ fun v => (ih v _).trans (EvalDistEq.bind_right _ fun g => ?_)
            rw [fill_cacheQuery c x v hx]
            have : fill (c.cacheQuery x v) g x = v := by simp [fill]
            rw [this]

/-- **Lazy sampling is eager sampling:** running against the lazy random oracle from the empty
cache is running against a uniformly drawn table of `H_mnon`. -/
theorem lazy_eager [FinEnum (Key × Pt)] {α : Type} (oa : OracleComp (RSpec Key Pt Nonce) α) :
    (simulateQ roImpl oa).run' ∅ =ᵈ (tableU >>= fun g => simulateQ (tab g) oa) := by
  simpa only [fill_empty] using lazy_fill oa ∅

/-! ## Chosen-ciphertext adversaries with `H_mnon` -/

section CCA

/-- The oracles of a chosen-ciphertext adversary in the random-oracle model: sampling,
decryption of `CTX`, and `H_mnon`. -/
abbrev CSpec (Key Pt Nonce CTX : Type) := ccaSpec CTX Pt + HSpec Key Pt Nonce

/-- An IND-CCA adversary against note encryption with access to `H_mnon`. -/
structure ROCCAAdversary (PK Key Pt Nonce CTX : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- With the decryption oracle and `H_mnon`, choose two plaintexts. -/
  choose : PK → OracleComp (CSpec Key Pt Nonce CTX) (Pt × Pt × State)
  /-- With the decryption oracle (refusing the challenge) and `H_mnon`, guess. -/
  guess : State → CTX → OracleComp (CSpec Key Pt Nonce CTX) Bool

variable {CTX : Type}

/-- Decryption answered by `dec`, inside a program with sampling and `H_mnon`. -/
def inl (dec : CTX → ProbComp (Option Pt)) :
    QueryImpl (CSpec Key Pt Nonce CTX) (OracleComp (RSpec Key Pt Nonce)) :=
  QueryImpl.add (QueryImpl.add ⟨fun t => (RSpec Key Pt Nonce).query (Sum.inl t)⟩
    ⟨fun c => (liftM (dec c) : OracleComp (RSpec Key Pt Nonce) (Option Pt))⟩) ⟨fun x => hq x⟩

/-- `H_mnon` answered from the table `g`; the other queries forwarded. -/
def fixH (g : Key × Pt → Nonce) :
    QueryImpl (CSpec Key Pt Nonce CTX) (OracleComp (ccaSpec CTX Pt)) :=
  QueryImpl.add ⟨fun t => (ccaSpec CTX Pt).query t⟩ ⟨fun x => pure (g x)⟩

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem fixH_liftM (g : Key × Pt → Nonce) {α : Type} (oa : ProbComp α) :
    simulateQ (fixH (CTX := CTX) g) (liftM oa : OracleComp (CSpec Key Pt Nonce CTX) α) =
      (liftM oa : OracleComp (ccaSpec CTX Pt) α) := by
  induction oa using OracleComp.inductionOn with
  | pure a => simp
  | query_bind t k ih =>
      simp only [liftM_bind, simulateQ_bind, ih]
      congr 1

/-- The adversary with `H_mnon` the table `g`: a chosen-ciphertext adversary of
`Spec/NoteEncCCA.lean`. -/
def fixA (g : Key × Pt → Nonce) (A : ROCCAAdversary PK Key Pt Nonce CTX) :
    CCAAdversary PK Pt CTX where
  State := A.State
  choose pk := simulateQ (fixH g) (A.choose pk)
  guess st c := simulateQ (fixH g) (A.guess st c)

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
/-- Inlining decryption and then answering `H_mnon` from a table is answering `H_mnon` from the
table and then decryption. -/
theorem tab_inl (g : Key × Pt → Nonce) (dec : CTX → ProbComp (Option Pt)) {α : Type}
    (oa : OracleComp (CSpec Key Pt Nonce CTX) α) :
    simulateQ (tab g) (simulateQ (inl dec) oa) = simulateQ (decImpl dec) (simulateQ (fixH g) oa) := by
  rw [← QueryImpl.simulateQ_compose]
  refine (QueryImpl.simulateQ_simulateQ_eq_of_apply (fun t => ?_) oa).symm
  rcases t with (t | c) | x
  · simp only [fixH, inl, decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl,
      QueryImpl.apply_compose]
    erw [simulateQ_spec_query]
  · simp only [fixH, inl, decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl,
      QueryImpl.add_apply_inr, QueryImpl.apply_compose]
    erw [simulateQ_spec_query, simulateQ_unifFwdAnswerImpl_liftM]
    simp
  · simp only [fixH, inl, decImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr,
      QueryImpl.apply_compose, simulateQ_pure, hq]
    simp [tab, unifFwdAnswerImpl]
    rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem tab_hq (g : Key × Pt → Nonce) (x : Key × Pt) : simulateQ (tab g) (hq x) = pure (g x) := by
  simp [hq, tab, unifFwdAnswerImpl]
  rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem tab_liftM (g : Key × Pt → Nonce) {α : Type} (oa : ProbComp α) :
    simulateQ (tab g) (liftM oa : OracleComp (RSpec Key Pt Nonce) α) = oa :=
  simulateQ_unifFwdAnswerImpl_liftM _ oa

variable {PK SK CK : Type} [DecidableEq CK] [DecidableEq Nonce] [DecidableEq CT] [Inhabited Nonce]

/-- TzEL's DEM with `H_mnon` the table `g` (`Spec/NoteEncCCA.lean` `tzDemR`). -/
abbrev demG (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (g : Key × Pt → Nonce) : DemR Key Pt (Nonce × CT) :=
  tzDemR (fun k m => g (k, m)) aead aeadDec

/-- Decryption does not use `H_mnon`: the DEM with any table, for its decryption only. -/
abbrev demD (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt) :
    DemR Key Pt (Nonce × CT) :=
  demG aead aeadDec fun _ => default

/-- The IND-CCA experiment in the random-oracle model, as a program querying `H_mnon`. -/
def ccaProg (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (c : Bool) :
    OracleComp (RSpec Key Pt Nonce) Bool := do
  let ks ← (liftM kem.keygen : OracleComp (RSpec Key Pt Nonce) _)
  let x ← simulateQ (inl (pkeDec kem (demD aead aeadDec) ks.2)) (A.choose ks.1)
  let ck ← (liftM (kem.encaps ks.1) : OracleComp (RSpec Key Pt Nonce) _)
  let n ← hq (ck.2, pick c x)
  let cs := (ck.1, (n, aead ck.2 n (pick c x)))
  simulateQ (inl fun c' => if c' = cs then pure none else pkeDec kem (demD aead aeadDec) ks.2 c')
    (A.guess x.2.2 cs)

/-- **IND-CCA experiment of TzEL note encryption in the random-oracle model**, bit `c`: the
adversary has the decryption oracle and `H_mnon` throughout, the challenge nonce is
`H_mnon(k, m_c)`. -/
def roCcaExp (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (c : Bool) : ProbComp Bool :=
  (simulateQ roImpl (ccaProg kem aead aeadDec A c)).run' ∅

/-- IND-CCA advantage in the random-oracle model. -/
noncomputable def roCcaAdvantage (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) : ℝ≥0∞ :=
  𝒟[roCcaExp kem aead aeadDec A true].boolDist 𝒟[roCcaExp kem aead aeadDec A false]

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem tab_ccaProg (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (c : Bool) (g : Key × Pt → Nonce) :
    simulateQ (tab g) (ccaProg kem aead aeadDec A c) =
      ccaExp kem (demG aead aeadDec g) (fixA g A) c := by
  simp only [ccaProg, ccaExp, simulateQ_bind, tab_liftM, tab_inl, tab_hq, pure_bind, pkeEnc,
    bind_assoc, fixA]
  rfl

theorem roCcaExp_eager [FinEnum (Key × Pt)] (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (c : Bool) :
    roCcaExp kem aead aeadDec A c =ᵈ
      (tableU >>= fun g => ccaExp kem (demG aead aeadDec g) (fixA g A) c) := by
  refine (lazy_eager _).trans ?_
  simp only [tab_ccaProg]
  exact EvalDistEq.rfl

/-! ### Averaging over the table -/

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [DecidableEq CK]
  [DecidableEq Nonce] [DecidableEq CT] [Inhabited Nonce] in
/-- Games within a failure probability, pointwise, stay within it after a common first draw. -/
theorem avg_le {T : Type} (μ : ProbComp T) (F G H : T → ProbComp Bool)
    (h : ∀ t, 𝒟[F t].boolDist 𝒟[G t] ≤ 𝒟[H t] {true}) :
    𝒟[μ >>= F].boolDist 𝒟[μ >>= G] ≤ 𝒟[μ >>= H] {true} := by
  rw [Measure.boolDist, ENNReal.absDiff_le_iff]
  constructor
  · refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun t _ => ?_
    exact (ENNReal.absDiff_le_iff.mp (h t)).1
  · refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun t _ => ?_
    exact (ENNReal.absDiff_le_iff.mp (h t)).2

/-! ### The KEM reduction, simulating `H_mnon` lazily -/

/-- A stateless handler, keeping the cache. -/
def keep {ι : Type} {spec : OracleSpec ι} {m : Type → Type} [Monad m] (h : QueryImpl spec m) :
    QueryImpl spec (StateT (Cache Key Pt Nonce) m) :=
  ⟨fun t => StateT.mk fun s => (fun r => (r, s)) <$> h t⟩

/-- `H_mnon` as a lazy random oracle inside another oracle computation. -/
def roPart (CK : Type) :
    QueryImpl (HSpec Key Pt Nonce) (StateT (Cache Key Pt Nonce) (OracleComp (kemSpec CK Key))) :=
  ⟨fun x => StateT.mk fun s =>
    (liftM (((HSpec Key Pt Nonce).randomOracle x).run s) : OracleComp (kemSpec CK Key) _)⟩

/-- The KEM reduction's oracles before the challenge. -/
def preH (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt) :
    QueryImpl (CSpec Key Pt Nonce (CK × (Nonce × CT)))
      (StateT (Cache Key Pt Nonce) (OracleComp (kemSpec CK Key))) :=
  QueryImpl.add (keep (Key := Key) (Pt := Pt) (Nonce := Nonce) (bPreImpl (CK := CK) (demD aead aeadDec)))
    (roPart (Key := Key) (Pt := Pt) (Nonce := Nonce) CK)

/-- The KEM reduction's oracles after the challenge `(cs, e)` with key `k`. -/
def postH (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt) (cs : CK)
    (k : Key) (e : Nonce × CT) :
    QueryImpl (CSpec Key Pt Nonce (CK × (Nonce × CT)))
      (StateT (Cache Key Pt Nonce) (OracleComp (kemSpec CK Key))) :=
  QueryImpl.add (keep (Key := Key) (Pt := Pt) (Nonce := Nonce) (bPostImpl (demD aead aeadDec) cs k e))
    (roPart (Key := Key) (Pt := Pt) (Nonce := Nonce) CK)

/-- The KEM IND-CCA adversary for message `c`: it runs the adversary, answers decryption with its
decapsulation oracle (`Spec/NoteEncCCA.lean` `kemRed`), simulates `H_mnon` lazily, and encrypts
the chosen message under the challenge key with nonce `H_mnon(key, m_c)`. -/
def kemRedRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (c : Bool) :
    kem.IND_CCA_Adversary where
  State := (Pt × Pt × A.State) × Cache Key Pt Nonce
  preChallenge pk :=
    (simulateQ (preH aead aeadDec) (A.choose pk)).run ∅
  postChallenge st cs k := do
    let w ← (liftM (((HSpec Key Pt Nonce).randomOracle (k, pick c st.1)).run st.2) :
      OracleComp (kemSpec CK Key) _)
    (simulateQ (postH aead aeadDec cs k (w.1, aead k w.1 (pick c st.1)))
      (A.guess st.1.2.2 (cs, (w.1, aead k w.1 (pick c st.1))))).run' w.2

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [DecidableEq CK]
  [DecidableEq Nonce] [DecidableEq CT] [Inhabited Nonce] in
/-- Simulating the inner oracle of a stateful run commutes with the run. -/
theorem sim_run_comm {ι ι' σ α : Type} {spec : OracleSpec ι} {spec' : OracleSpec ι'}
    (O : QueryImpl spec' ProbComp) (h : QueryImpl spec (StateT σ (OracleComp spec')))
    (oa : OracleComp spec α) (s : σ) :
    simulateQ O ((simulateQ h oa).run s) =
      (simulateQ (⟨fun t => StateT.mk fun s => simulateQ O ((h t).run s)⟩ :
        QueryImpl spec (StateT σ ProbComp)) oa).run s := by
  induction oa using OracleComp.inductionOn generalizing s with
  | pure a => simp
  | query_bind t k ih =>
      simp only [simulateQ_bind, simulateQ_spec_query, StateT.run_bind]
      exact bind_congr fun p => ih p.1 p.2

omit [DecidableEq CK] [DecidableEq Nonce] [DecidableEq CT] in
theorem pre_run (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (sk : SK) {α : Type}
    (oa : OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))) α) (s : Cache Key Pt Nonce) :
    simulateQ (kem.IND_CCA_preChallengeImpl sk) ((simulateQ (preH aead aeadDec) oa).run s) =
      (simulateQ roImpl (simulateQ (inl (pkeDec kem (demD aead aeadDec) sk)) oa)).run s := by
  refine (sim_run_comm (kem.IND_CCA_preChallengeImpl sk) (preH aead aeadDec) oa s).trans ?_
  rw [← QueryImpl.simulateQ_compose]
  congr 2
  refine QueryImpl.ext fun t => StateT.ext fun s => ?_
  rcases t with (t | c) | x
  · simp only [preH, keep, bPreImpl, inl, QueryImpl.add_apply_inl, QueryImpl.apply_compose,
      StateT.run_mk, QueryImpl.add_eq_hAdd]
    erw [simulateQ_map, simulateQ_spec_query, simulateQ_spec_query]
    simp [roImpl, unif_run, KEMScheme.IND_CCA_preChallengeImpl]
    rfl
  · simp only [preH, keep, bPreImpl, inl, QueryImpl.add_apply_inl, QueryImpl.add_apply_inr,
      QueryImpl.apply_compose, StateT.run_mk, QueryImpl.add_eq_hAdd]
    erw [simulateQ_map, simulateQ_bind, simulateQ_spec_query, roSim.run_liftM]
    simp only [KEMScheme.IND_CCA_preChallengeImpl, pkeDec, map_eq_bind_pure_comp, bind_assoc,
      pure_bind, Function.comp]
    rfl
  · change simulateQ (kem.IND_CCA_preChallengeImpl sk)
      (liftM (((HSpec Key Pt Nonce).randomOracle x).run s) : OracleComp (kemSpec CK Key) _) =
        (simulateQ roImpl (hq x)).run s
    erw [sim_lift, hq_run]

theorem post_run (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (sk : SK) (cs : CK) (k : Key) (e : Nonce × CT)
    {α : Type} (oa : OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))) α)
    (s : Cache Key Pt Nonce) :
    simulateQ (kem.IND_CCA_postChallengeImpl sk cs) ((simulateQ (postH aead aeadDec cs k e) oa).run s) =
      (simulateQ roImpl (simulateQ (inl (postDec kem (demD aead aeadDec) sk cs k e)) oa)).run s := by
  refine (sim_run_comm (kem.IND_CCA_postChallengeImpl sk cs) (postH aead aeadDec cs k e) oa s).trans ?_
  rw [← QueryImpl.simulateQ_compose]
  congr 2
  refine QueryImpl.ext fun t => StateT.ext fun s => ?_
  rcases t with (t | c) | x
  · simp only [postH, keep, bPostImpl, inl, QueryImpl.add_apply_inl, QueryImpl.apply_compose,
      StateT.run_mk, QueryImpl.add_eq_hAdd]
    erw [simulateQ_map, simulateQ_spec_query, simulateQ_spec_query]
    simp [roImpl, unif_run, KEMScheme.IND_CCA_postChallengeImpl]
    rfl
  · simp only [postH, keep, bPostImpl, inl, QueryImpl.add_apply_inl, QueryImpl.add_apply_inr,
      QueryImpl.apply_compose, StateT.run_mk, QueryImpl.add_eq_hAdd]
    erw [roSim.run_liftM]
    simp only [postDec]
    by_cases h₁ : c = (cs, e)
    · simp only [h₁, ite_true]
      simp
      rfl
    · by_cases h₂ : c.1 = cs
      · simp only [h₁, h₂, ite_true, ite_false]
        simp
        rfl
      · simp only [h₁, h₂, ite_false]
        erw [simulateQ_map, simulateQ_bind, simulateQ_spec_query]
        simp only [KEMScheme.IND_CCA_postChallengeImpl, pkeDec, map_eq_bind_pure_comp, bind_assoc,
          pure_bind, Function.comp]
        show (if c.1 = cs then pure none else kem.decaps sk c.1) >>= _ = _
        rw [ite_eq_right_iff.mpr (fun h => absurd h h₂)]
        refine bind_congr fun x => ?_
        erw [simulateQ_pure, pure_bind]
        rfl
  · change simulateQ (kem.IND_CCA_postChallengeImpl sk cs)
      (liftM (((HSpec Key Pt Nonce).randomOracle x).run s) : OracleComp (kemSpec CK Key) _) =
        (simulateQ roImpl (hq x)).run s
    erw [sim_lift, hq_run]

omit [DecidableEq CK] [DecidableEq Nonce] [DecidableEq CT] [Inhabited Nonce] in
theorem ro_liftM_run {α : Type} (oa : ProbComp α) (s : Cache Key Pt Nonce) :
    (simulateQ roImpl (liftM oa : OracleComp (RSpec Key Pt Nonce) α)).run s =
      (fun a => (a, s)) <$> oa := by
  erw [roSim.run_liftM]

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [DecidableEq Nonce] [DecidableEq CT]
  [Inhabited Nonce] in
theorem post_liftM (kem : KEMScheme ProbComp Key PK SK CK) (sk : SK) (cs : CK) {α : Type}
    (oa : ProbComp α) :
    simulateQ (kem.IND_CCA_postChallengeImpl sk cs) (liftM oa : OracleComp (kemSpec CK Key) α) =
      oa := by
  erw [sim_lift]

variable [SampleableType Key]

/-- The hybrid world of `Spec/NoteEncCCA.lean` (`world`) after key generation, as a program
querying `H_mnon`. -/
def worldProg (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (real c : Bool) (ks : PK × SK) :
    OracleComp (RSpec Key Pt Nonce) Bool := do
  let x ← simulateQ (inl (pkeDec kem (demD aead aeadDec) ks.2)) (A.choose ks.1)
  let ck ← (liftM (kem.encaps ks.1) : OracleComp (RSpec Key Pt Nonce) _)
  let kr ← (liftM ($ᵗ Key) : OracleComp (RSpec Key Pt Nonce) _)
  let n ← hq (if real then ck.2 else kr, pick c x)
  simulateQ (inl (postDec kem (demD aead aeadDec) ks.2 ck.1 (if real then ck.2 else kr)
      (n, aead (if real then ck.2 else kr) n (pick c x))))
    (A.guess x.2.2 (ck.1, (n, aead (if real then ck.2 else kr) n (pick c x))))

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem tab_worldProg (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (real c : Bool)
    (g : Key × Pt → Nonce) :
    (kem.keygen >>= fun ks => simulateQ (tab g) (worldProg kem aead aeadDec A real c ks)) =
      world kem (demG aead aeadDec g) (fixA g A) real c := by
  simp only [worldProg, world, simulateQ_bind, tab_liftM, tab_inl, tab_hq, pure_bind, fixA]
  rfl

theorem kemExp_kemRedRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (real c : Bool) :
    kemExp kem (kemRedRO kem aead aeadDec A c) real =
      (kem.keygen >>= fun ks => (simulateQ roImpl (worldProg kem aead aeadDec A real c ks)).run' ∅) := by
  simp only [kemExp, kemRedRO]
  refine bind_congr fun ks => ?_
  rw [pre_run]
  simp only [worldProg, StateT.run'_eq, simulateQ_bind, StateT.run_bind, map_bind]
  refine bind_congr fun z => ?_
  simp only [ro_liftM_run, hq_run, bind_map_left]
  refine bind_congr fun ck => bind_congr fun kr => ?_
  erw [simulateQ_bind, post_liftM]
  refine bind_congr fun w => ?_
  erw [simulateQ_map]
  rw [post_run]

/-- **KEM step.** The KEM IND-CCA game of the lazy reduction is the hybrid world averaged over
the table of `H_mnon`. -/
theorem kemExp_kemRedRO_eq [FinEnum (Key × Pt)] (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (real c : Bool) :
    kemExp kem (kemRedRO kem aead aeadDec A c) real =ᵈ
      (tableU >>= fun g => world kem (demG aead aeadDec g) (fixA g A) real c) := by
  rw [kemExp_kemRedRO]
  refine (EvalDistEq.bind_right _ fun ks => lazy_eager _).trans ?_
  refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
  refine EvalDistEq.bind_right _ fun g => ?_
  rw [← tab_worldProg]

end CCA

/-! ## The DEM step in the random-oracle model -/

section Dem

variable {CD : Type}

/-- A one-time chosen-ciphertext adversary against the DEM with access to `H_mnon`. -/
structure RODemCCAAdversary (Key Pt Nonce CD : Type) where
  /-- State carried to the guess. -/
  State : Type
  /-- Choose two plaintexts. -/
  choose : OracleComp (RSpec Key Pt Nonce) (Pt × Pt × State)
  /-- Guess, with a decryption oracle that refuses the challenge, and `H_mnon`. -/
  guess : State → CD → OracleComp (CSpec Key Pt Nonce CD) Bool

/-- The DEM adversary with `H_mnon` the table `g`. -/
def fixD (g : Key × Pt → Nonce) (B : RODemCCAAdversary Key Pt Nonce CD) : DemAdversary Pt CD where
  State := B.State
  choose := simulateQ (tab g) B.choose
  guess st e := simulateQ (fixH g) (B.guess st e)

variable [DecidableEq Nonce] [DecidableEq CT] [FinEnum (Key × Pt)] [SampleableType Key]

/-- **One-time INT-CTXT of TzEL's DEM in the random-oracle model**: the probability that the
adversary, with `H_mnon` a random oracle (drawn as a uniform table), submits a valid decryption
query other than the challenge (`Spec/DemCCA.lean` `forgeExp`). -/
noncomputable def roIntAdvantage (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (B : RODemCCAAdversary Key Pt Nonce (Nonce × CT))
    (c : Bool) : ℝ≥0∞ :=
  𝒟[tableU >>= fun g => forgeExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) c] {true}

/-- The DEM adversary as a derived-nonce DEM adversary of `Spec/NonceRO.lean`: it answers its
decryption queries with `none`. -/
def cpaRO (B : RODemCCAAdversary Key Pt Nonce (Nonce × CT)) : RODemAdversary Key Pt Nonce CT where
  State := B.State
  choose := B.choose
  guess st e := simulateQ (inl fun _ => pure none) (B.guess st e)

omit [DecidableEq Nonce] [DecidableEq CT] in
/-- The rejecting-oracle experiment, averaged over the table, is the random-oracle DEM game of
`Spec/NonceRO.lean`. -/
theorem cpaExp_eager (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (B : RODemCCAAdversary Key Pt Nonce (Nonce × CT)) (c : Bool) :
    (tableU >>= fun g => cpaExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) c) =ᵈ
      NonceRO.demExp aead (cpaRO B) c := by
  have hl : NonceRO.demExp aead (cpaRO B) c = ($ᵗ Key >>= fun k =>
      (simulateQ roImpl (do
        let x ← B.choose
        let n ← hq (k, pick c x)
        simulateQ (inl fun _ => pure none) (B.guess x.2.2 (n, aead k n (pick c x))))).run' ∅) := by
    simp only [NonceRO.demExp, roReal, NonceRO.demRed, cpaRO]
    refine bind_congr fun k => ?_
    simp only [StateT.run'_eq, simulateQ_bind, simulateQ_pure, StateT.run_bind, StateT.run_pure,
      map_bind, bind_assoc, pure_bind, hq_run, pick]
  rw [hl]
  refine EvalDistEq.trans ?_ (EvalDistEq.bind_right _ fun k => (lazy_eager _).symm)
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
  refine EvalDistEq.bind_right _ fun g => ?_
  simp only [cpaExp, fixD, simulateQ_bind, tab_hq, pure_bind, tab_inl, tzDemR]
  exact OracleComp.EvalDistEq.bind_bind_swap _ _ _

/-- **DEM step in the random-oracle model.** Averaged over the table of `H_mnon`, the DEM
IND-CCA distance is at most two random-oracle INT-CTXT terms plus the random-oracle DEM
IND-CPA advantage of `Spec/NonceRO.lean`. -/
theorem roDem_le (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (B : RODemCCAAdversary Key Pt Nonce (Nonce × CT)) :
    𝒟[tableU >>= fun g => demExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) true].boolDist
      𝒟[tableU >>= fun g => demExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) false] ≤
      roIntAdvantage aead aeadDec B true + NonceRO.demAdvantage aead (cpaRO B) +
        roIntAdvantage aead aeadDec B false := by
  have h1 := avg_le tableU
    (fun g => demExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) true)
    (fun g => cpaExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) true)
    (fun g => forgeExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) true)
    fun g => demExp_cpaExp_le _ _ true
  have h2 := avg_le tableU
    (fun g => demExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) false)
    (fun g => cpaExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) false)
    (fun g => forgeExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) false)
    fun g => demExp_cpaExp_le _ _ false
  rw [Measure.boolDist_comm] at h2
  rw [NonceRO.demAdvantage, ← (cpaExp_eager aead aeadDec B true).evalDist_eq,
    ← (cpaExp_eager aead aeadDec B false).evalDist_eq]
  refine (Measure.boolDist_triangle _ 𝒟[tableU >>= fun g =>
    cpaExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) false] _).trans
    (add_le_add ((Measure.boolDist_triangle _ _ _).trans (add_le_add h1 le_rfl)) h2)

end Dem

/-! ## Note encryption under chosen-ciphertext attack, random-oracle model -/

section Main

variable {PK SK CK : Type} [DecidableEq CK] [DecidableEq Nonce] [DecidableEq CT] [Inhabited Nonce]

/-- The DEM adversary's oracles: ciphertexts with the challenge's KEM part go to the DEM
decryption oracle, others it decrypts itself with the secret key; `H_mnon` forwarded. -/
def routeH (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (sk : SK) (cs : CK) :
    QueryImpl (CSpec Key Pt Nonce (CK × (Nonce × CT)))
      (OracleComp (CSpec Key Pt Nonce (Nonce × CT))) :=
  QueryImpl.add (QueryImpl.add
    ⟨fun t => (CSpec Key Pt Nonce (Nonce × CT)).query (Sum.inl (Sum.inl t))⟩
    ⟨fun ct => if ct.1 = cs then (CSpec Key Pt Nonce (Nonce × CT)).query (Sum.inl (Sum.inr ct.2))
      else (liftM (pkeDec kem (demD aead aeadDec) sk ct) :
        OracleComp (CSpec Key Pt Nonce (Nonce × CT)) _)⟩)
    ⟨fun x => (CSpec Key Pt Nonce (Nonce × CT)).query (Sum.inr x)⟩

/-- The DEM adversary (`Spec/NoteEncCCA.lean` `demRed`) with `H_mnon`: it plays the KEM part
itself and forwards the adversary's `H_mnon` queries. -/
def demRedRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) :
    RODemCCAAdversary Key Pt Nonce (Nonce × CT) where
  State := SK × CK × A.State
  choose := do
    let ks ← (liftM kem.keygen : OracleComp (RSpec Key Pt Nonce) _)
    let x ← simulateQ (inl (pkeDec kem (demD aead aeadDec) ks.2)) (A.choose ks.1)
    let ck ← (liftM (kem.encaps ks.1) : OracleComp (RSpec Key Pt Nonce) _)
    pure (x.1, x.2.1, ks.2, ck.1, x.2.2)
  guess st e := simulateQ (routeH kem aead aeadDec st.1 st.2.1) (A.guess st.2.2 (st.2.1, e))

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [DecidableEq Nonce]
  [DecidableEq CT] in
theorem fixD_demRedRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) (g : Key × Pt → Nonce) :
    fixD g (demRedRO kem aead aeadDec A) = demRed kem (demG aead aeadDec g) (fixA g A) := by
  simp only [fixD, demRedRO, NoteEncCCA.demRed, fixA, simulateQ_bind, tab_liftM, tab_inl,
    simulateQ_pure]
  congr 1
  funext st e
  rw [← QueryImpl.simulateQ_compose, ← QueryImpl.simulateQ_compose]
  congr 1
  refine QueryImpl.ext fun t => ?_
  rcases t with (t | ct) | x
  · simp only [fixH, routeH, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl,
      QueryImpl.apply_compose]
    erw [simulateQ_spec_query]
  · simp only [fixH, routeH, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl,
      QueryImpl.add_apply_inr, QueryImpl.apply_compose]
    erw [simulateQ_spec_query]
    by_cases h : ct.1 = st.2.1
    · simp only [h, ite_true]
      erw [simulateQ_spec_query]
      simp [h]
    · simp only [h, ite_false]
      erw [fixH_liftM]
      simp [h]
      rfl
  · simp only [fixH, routeH, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr,
      QueryImpl.apply_compose]
    erw [simulateQ_spec_query]

variable [FinEnum (Key × Pt)] [SampleableType Key]

/-- **KEM/DEM IND-CCA of TzEL note encryption in the random-oracle model.** With `H_mnon` a
random oracle that the adversary queries, the IND-CCA advantage is at most twice the KEM's
correctness error, two KEM IND-CCA advantages of reductions that simulate `H_mnon` lazily, two
random-oracle INT-CTXT terms and the random-oracle DEM IND-CPA advantage of
`Spec/NonceRO.lean` (bounded there without any nonce assumption). -/
theorem roCca_le (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) :
    let B := demRedRO kem aead aeadDec A
    roCcaAdvantage kem aead aeadDec A ≤
      𝒟[kemFail kem] {true} +
        kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemRedRO kem aead aeadDec A true) +
        (roIntAdvantage aead aeadDec B true + NonceRO.demAdvantage aead (cpaRO B) +
          roIntAdvantage aead aeadDec B false) +
        kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemRedRO kem aead aeadDec A false) +
        𝒟[kemFail kem] {true} := by
  intro B
  let W : Bool → Bool → ProbComp Bool := fun real c =>
    tableU >>= fun g => world kem (demG aead aeadDec g) (fixA g A) real c
  let E : Bool → ProbComp Bool := fun c =>
    tableU >>= fun g => ccaExp kem (demG aead aeadDec g) (fixA g A) c
  have hfail : ∀ c, 𝒟[E c].boolDist 𝒟[W true c] ≤ 𝒟[kemFail kem] {true} := by
    intro c
    refine (avg_le tableU _ _ (fun _ => kemFail kem) fun g => ccaExp_world_le _ _ _ c).trans_eq ?_
    rw [OracleComp.evalDist_bind_const]
  have hW : ∀ c, W false c =ᵈ
      (tableU >>= fun g => demExp (tzDemR (fun k m => g (k, m)) aead aeadDec) (fixD g B) c) := by
    intro c
    refine EvalDistEq.bind_right _ fun g => ?_
    rw [fixD_demRedRO, demExp_demRed]
  have hdem := roDem_le aead aeadDec B
  rw [← (hW true).evalDist_eq, ← (hW false).evalDist_eq] at hdem
  rw [roCcaAdvantage, (roCcaExp_eager kem aead aeadDec A true).evalDist_eq,
    (roCcaExp_eager kem aead aeadDec A false).evalDist_eq, kem_advantage_eq, kem_advantage_eq,
    (kemExp_kemRedRO_eq kem aead aeadDec A true true).evalDist_eq,
    (kemExp_kemRedRO_eq kem aead aeadDec A false true).evalDist_eq,
    (kemExp_kemRedRO_eq kem aead aeadDec A true false).evalDist_eq,
    (kemExp_kemRedRO_eq kem aead aeadDec A false false).evalDist_eq]
  rw [Measure.boolDist_comm 𝒟[W true false]]
  calc _ ≤ 𝒟[E true].boolDist 𝒟[W true true] + 𝒟[W true true].boolDist 𝒟[W false true] +
        𝒟[W false true].boolDist 𝒟[W false false] +
        𝒟[W false false].boolDist 𝒟[W true false] + 𝒟[W true false].boolDist 𝒟[E false] := by
        refine (Measure.boolDist_triangle _ 𝒟[W true false] _).trans (add_le_add ?_ le_rfl)
        refine (Measure.boolDist_triangle _ 𝒟[W false false] _).trans (add_le_add ?_ le_rfl)
        refine (Measure.boolDist_triangle _ 𝒟[W false true] _).trans (add_le_add ?_ le_rfl)
        exact Measure.boolDist_triangle _ _ _
    _ ≤ _ := by
        gcongr
        · exact hfail true
        · rw [Measure.boolDist_comm]; exact hfail false

/-- **TzEL note encryption, IND-CCA, random-oracle model, base assumptions.** FrodoKEM's
correctness error (twice), FrodoKEM IND-CCA and the KDF as a PRG (for each of two lazy
reductions), two random-oracle INT-CTXT terms of ChaCha20-Poly1305, and the DEM IND-CPA term of
`Spec/NonceRO.lean`: per world two IND$ advantages and `|Key| / |CT|`. No derived-nonce
assumption. -/
theorem noteEnc_cca_ro_le {SS : Type} [SampleableType SS] [Fintype Key] [SampleableType CT]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) :
    let K := NoteEnc.tzKem kem kdf
    let B := demRedRO K aead aeadDec A
    let Kt := kemRedRO K aead aeadDec A true
    let Kf := kemRedRO K aead aeadDec A false
    roCcaAdvantage K aead aeadDec A ≤
      𝒟[kemFail kem] {true} +
        (kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemCcaRed kem kdf Kt) +
          PRGScheme.prgAdvantage ⟨kdf⟩ (kdfCcaRed kem kdf Kt)) +
        (roIntAdvantage aead aeadDec B true +
          ((randAdvantage aead (krRed aead (NonceRO.demRed (cpaRO B) true)) +
              (Nat.card Key : ℝ≥0∞) / Nat.card CT + randAdvantage aead (randRed (cpaRO B) true)) +
            (randAdvantage aead (randRed (cpaRO B) false) +
              (randAdvantage aead (krRed aead (NonceRO.demRed (cpaRO B) false)) +
                (Nat.card Key : ℝ≥0∞) / Nat.card CT))) +
          roIntAdvantage aead aeadDec B false) +
        (kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemCcaRed kem kdf Kf) +
          PRGScheme.prgAdvantage ⟨kdf⟩ (kdfCcaRed kem kdf Kf)) +
        𝒟[kemFail kem] {true} := by
  intro K B Kt Kf
  have h := kemFail_tzKem_le kem kdf
  refine (roCca_le K aead aeadDec A).trans ?_
  gcongr
  · exact tzKem_ind_cca_le kem kdf Kt
  · exact demAdvantage_le aead (cpaRO B)
  · exact tzKem_ind_cca_le kem kdf Kf

end Main

end Tzel.Spec.CCARO
