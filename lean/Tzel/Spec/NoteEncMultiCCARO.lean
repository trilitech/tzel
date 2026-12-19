import Tzel.Spec.NoteEncMultiCCA
import Tzel.Spec.NoteEncCCARO

/-!
# Spec.NoteEncMultiCCARO — many notes under chosen-ciphertext attack, random-oracle model

The adaptive many-note game of `Spec/NoteEncMultiCCA.lean` with `H_mnon` a random oracle: the
adversary has the decryption oracles, `H_mnon` and the challenge oracle, in any order, and every
challenge nonce is an `H_mnon` query (`mGameRO`).

* `mGameRO_eager`: the game is the standard many-note game of `fixMA g A`, averaged over a
  uniform table `g` (`Spec/NoteEncCCARO.lean` `lazy_eager`);
* `redAdvRO i`: the reduction of hybrid step `i` (`redAdv`), forwarding `H_mnon` to its own
  oracle; with `H_mnon` answered from `g` it plays as `redAdv` for `fixMA g A`
  (`ccaExp_fixA_redAdvRO`, through `runUntil_fwd` and `stateful_fwd`, which move a table
  through a split run);
* `roCcaExp_redAdvRO`: so its one-note random-oracle game is the many-note hybrid, and
  `roMulti_cca_le` sums the `q · n` steps;
* `noteEnc_multi_cca_ro_le`: each step bounded by `noteEnc_cca_ro_le`; no derived-nonce
  assumption.
-/

namespace Tzel.Spec.MultiCCARO

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.NoteEncCCA Tzel.Spec.MultiCCA
  Tzel.Common.Split Tzel.Spec.NonceRO Tzel.Spec.CCARO

/-! ## Generic commutation lemmas -/

section Generic

variable {ι₁ ι₂ ι₃ ι₄ σ α : Type} {s₁ : OracleSpec ι₁} {s₂ : OracleSpec ι₂} {s₃ : OracleSpec ι₃}
  {s₄ : OracleSpec ι₄}

/-- A stateful run, then an outer handler, is a stateless rewrite, then a stateful run, when
they agree query by query. -/
theorem stateful_comm (O : QueryImpl s₂ (OracleComp s₄)) (hRO : QueryImpl s₁ (StateT σ (OracleComp s₂)))
    (F : QueryImpl s₁ (OracleComp s₃)) (hS : QueryImpl s₃ (StateT σ (OracleComp s₄)))
    (h : ∀ t s, simulateQ O ((hRO t).run s) = (simulateQ hS (F t)).run s)
    (X : OracleComp s₁ α) (s : σ) :
    simulateQ O ((simulateQ hRO X).run s) = (simulateQ hS (simulateQ F X)).run s := by
  induction X using OracleComp.inductionOn generalizing s with
  | pure a => simp
  | query_bind t k ih =>
      simp only [simulateQ_bind, simulateQ_spec_query, StateT.run_bind, h]
      exact bind_congr fun p => ih p.1 p.2

variable {ιb ιh : Type} {sb : OracleSpec ιb} {sh : OracleSpec ιh} {D R : Type}

/-- Answer the middle oracle with `ans`, forward the others. -/
def fwd (ans : (x : sh.Domain) → sh.Range x) :
    QueryImpl ((sb + sh) + (D →ₒ R)) (OracleComp (sb + (D →ₒ R))) :=
  QueryImpl.add (QueryImpl.add ⟨fun t => (sb + (D →ₒ R)).query (Sum.inl t)⟩
    ⟨fun x => pure (ans x)⟩) ⟨fun d => (sb + (D →ₒ R)).query (Sum.inr d)⟩

theorem fwd_b (ans : (x : sh.Domain) → sh.Range x) (t : ιb) :
    fwd (D := D) (R := R) ans (Sum.inl (Sum.inl t)) =
      (liftM ((sb + (D →ₒ R)).query (Sum.inl t)) : OracleComp (sb + (D →ₒ R)) _) := rfl

theorem fwd_h (ans : (x : sh.Domain) → sh.Range x) (x : ιh) :
    fwd (sb := sb) (D := D) (R := R) ans (Sum.inl (Sum.inr x)) = pure (ans x) := rfl

theorem fwd_c (ans : (x : sh.Domain) → sh.Range x) (d : D) :
    fwd (sb := sb) (R := R) ans (Sum.inr d) =
      (liftM ((sb + (D →ₒ R)).query (Sum.inr d)) : OracleComp (sb + (D →ₒ R)) _) := rfl

/-- A stopped run's continuation, rewritten by `fwd`. -/
def mapRes (ans : (x : sh.Domain) → sh.Range x) :
    Res (sb + sh) D R σ α → Res sb D R σ α
  | Sum.inl p => Sum.inl p
  | Sum.inr (d, k, s) => Sum.inr (d, fun r => simulateQ (fwd ans) (k r), s)

theorem runUntil_fwd (ans : (x : sh.Domain) → sh.Range x)
    (O : QueryImpl s₂ (OracleComp s₄))
    (hRO : QueryImpl ((sb + sh) + (D →ₒ R)) (StateT σ (OracleComp s₂)))
    (hS : QueryImpl (sb + (D →ₒ R)) (StateT σ (OracleComp s₄))) (stop : D → σ → Bool)
    (hb : ∀ t s, simulateQ O ((hRO (Sum.inl (Sum.inl t))).run s) = (hS (Sum.inl t)).run s)
    (hh : ∀ x s, simulateQ O ((hRO (Sum.inl (Sum.inr x))).run s) = pure (ans x, s))
    (hc : ∀ d s, simulateQ O ((hRO (Sum.inr d)).run s) = (hS (Sum.inr d)).run s)
    (X : OracleComp ((sb + sh) + (D →ₒ R)) α) (s : σ) :
    runUntil hS stop (simulateQ (fwd ans) X) s =
      mapRes ans <$> runUntil (outerComp O hRO) stop X s := by
  induction X using OracleComp.inductionOn generalizing s with
  | pure a => simp [runUntil_pure, mapRes]
  | query_bind t k ih =>
      rw [runUntil_query_bind]
      rcases t with (t | x) | d
      · simp only [simulateQ_bind, simulateQ_spec_query, fwd_b]
        rw [runUntil_query_bind]
        simp only [map_bind, outerComp, StateT.run_mk, hb]
        exact bind_congr fun p => ih p.1 p.2
      · simp only [simulateQ_bind, simulateQ_spec_query, fwd_h, pure_bind, outerComp,
          StateT.run_mk, hh]
        exact ih _ s
      · simp only [simulateQ_bind, simulateQ_spec_query, fwd_c]
        rw [runUntil_query_bind]
        by_cases hs : stop d s
        · simp [hs, mapRes]
        · simp only [hs, Bool.false_eq_true, ite_false, map_bind, outerComp, StateT.run_mk, hc]
          exact bind_congr fun p => ih p.1 p.2

theorem stateful_fwd (ans : (x : sh.Domain) → sh.Range x)
    (O : QueryImpl s₂ (OracleComp s₄))
    (hRO : QueryImpl ((sb + sh) + (D →ₒ R)) (StateT σ (OracleComp s₂)))
    (hS : QueryImpl (sb + (D →ₒ R)) (StateT σ (OracleComp s₄)))
    (hb : ∀ t s, simulateQ O ((hRO (Sum.inl (Sum.inl t))).run s) = (hS (Sum.inl t)).run s)
    (hh : ∀ x s, simulateQ O ((hRO (Sum.inl (Sum.inr x))).run s) = pure (ans x, s))
    (hc : ∀ d s, simulateQ O ((hRO (Sum.inr d)).run s) = (hS (Sum.inr d)).run s)
    (X : OracleComp ((sb + sh) + (D →ₒ R)) α) (s : σ) :
    simulateQ O ((simulateQ hRO X).run s) = (simulateQ hS (simulateQ (fwd ans) X)).run s := by
  refine stateful_comm O hRO (fwd ans) hS (fun t s => ?_) X s
  rcases t with (t | x) | d
  · simp only [fwd_b, simulateQ_spec_query, hb]
  · simp only [fwd_h, simulateQ_pure, hh]
    rfl
  · simp only [fwd_c, simulateQ_spec_query, hc]

end Generic

/-! ## The many-note game with `H_mnon` -/

variable {Key Pt Nonce CT PK SK CK : Type} {n : ℕ} [DecidableEq Key] [DecidableEq Pt]
  [SampleableType Nonce]

/-- The adversary's oracles: sampling, decryption for every user, `H_mnon`, then challenges. -/
abbrev mSpecRO (n : ℕ) (Key Pt Nonce CTX : Type) :=
  (baseSpec n CTX Pt + HSpec Key Pt Nonce) + ((Fin n × Pt × Pt) →ₒ CTX)

/-- An adaptive many-note adversary with access to `H_mnon`. -/
structure MAdversaryRO (n : ℕ) (PK Key Pt Nonce CTX : Type) where
  /-- Given the public keys, interact with the oracles and guess. -/
  run : (Fin n → PK) → OracleComp (mSpecRO n Key Pt Nonce CTX) Bool

/-- The adversary with `H_mnon` the table `g`: a many-note adversary of
`Spec/NoteEncMultiCCA.lean`. -/
def fixMA {CTX : Type} (g : Key × Pt → Nonce) (A : MAdversaryRO n PK Key Pt Nonce CTX) :
    MAdversary n PK Pt CTX :=
  ⟨fun pks => simulateQ (fwd (sh := HSpec Key Pt Nonce) g) (A.run pks)⟩

variable [DecidableEq CK] [DecidableEq Nonce] [DecidableEq CT] [Inhabited Nonce]

/-- The game's oracles; challenge nonces are `H_mnon` queries. -/
def gImplRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (keys : Fin n → PK × SK) (sel : ℕ → Fin n → Bool) :
    QueryImpl (mSpecRO n Key Pt Nonce (CK × (Nonce × CT)))
      (StateT (St n (CK × (Nonce × CT))) (OracleComp (RSpec Key Pt Nonce))) :=
  QueryImpl.add (QueryImpl.add (QueryImpl.add
    ⟨fun t s => (fun u => (u, s)) <$> (RSpec Key Pt Nonce).query (Sum.inl t)⟩
    ⟨fun q s => if q ∈ s.2 then pure (none, s) else
      (fun r => (r, s)) <$> (liftM (pkeDec kem (demD aead aeadDec) (keys q.1).2 q.2) :
        OracleComp (RSpec Key Pt Nonce) _)⟩)
    ⟨fun x s => (fun u => (u, s)) <$> hq x⟩)
    ⟨fun q s => (fun c => (c, (s.1 + 1, (q.1, c) :: s.2))) <$>
      encO kem aead (keys q.1).1 (if sel s.1 q.1 then q.2.1 else q.2.2)⟩

/-- The many-note game with challenge rule `sel` in the random-oracle model. -/
def mGameRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) (sel : ℕ → Fin n → Bool) :
    ProbComp Bool := do
  let keys ← FinEnum.mPi fun _ : Fin n => kem.keygen
  (simulateQ roImpl ((simulateQ (gImplRO kem aead aeadDec keys sel)
    (A.run fun u => (keys u).1)).run' (0, []))).run' ∅

/-- The many-note IND-CCA advantage in the random-oracle model, challenge budget `q`. -/
noncomputable def roMAdvantage (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt) (q : ℕ)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) : ℝ≥0∞ :=
  𝒟[mGameRO kem aead aeadDec A fun j _ => decide (j < q)].boolDist
    𝒟[mGameRO kem aead aeadDec A fun _ _ => false]

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [DecidableEq CK] [DecidableEq Nonce]
  [DecidableEq CT] [Inhabited Nonce] in
theorem tab_encO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (g : Key × Pt → Nonce) (pk : PK) (m : Pt) :
    simulateQ (tab g) (encO kem aead pk m) = pkeEnc kem (demG aead aeadDec g) pk m := by
  simp [encO, pkeEnc, tab_liftM, tab_hq, tzDemR, map_eq_bind_pure_comp]

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem tab_gProg (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) (sel : ℕ → Fin n → Bool)
    (keys : Fin n → PK × SK) (g : Key × Pt → Nonce) :
    simulateQ (tab g) ((simulateQ (gImplRO kem aead aeadDec keys sel)
      (A.run fun u => (keys u).1)).run' (0, [])) =
    (simulateQ (gImpl kem (demG aead aeadDec g) keys sel)
      ((fixMA g A).run fun u => (keys u).1)).run' (0, []) := by
  rw [StateT.run'_eq, StateT.run'_eq, simulateQ_map]
  congr 1
  refine stateful_fwd (sh := HSpec Key Pt Nonce) g (tab g) _ _ ?_ ?_ ?_ _ _
  · intro t s
    rcases t with t | q
    · change simulateQ (tab g) ((fun u => (u, s)) <$>
          (liftM ((RSpec Key Pt Nonce).query (Sum.inl t)) : OracleComp (RSpec Key Pt Nonce) _)) =
        (fun u => (u, s)) <$> (liftM (unifSpec.query t) : ProbComp _)
      rw [simulateQ_map, simulateQ_spec_query]
      rfl
    · change simulateQ (tab g) (if q ∈ s.2 then pure (none, s) else (fun r => (r, s)) <$>
          (liftM (pkeDec kem (demD aead aeadDec) (keys q.1).2 q.2) :
            OracleComp (RSpec Key Pt Nonce) _)) =
        if q ∈ s.2 then pure (none, s) else
          (fun r => (r, s)) <$> pkeDec kem (demG aead aeadDec g) (keys q.1).2 q.2
      by_cases hq : q ∈ s.2
      · simp [hq]
      · simp only [hq, ite_false, simulateQ_map, tab_liftM]
        rfl
  · intro x s
    change simulateQ (tab g) ((fun u => (u, s)) <$> hq x) = _
    rw [simulateQ_map, tab_hq, map_pure]
  · intro d s
    change simulateQ (tab g) ((fun c => (c, (s.1 + 1, (d.1, c) :: s.2))) <$>
      encO kem aead (keys d.1).1 (if sel s.1 d.1 then d.2.1 else d.2.2)) =
        (fun c => (c, (s.1 + 1, (d.1, c) :: s.2))) <$>
          pkeEnc kem (demG aead aeadDec g) (keys d.1).1 (if sel s.1 d.1 then d.2.1 else d.2.2)
    rw [simulateQ_map, tab_encO kem aead aeadDec]

/-- **The game, eagerly.** The many-note game in the random-oracle model is the game of
`Spec/NoteEncMultiCCA.lean` for `fixMA g A`, averaged over the table `g`. -/
theorem mGameRO_eager [FinEnum (Key × Pt)] (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) (sel : ℕ → Fin n → Bool) :
    mGameRO kem aead aeadDec A sel =ᵈ
      (tableU >>= fun g => mGame kem (demG aead aeadDec g) (fixMA g A) sel) := by
  refine (EvalDistEq.bind_right _ fun keys => lazy_eager _).trans ?_
  refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
  refine EvalDistEq.bind_right _ fun g => ?_
  simp only [tab_gProg, mGame]
  exact EvalDistEq.rfl

/-! ## The reduction of hybrid step `i` -/

/-- One encryption querying `H_mnon` through the chosen-ciphertext adversary's oracle. -/
def encC (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT) (pk : PK)
    (m : Pt) : OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))) (CK × (Nonce × CT)) := do
  let ck ← (liftM (kem.encaps pk) : OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))) _)
  let nn ← (CSpec Key Pt Nonce (CK × (Nonce × CT))).query (Sum.inr (ck.2, m))
  pure (ck.1, (nn, aead ck.2 nn m))

variable [NeZero n]

/-- The reduction's oracles (`Spec/NoteEncMultiCCA.lean` `bImpl`), with `H_mnon` forwarded to
its own `H_mnon` oracle. -/
def bImplRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (i : ℕ) (keys : Fin n → PK × SK) (pk : PK) :
    QueryImpl (mSpecRO n Key Pt Nonce (CK × (Nonce × CT)))
      (StateT (St n (CK × (Nonce × CT))) (OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))))) :=
  QueryImpl.add (QueryImpl.add (QueryImpl.add
    ⟨fun t s => (fun u => (u, s)) <$>
      (CSpec Key Pt Nonce (CK × (Nonce × CT))).query (Sum.inl (Sum.inl t))⟩
    ⟨fun q s => if q ∈ s.2 then pure (none, s) else if q.1 = uOf n i then
        (fun r => (r, s)) <$> (CSpec Key Pt Nonce (CK × (Nonce × CT))).query (Sum.inl (Sum.inr q.2))
      else (fun r => (r, s)) <$> (liftM (pkeDec kem (demD aead aeadDec) (keys q.1).2 q.2) :
          OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))) _)⟩)
    ⟨fun x s => (fun u => (u, s)) <$> (CSpec Key Pt Nonce (CK × (Nonce × CT))).query (Sum.inr x)⟩)
    ⟨fun q s => (fun c => (c, (s.1 + 1, (q.1, c) :: s.2))) <$>
      encC kem aead (pkOf i keys pk q.1) (if selH n i s.1 q.1 then q.2.1 else q.2.2)⟩

/-- The one-note IND-CCA adversary of hybrid step `i` in the random-oracle model
(`Spec/NoteEncMultiCCA.lean` `redAdv`, with `H_mnon` forwarded). -/
def redAdvRO [Inhabited Pt] (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (i : ℕ)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) :
    ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT)) where
  State := PK × (Fin n → PK × SK) × Res (baseSpec n (CK × (Nonce × CT)) Pt + HSpec Key Pt Nonce)
    (Fin n × Pt × Pt) (CK × (Nonce × CT)) (St n (CK × (Nonce × CT))) Bool
  choose pk := do
    let keys ← (liftM (FinEnum.mPi fun _ : Fin n => kem.keygen) :
      OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))) _)
    let r ← runUntil (bImplRO kem aead aeadDec i keys pk) (stopB n i) (A.run (pkOf i keys pk)) (0, [])
    match r with
    | Sum.inl _ => pure (default, default, (pk, keys, r))
    | Sum.inr (d, _, _) => pure (d.2.1, d.2.2, (pk, keys, r))
  guess st c := match st.2.2 with
    | Sum.inl p => pure p.1
    | Sum.inr (d, k, s) =>
        (simulateQ (bImplRO kem aead aeadDec i st.2.1 st.1) (k c)).run' (s.1 + 1, (d.1, c) :: s.2)

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem bImpl_b (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (i : ℕ) (keys : Fin n → PK × SK) (pk : PK)
    (g : Key × Pt → Nonce) (t : (baseSpec n (CK × (Nonce × CT)) Pt).Domain)
    (s : St n (CK × (Nonce × CT))) :
    simulateQ (fixH g) (((bImplRO kem aead aeadDec i keys pk) (Sum.inl (Sum.inl t))).run s) =
      ((bImpl kem (demG aead aeadDec g) i keys pk) (Sum.inl t)).run s := by
  rcases t with t | q
  · change simulateQ (fixH g) ((fun u => (u, s)) <$> (liftM ((CSpec Key Pt Nonce
        (CK × (Nonce × CT))).query (Sum.inl (Sum.inl t))) : OracleComp _ _)) = _
    rw [simulateQ_map, simulateQ_spec_query]
    rfl
  · change simulateQ (fixH g) (if q ∈ s.2 then pure (none, s) else if q.1 = uOf n i then
        (fun r => (r, s)) <$> (liftM ((CSpec Key Pt Nonce (CK × (Nonce × CT))).query
          (Sum.inl (Sum.inr q.2))) : OracleComp _ _)
      else (fun r => (r, s)) <$> (liftM (pkeDec kem (demD aead aeadDec) (keys q.1).2 q.2) :
          OracleComp (CSpec Key Pt Nonce (CK × (Nonce × CT))) _)) =
      if q ∈ s.2 then pure (none, s) else if q.1 = uOf n i then
        (fun r => (r, s)) <$> (liftM ((ccaSpec (CK × (Nonce × CT)) Pt).query (Sum.inr q.2)) :
          OracleComp (ccaSpec (CK × (Nonce × CT)) Pt) (Option Pt))
      else (fun r => (r, s)) <$> (liftM (pkeDec kem (demG aead aeadDec g) (keys q.1).2 q.2) :
          OracleComp (ccaSpec (CK × (Nonce × CT)) Pt) (Option Pt))
    by_cases h₁ : q ∈ s.2
    · simp [h₁]
    · by_cases h₂ : q.1 = uOf n i
      · simp only [h₁, h₂, ite_false, ite_true, simulateQ_map, simulateQ_spec_query]
        rfl
      · simp only [h₁, h₂, ite_false, simulateQ_map, fixH_liftM]
        rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem bImpl_h (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (i : ℕ) (keys : Fin n → PK × SK) (pk : PK)
    (g : Key × Pt → Nonce) (x : Key × Pt) (s : St n (CK × (Nonce × CT))) :
    simulateQ (fixH g) (((bImplRO kem aead aeadDec i keys pk) (Sum.inl (Sum.inr x))).run s) =
      pure (g x, s) := by
  change simulateQ (fixH g) ((fun u => (u, s)) <$> (liftM ((CSpec Key Pt Nonce
    (CK × (Nonce × CT))).query (Sum.inr x)) : OracleComp _ _)) = _
  rw [simulateQ_map, simulateQ_spec_query]
  rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [DecidableEq CK] [DecidableEq Nonce]
  [DecidableEq CT] [Inhabited Nonce] in
theorem fixH_encC (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (g : Key × Pt → Nonce) (pk : PK) (m : Pt) :
    simulateQ (fixH g) (encC kem aead pk m) =
      (liftM (pkeEnc kem (demG aead aeadDec g) pk m) :
        OracleComp (ccaSpec (CK × (Nonce × CT)) Pt) _) := by
  simp only [encC, pkeEnc, simulateQ_bind, fixH_liftM, liftM_bind, simulateQ_spec_query,
    simulateQ_pure, liftM_pure]
  refine bind_congr fun ck => ?_
  simp [fixH, tzDemR]
  rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem bImpl_c (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (i : ℕ) (keys : Fin n → PK × SK) (pk : PK)
    (g : Key × Pt → Nonce) (d : Fin n × Pt × Pt) (s : St n (CK × (Nonce × CT))) :
    simulateQ (fixH g) (((bImplRO kem aead aeadDec i keys pk) (Sum.inr d)).run s) =
      ((bImpl kem (demG aead aeadDec g) i keys pk) (Sum.inr d)).run s := by
  change simulateQ (fixH g) ((fun c => (c, (s.1 + 1, (d.1, c) :: s.2))) <$>
      encC kem aead (pkOf i keys pk d.1) (if selH n i s.1 d.1 then d.2.1 else d.2.2)) =
    (fun c => (c, (s.1 + 1, (d.1, c) :: s.2))) <$>
      (liftM (pkeEnc kem (demG aead aeadDec g) (pkOf i keys pk d.1)
        (if selH n i s.1 d.1 then d.2.1 else d.2.2)) : OracleComp (ccaSpec (CK × (Nonce × CT)) Pt) _)
  rw [simulateQ_map, fixH_encC kem aead aeadDec]

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [DecidableEq Nonce]
  [DecidableEq CT] [Inhabited Nonce] [NeZero n] in
/-- Two adversaries whose choices agree up to a map of states, and whose guesses agree along
it, have the same IND-CCA experiments. -/
theorem ccaExp_map {M CD : Type} [DecidableEq CD] (kem : KEMScheme ProbComp Key PK SK CK)
    (dem : DemR Key M CD) (A₁ A₂ : CCAAdversary PK M (CK × CD)) (f : A₁.State → A₂.State)
    (hc : ∀ pk, A₂.choose pk = (fun x => (x.1, x.2.1, f x.2.2)) <$> A₁.choose pk)
    (hg : ∀ st c, A₂.guess (f st) c = A₁.guess st c) (c : Bool) :
    ccaExp kem dem A₂ c = ccaExp kem dem A₁ c := by
  simp only [ccaExp, hc, simulateQ_map, bind_map_left, hg]
  rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
/-- The random-oracle reduction with `H_mnon` the table `g` plays as the reduction of
`Spec/NoteEncMultiCCA.lean` for `fixMA g A`. -/
theorem ccaExp_fixA_redAdvRO [Inhabited Pt] (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Option Pt) (i : ℕ)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) (g : Key × Pt → Nonce) (c : Bool) :
    ccaExp kem (demG aead aeadDec g) (fixA g (redAdvRO kem aead aeadDec i A)) c =
      ccaExp kem (demG aead aeadDec g) (redAdv kem (demG aead aeadDec g) i (fixMA g A)) c := by
  refine (ccaExp_map kem _ _ _ (fun (st : PK × (Fin n → PK × SK) ×
      Res (baseSpec n (CK × (Nonce × CT)) Pt + HSpec Key Pt Nonce) (Fin n × Pt × Pt)
        (CK × (Nonce × CT)) (St n (CK × (Nonce × CT))) Bool) =>
      (st.1, st.2.1, mapRes (sh := HSpec Key Pt Nonce) g st.2.2))
    (fun pk => ?_) (fun st c => ?_) c).symm
  · simp only [redAdv, fixA, redAdvRO, fixMA, simulateQ_bind, fixH_liftM, map_bind]
    refine bind_congr fun keys => ?_
    rw [runUntil_fwd g (fixH g) (bImplRO kem aead aeadDec i keys pk)
      (bImpl kem (demG aead aeadDec g) i keys pk) (stopB n i)
      (bImpl_b kem aead aeadDec i keys pk g) (bImpl_h kem aead aeadDec i keys pk g)
      (bImpl_c kem aead aeadDec i keys pk g), simulateQ_runUntil, bind_map_left]
    refine bind_congr fun r => ?_
    rcases r with p | ⟨d, k, s⟩ <;> simp [mapRes]
  · obtain ⟨pk, keys, r⟩ := st
    rcases r with p | ⟨d, k, s⟩
    · simp [redAdv, fixA, redAdvRO, mapRes]
    · simp only [redAdv, fixA, redAdvRO, mapRes, StateT.run'_eq, simulateQ_map]
      rw [stateful_fwd g (fixH g) (bImplRO kem aead aeadDec i keys pk)
        (bImpl kem (demG aead aeadDec g) i keys pk)
        (bImpl_b kem aead aeadDec i keys pk g) (bImpl_h kem aead aeadDec i keys pk g)
        (bImpl_c kem aead aeadDec i keys pk g)]

variable [FinEnum (Key × Pt)] [SampleableType Key] [Inhabited Pt]

omit [SampleableType Key] in
/-- **Hybrid step.** The one-note random-oracle IND-CCA game of `redAdvRO i` is hybrid `i + 1`
(`c = true`) or `i` of the many-note random-oracle game. -/
theorem roCcaExp_redAdvRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (i : ℕ)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) (c : Bool) :
    roCcaExp kem aead aeadDec (redAdvRO kem aead aeadDec i A) c =ᵈ
      mGameRO kem aead aeadDec A (selH n (i + if c then 1 else 0)) := by
  refine (roCcaExp_eager kem aead aeadDec _ c).trans ?_
  refine EvalDistEq.trans ?_ (mGameRO_eager kem aead aeadDec A _).symm
  refine EvalDistEq.bind_right _ fun g => ?_
  rw [ccaExp_fixA_redAdvRO]
  exact ccaExp_redAdv kem _ i _ c

omit [SampleableType Key] in
/-- **Many notes, adaptive IND-CCA, random-oracle model.** The advantage is at most the sum,
over the `q · n` hybrid steps, of one-note random-oracle IND-CCA advantages. -/
theorem roMulti_cca_le (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (q : ℕ)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) :
    roMAdvantage kem aead aeadDec q A ≤
      ∑ i ∈ Finset.range (q * n), roCcaAdvantage kem aead aeadDec (redAdvRO kem aead aeadDec i A) := by
  have hL : (fun j (_ : Fin n) => decide (j < q)) = selH n (q * n) := by
    funext j u
    have := u.isLt
    simp only [selH]
    refine decide_eq_decide.2 ⟨fun h => ?_, fun h => ?_⟩
    · have : (j + 1) * n ≤ q * n := Nat.mul_le_mul_right _ h
      nlinarith
    · by_contra h'
      have : q * n ≤ j * n := Nat.mul_le_mul_right _ (not_lt.1 h')
      omega
  have hR : (fun (_ : ℕ) (_ : Fin n) => false) = selH n 0 := by
    funext j u; simp [selH]
  rw [roMAdvantage, hL, hR, Measure.boolDist_comm]
  refine (Measure.boolDist_le_sum_range (fun i => 𝒟[mGameRO kem aead aeadDec A (selH n i)])
    (q * n)).trans_eq (Finset.sum_congr rfl fun i _ => ?_)
  rw [roCcaAdvantage, (roCcaExp_redAdvRO kem aead aeadDec i A true).evalDist_eq,
    (roCcaExp_redAdvRO kem aead aeadDec i A false).evalDist_eq, Measure.boolDist_comm]
  simp

/-- The one-note random-oracle IND-CCA bound of `noteEnc_cca_ro_le`. -/
noncomputable def ccaRoBound {SS : Type} [SampleableType SS] [Fintype Key] [SampleableType CT]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt)
    (B : ROCCAAdversary PK Key Pt Nonce (CK × (Nonce × CT))) : ℝ≥0∞ :=
  let K := NoteEnc.tzKem kem kdf
  let D := demRedRO K aead aeadDec B
  let Kt := kemRedRO K aead aeadDec B true
  let Kf := kemRedRO K aead aeadDec B false
  𝒟[kemFail kem] {true} +
    (kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemCcaRed kem kdf Kt) +
      PRGScheme.prgAdvantage ⟨kdf⟩ (kdfCcaRed kem kdf Kt)) +
    (roIntAdvantage aead aeadDec D true +
      ((randAdvantage aead (krRed aead (NonceRO.demRed (cpaRO D) true)) +
          (Nat.card Key : ℝ≥0∞) / Nat.card CT + randAdvantage aead (randRed (cpaRO D) true)) +
        (randAdvantage aead (randRed (cpaRO D) false) +
          (randAdvantage aead (krRed aead (NonceRO.demRed (cpaRO D) false)) +
            (Nat.card Key : ℝ≥0∞) / Nat.card CT))) +
      roIntAdvantage aead aeadDec D false) +
    (kem.IND_CCA_Advantage ProbCompRuntime.probComp (kemCcaRed kem kdf Kf) +
      PRGScheme.prgAdvantage ⟨kdf⟩ (kdfCcaRed kem kdf Kf)) +
    𝒟[kemFail kem] {true}

/-- **TzEL note encryption, adaptive many-note IND-CCA, random-oracle model, base
assumptions.** Each of the `q · n` hybrid steps costs the one-note random-oracle bound
`noteEnc_cca_ro_le` for its reduction; no derived-nonce assumption. -/
theorem noteEnc_multi_cca_ro_le {SS : Type} [SampleableType SS] [Fintype Key] [SampleableType CT]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (q : ℕ)
    (A : MAdversaryRO n PK Key Pt Nonce (CK × (Nonce × CT))) :
    roMAdvantage (NoteEnc.tzKem kem kdf) aead aeadDec q A ≤
      ∑ i ∈ Finset.range (q * n), ccaRoBound kem kdf aead aeadDec
        (redAdvRO (NoteEnc.tzKem kem kdf) aead aeadDec i A) :=
  (roMulti_cca_le _ aead aeadDec q A).trans <|
    Finset.sum_le_sum fun _ _ => noteEnc_cca_ro_le kem kdf aead aeadDec _

end Tzel.Spec.MultiCCARO
