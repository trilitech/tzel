import Tzel.Spec.DemCCA
import Tzel.Spec.NoteEncMulti
import Tzel.Common.Split

/-!
# Many notes under chosen-ciphertext attack, adaptively (ROADMAP E1)

`n` recipients with independent KEM key pairs. The adversary gets all public keys and two
oracles, used adaptively and in any order:
* decryption `(u, c)`: the plaintext of `c` under user `u`'s key, refused (`none`) for every
  ciphertext the challenge oracle returned for user `u`;
* challenge `(u, m₀, m₁)`: an encryption to user `u` of `m₀` in the left world and of `m₁` in
  the right world.
Only the first `q` challenge queries are answered with the world's message; later ones get `m₁`
in both worlds, so `q` is the challenge budget.

`multi_cca_le`: the advantage is at most the sum, over the `q · n` hybrid steps, of the
one-note IND-CCA advantages (`Spec/NoteEncCCA.lean` `ccaAdvantage`) of explicit reductions
`redAdv i`. Step `i` changes the challenge with index `i / n` if it goes to user `i % n`; the
reduction embeds its public key as that user, answers that user's decryption queries with its
own oracle, and splits the adversary at that challenge (`Tzel/Common/Split.lean`).
`noteEnc_multi_cca_le` bounds every step by `noteEnc_cca_le_base`.
-/

namespace Tzel.Spec.MultiCCA

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.NoteEncCCA Tzel.Common.Split
  Tzel.Spec.NoteEncMulti

variable {K PK SK CK M CD : Type} {n : ℕ}

/-- The decryption oracles of all users, and sampling. -/
abbrev baseSpec (n : ℕ) (CT M : Type) := unifSpec + ((Fin n × CT) →ₒ Option M)
/-- With the challenge oracle. -/
abbrev mSpec (n : ℕ) (CT M : Type) := baseSpec n CT M + ((Fin n × M × M) →ₒ CT)
/-- Game state: the number of challenges so far and the challenge ciphertexts per user. -/
abbrev St (n : ℕ) (CT : Type) := ℕ × List (Fin n × CT)

/-- An adaptive many-note adversary. -/
structure MAdversary (n : ℕ) (PK M CT : Type) where
  /-- Given the public keys, interact with the oracles and guess. -/
  run : (Fin n → PK) → OracleComp (mSpec n CT M) Bool

variable [DecidableEq CK] [DecidableEq CD]

/-- The game's oracles; `sel j u` says whether challenge `j`, to user `u`, gets `m₀`. -/
def gImpl (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (keys : Fin n → PK × SK)
    (sel : ℕ → Fin n → Bool) : QueryImpl (mSpec n (CK × CD) M) (StateT (St n (CK × CD)) ProbComp) :=
  QueryImpl.add (QueryImpl.add
    ⟨fun t s => (fun u => (u, s)) <$> (liftM (unifSpec.query t) : ProbComp (unifSpec.Range t))⟩
    ⟨fun q s => if q ∈ s.2 then pure (none, s) else
      (fun r => (r, s)) <$> pkeDec kem dem (keys q.1).2 q.2⟩)
    ⟨fun q s => (fun c => (c, (s.1 + 1, (q.1, c) :: s.2))) <$>
      pkeEnc kem dem (keys q.1).1 (if sel s.1 q.1 then q.2.1 else q.2.2)⟩

/-- The game with challenge rule `sel`. -/
def mGame (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (A : MAdversary n PK M (CK × CD)) (sel : ℕ → Fin n → Bool) : ProbComp Bool := do
  let keys ← FinEnum.mPi fun _ : Fin n => kem.keygen
  (simulateQ (gImpl kem dem keys sel) (A.run fun u => (keys u).1)).run' (0, [])

/-- The many-note advantage with challenge budget `q`. -/
noncomputable def mAdvantage (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (q : ℕ)
    (A : MAdversary n PK M (CK × CD)) : ℝ≥0∞ :=
  𝒟[mGame kem dem A fun j _ => decide (j < q)].boolDist 𝒟[mGame kem dem A fun _ _ => false]

/-- Hybrid `i`: the challenges with index `j · n + u < i` get `m₀`. -/
def selH (n i : ℕ) : ℕ → Fin n → Bool := fun j u => decide (j * n + u.val < i)

section Reduction

variable [NeZero n]

/-- The user of hybrid step `i`. -/
def uOf (n i : ℕ) [NeZero n] : Fin n := ⟨i % n, Nat.mod_lt _ (NeZero.pos n)⟩

/-- The reduction stops at challenge `i / n` if it goes to user `i % n`. -/
def stopB (n i : ℕ) [NeZero n] (d : Fin n × M × M) (s : St n (CK × CD)) : Bool :=
  decide (s.1 = i / n ∧ d.1 = uOf n i)

/-- The public keys with `pk` as user `i % n`. -/
def pkOf (i : ℕ) (keys : Fin n → PK × SK) (pk : PK) (u : Fin n) : PK :=
  if u = uOf n i then pk else (keys u).1

/-- The reduction's oracles: user `i % n`'s decryptions go to the external oracle, the rest it
answers itself; challenges follow hybrid `i`. -/
def bImpl (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (i : ℕ)
    (keys : Fin n → PK × SK) (pk : PK) :
    QueryImpl (mSpec n (CK × CD) M) (StateT (St n (CK × CD)) (OracleComp (ccaSpec (CK × CD) M))) :=
  QueryImpl.add (QueryImpl.add
    ⟨fun t s => (fun u => (u, s)) <$>
      (liftM ((ccaSpec (CK × CD) M).query (Sum.inl t)) : OracleComp (ccaSpec (CK × CD) M) _)⟩
    ⟨fun q s => if q ∈ s.2 then pure (none, s) else if q.1 = uOf n i then
        (fun r => (r, s)) <$> (liftM ((ccaSpec (CK × CD) M).query (Sum.inr q.2)) :
          OracleComp (ccaSpec (CK × CD) M) (Option M))
      else (fun r => (r, s)) <$> (liftM (pkeDec kem dem (keys q.1).2 q.2) :
          OracleComp (ccaSpec (CK × CD) M) (Option M))⟩)
    ⟨fun q s => (fun c => (c, (s.1 + 1, (q.1, c) :: s.2))) <$>
      (liftM (pkeEnc kem dem (pkOf i keys pk q.1) (if selH n i s.1 q.1 then q.2.1 else q.2.2)) :
        OracleComp (ccaSpec (CK × CD) M) (CK × CD))⟩

/-- The one-note IND-CCA adversary of hybrid step `i`. -/
def redAdv [Inhabited M] (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (i : ℕ)
    (A : MAdversary n PK M (CK × CD)) : CCAAdversary PK M (CK × CD) where
  State := PK × (Fin n → PK × SK) × Res (baseSpec n (CK × CD) M) (Fin n × M × M) (CK × CD)
    (St n (CK × CD)) Bool
  choose pk := do
    let keys ← (liftM (FinEnum.mPi fun _ : Fin n => kem.keygen) :
      OracleComp (ccaSpec (CK × CD) M) _)
    let r ← runUntil (bImpl kem dem i keys pk) (stopB n i) (A.run (pkOf i keys pk)) (0, [])
    match r with
    | Sum.inl _ => pure (default, default, (pk, keys, r))
    | Sum.inr (d, _, _) => pure (d.2.1, d.2.2, (pk, keys, r))
  guess st c := match st.2.2 with
    | Sum.inl p => pure p.1
    | Sum.inr (d, k, s) => (simulateQ (bImpl kem dem i st.2.1 st.1) (k c)).run' (s.1 + 1, (d.1, c) :: s.2)

end Reduction

section Lemmas

variable [NeZero n]

theorem idx_eq_iff (i j : ℕ) (u : Fin n) : j * n + u.val = i ↔ j = i / n ∧ u = uOf n i := by
  have hu := u.isLt
  constructor
  · rintro rfl
    refine ⟨?_, Fin.ext ?_⟩
    · rw [Nat.add_comm, Nat.add_mul_div_right _ _ (NeZero.pos n), Nat.div_eq_of_lt hu, zero_add]
    · simp [uOf, Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hu]
  · rintro ⟨rfl, rfl⟩
    simp only [uOf]
    rw [Nat.mul_comm]
    exact Nat.div_add_mod i n

omit [NeZero n] in
theorem selH_ne (i j : ℕ) (u : Fin n) (c : Bool) (h : j * n + u.val ≠ i) :
    selH n (i + if c then 1 else 0) j u = selH n i j u := by
  cases c
  · simp
  · simp only [selH, ite_true]
    exact decide_eq_decide.2 (by omega)

theorem selH_at (i : ℕ) (c : Bool) :
    selH n (i + if c then 1 else 0) (i / n) (uOf n i) = c := by
  have h : i / n * n + (uOf n i).val = i := (idx_eq_iff i (i / n) (uOf n i)).2 ⟨rfl, rfl⟩
  cases c <;> simp [selH, h]

omit [DecidableEq CK] [DecidableEq CD] in
theorem pkOf_update (i : ℕ) (T : Fin n → PK × SK) (ks : PK × SK) (u : Fin n) :
    pkOf i T ks.1 u = (Function.update T (uOf n i) ks u).1 := by
  by_cases h : u = uOf n i
  · subst h; simp [pkOf]
  · simp [pkOf, h]

end Lemmas

section Agree

variable [NeZero n]

omit [DecidableEq CK] [DecidableEq CD] in
/-- A computation lifted into the CCA oracles runs as itself. -/
theorem sim_liftM (dec : CK × CD → ProbComp (Option M)) {β : Type} (oa : ProbComp β) :
    simulateQ (decImpl dec) (liftM oa : OracleComp (ccaSpec (CK × CD) M) β) = oa :=
  sim_lift _ oa

theorem pre_agree (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (i : ℕ)
    (T : Fin n → PK × SK) (ks : PK × SK) (c : Bool) :
    (∀ t s, ((gImpl kem dem (Function.update T (uOf n i) ks) (selH n (i + if c then 1 else 0)))
        (Sum.inl t)).run s =
      ((outerComp (decImpl (pkeDec kem dem ks.2)) (bImpl kem dem i T ks.1)) (Sum.inl t)).run s) ∧
    (∀ d s, stopB n i d s = false →
      ((gImpl kem dem (Function.update T (uOf n i) ks) (selH n (i + if c then 1 else 0)))
        (Sum.inr d)).run s =
      ((outerComp (decImpl (pkeDec kem dem ks.2)) (bImpl kem dem i T ks.1)) (Sum.inr d)).run s) := by
  constructor
  · intro t s
    rcases t with t | q
    · simp only [gImpl, bImpl, outerComp, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl]
      change _ = simulateQ _ ((fun u => (u, s)) <$> _)
      rw [simulateQ_map]
      erw [simulateQ_spec_query]
      rfl
    · simp only [gImpl, bImpl, outerComp, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl,
        QueryImpl.add_apply_inr]
      change _ = simulateQ _ (if q ∈ s.2 then _ else _)
      by_cases h₁ : q ∈ s.2
      · simp [h₁, StateT.run]
      · by_cases h₂ : q.1 = uOf n i
        · simp only [h₁, h₂, ite_false, ite_true, simulateQ_map]
          erw [simulateQ_spec_query]
          simp [decImpl, h₁, StateT.run, QueryImpl.add_eq_hAdd]
        · simp only [h₁, h₂, ite_false, simulateQ_map, sim_liftM]
          simp [Function.update_of_ne h₂, h₁, StateT.run]
  · intro d s hd
    simp only [gImpl, bImpl, outerComp, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
    change _ = simulateQ _ ((fun c => _) <$> _)
    rw [simulateQ_map, sim_liftM, pkOf_update]
    simp only [StateT.run]
    have hne : s.1 * n + d.1.val ≠ i := fun h => by
      have := (idx_eq_iff i s.1 d.1).1 h
      simp [stopB, this] at hd
    rw [selH_ne i s.1 d.1 c hne]

end Agree

section Post

variable [NeZero n]

/-- The invariant after the embedded challenge `cs`. -/
def Inv (i : ℕ) (cs : CK × CD) (s : St n (CK × CD)) : Prop := (uOf n i, cs) ∈ s.2 ∧ i / n < s.1

theorem inv_preserved (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (i : ℕ)
    (keys : Fin n → PK × SK) (sel : ℕ → Fin n → Bool) (cs : CK × CD) :
    ∀ t s, Inv i cs s → ∀ y ∈ support (m := OracleComp unifSpec)
      ((gImpl (M := M) kem dem keys sel t).run s), Inv i cs y.2 := by
  intro t s hs y hy
  rcases t with (t | q) | q
  · simp only [gImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl] at hy
    change y ∈ support ((fun u => (u, s)) <$> _) at hy
    rw [support_map] at hy
    obtain ⟨u, -, rfl⟩ := hy
    exact hs
  · simp only [gImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl, QueryImpl.add_apply_inr] at hy
    change y ∈ support (if q ∈ s.2 then _ else _) at hy
    split_ifs at hy
    · rw [support_pure, Set.mem_singleton_iff] at hy
      subst hy
      exact hs
    · rw [support_map] at hy
      obtain ⟨u, -, rfl⟩ := hy
      exact hs
  · simp only [gImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr] at hy
    change y ∈ support ((fun c => _) <$> _) at hy
    rw [support_map] at hy
    obtain ⟨u, -, rfl⟩ := hy
    exact ⟨List.mem_cons_of_mem _ hs.1, Nat.lt_succ_of_lt hs.2⟩

theorem post_agree (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (i : ℕ)
    (T : Fin n → PK × SK) (ks : PK × SK) (c : Bool) (cs : CK × CD) :
    ∀ t s, Inv i cs s →
      Prod.map id id <$> ((gImpl kem dem (Function.update T (uOf n i) ks)
        (selH n (i + if c then 1 else 0))) t).run s =
      ((outerComp (decImpl fun c' => if c' = cs then pure none else pkeDec kem dem ks.2 c')
        (bImpl kem dem i T ks.1)) t).run s := by
  intro t s hs
  rw [Prod.map_id, id_map]
  rcases t with (t | q) | q
  · simp only [gImpl, bImpl, outerComp, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl]
    change _ = simulateQ _ ((fun u => (u, s)) <$> _)
    rw [simulateQ_map]
    erw [simulateQ_spec_query]
    rfl
  · simp only [gImpl, bImpl, outerComp, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inl,
      QueryImpl.add_apply_inr]
    change _ = simulateQ _ (if q ∈ s.2 then _ else _)
    by_cases h₁ : q ∈ s.2
    · simp [h₁, StateT.run]
    · by_cases h₂ : q.1 = uOf n i
      · have h₃ : q.2 ≠ cs := fun h => h₁ (by
          have : q = (uOf n i, cs) := Prod.ext h₂ h
          rw [this]; exact hs.1)
        simp only [h₁, h₂, ite_false, ite_true, simulateQ_map]
        erw [simulateQ_spec_query]
        simp [decImpl, h₁, h₃, StateT.run, QueryImpl.add_eq_hAdd]
      · simp only [h₁, h₂, ite_false, simulateQ_map, sim_liftM]
        simp [Function.update_of_ne h₂, h₁, StateT.run]
  · simp only [gImpl, bImpl, outerComp, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr]
    change _ = simulateQ _ ((fun c => _) <$> _)
    rw [simulateQ_map, sim_liftM, pkOf_update]
    simp only [StateT.run]
    have hne : s.1 * n + q.1.val ≠ i := fun h => by
      have := ((idx_eq_iff i s.1 q.1).1 h).1
      have := hs.2
      omega
    rw [selH_ne i s.1 q.1 c hne]

end Post

section Step

variable [NeZero n] [Inhabited M]

/-- **Hybrid step.** The IND-CCA experiment of `redAdv i` with bit `c` is hybrid `i + c`. -/
theorem ccaExp_redAdv (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (i : ℕ)
    (A : MAdversary n PK M (CK × CD)) (c : Bool) :
    ccaExp kem dem (redAdv kem dem i A) c =ᵈ
      mGame kem dem A (selH n (i + if c then 1 else 0)) := by
  set sel := selH n (i + if c then 1 else 0)
  set U := uOf n i
  -- the game, with user `U`'s key sampled first
  have hR : mGame kem dem A sel =ᵈ (do
      let ks ← kem.keygen
      let T ← FinEnum.mPi fun _ : Fin n => kem.keygen
      (simulateQ (gImpl kem dem (Function.update T U ks) sel)
        (A.run fun u => (Function.update T U ks u).1)).run' (0, [])) := by
    refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
    have hres := (finEnum_mPi_resample (fun _ : Fin n => kem.keygen) U).symm
    refine (hres.bind_left (fun keys => (simulateQ (gImpl kem dem keys sel)
      (A.run fun u => (keys u).1)).run' (0, []))).trans ?_
    simp only [bind_assoc, pure_bind]
    exact EvalDistEq.rfl
  refine EvalDistEq.trans ?_ hR.symm
  simp only [ccaExp, redAdv, simulateQ_bind, sim_liftM, simulateQ_runUntil, bind_assoc]
  refine EvalDistEq.bind_right _ fun ks => EvalDistEq.bind_right _ fun T => ?_
  have hpk : pkOf i T ks.1 = fun u => (Function.update T U ks u).1 := funext (pkOf_update i T ks)
  rw [hpk, StateT.run'_eq, simulateQ_run_eq_runUntil _ _ (stopB n i)
    (pre_agree kem dem i T ks c).1 (pre_agree kem dem i T ks c).2, map_bind]
  refine OracleComp.EvalDistEq.bind_congr_of_support _ fun r hr => ?_
  rcases r with p | ⟨d, k, s⟩
  · simp only [simulateQ_pure, pure_bind, resume, map_pure]
    exact OracleComp.EvalDistEq.bind_const _ _
  · have hst := runUntil_stop _ (stopB n i) _ _ d k s hr
    simp only [stopB, decide_eq_true_eq] at hst
    obtain ⟨hs1, hd1⟩ := hst
    simp only [simulateQ_pure, pure_bind, resume]
    have hchal : ((gImpl kem dem (Function.update T U ks) sel) (Sum.inr d)).run s =
        (fun cs => (cs, (s.1 + 1, (d.1, cs) :: s.2))) <$>
          pkeEnc kem dem ks.1 (if c then d.2.1 else d.2.2) := by
      simp only [gImpl, QueryImpl.add_eq_hAdd, QueryImpl.add_apply_inr, StateT.run]
      rw [hd1, hs1, Function.update_self]
      simp only [sel, selH_at]
    simp only [pick]
    rw [hchal, map_bind, bind_map_left]
    refine EvalDistEq.bind_right _ fun cs => ?_
    have hinv : Inv i cs (s.1 + 1, (d.1, cs) :: s.2) :=
      ⟨by rw [hd1]; exact List.mem_cons_self, by rw [hs1]; exact Nat.lt_succ_self _⟩
    have h := OracleComp.map_run_simulateQ_eq_of_query_map_eq_inv' _ _ (Inv i cs) id
      (inv_preserved kem dem i (Function.update T U ks) sel cs) (post_agree kem dem i T ks c cs)
      (k cs) _ hinv
    rw [Prod.map_id, id_map, id_eq] at h
    rw [StateT.run'_eq, simulateQ_map, simulateQ_StateT_compose (bImpl kem dem i T ks.1) _
      (outerComp (decImpl fun c' => if c' = cs then pure none else pkeDec kem dem ks.2 c')
        (bImpl kem dem i T ks.1)) (fun _ _ => rfl), ← h]

/-- **Adaptive many-note IND-CCA.** With `n` recipients and a budget of `q` challenges, the
advantage is at most the sum of `q · n` one-note IND-CCA advantages. -/
theorem multi_cca_le (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (q : ℕ)
    (A : MAdversary n PK M (CK × CD)) :
    mAdvantage kem dem q A ≤
      ∑ i ∈ Finset.range (q * n), ccaAdvantage kem dem (redAdv kem dem i A) := by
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
  rw [mAdvantage, hL, hR, Measure.boolDist_comm]
  refine (Measure.boolDist_le_sum_range (fun i => 𝒟[mGame kem dem A (selH n i)]) (q * n)).trans_eq
    (Finset.sum_congr rfl fun i _ => ?_)
  rw [ccaAdvantage, (ccaExp_redAdv kem dem i A true).evalDist_eq,
    (ccaExp_redAdv kem dem i A false).evalDist_eq, Measure.boolDist_comm]
  simp

end Step

section TzEL

variable [NeZero n] {SS Key Nonce Pt CT : Type} [DecidableEq Nonce] [DecidableEq CT]
  [SampleableType SS] [SampleableType Key] [Countable Key] [SampleableType Nonce] [Inhabited Pt]

/-- **TzEL note encryption, adaptive many-note IND-CCA, on base assumptions.** Each of the
`q · n` hybrid steps costs the one-note bound `noteEnc_cca_le_base` for its reduction. -/
theorem noteEnc_multi_cca_le (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Option Pt) (q : ℕ)
    (A : MAdversary n PK Pt (CK × (Nonce × CT))) :
    mAdvantage (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) q A ≤
      ∑ i ∈ Finset.range (q * n),
        let B := redAdv (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) i A
        let D := demRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) B
        let Kt := kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) B true
        let Kf := kemRed (NoteEnc.tzKem kem kdf) (tzDemR mnon aead aeadDec) B false
        (𝒟[kemFail kem] {true} +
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
          𝒟[kemFail kem] {true}) :=
  (multi_cca_le _ _ q A).trans (Finset.sum_le_sum fun _ _ =>
    noteEnc_cca_le_base kem kdf mnon aead aeadDec _)

end TzEL

end Tzel.Spec.MultiCCA
