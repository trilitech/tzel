import Tzel.Spec.NoteEncMultiCCA

/-!
# Many notes under chosen-ciphertext attack: multi-user security (ROADMAP E1)

The multi-user notion is `Spec/NoteEncMultiCCA.lean`'s game with a budget of one challenge
(`mAdvantage kem dem 1`): `n` public keys, decryption oracles for every user, one challenge to a
user the adversary picks, adaptively.

* `multi_cca_le_mu`: the many-note advantage with `q` challenges is at most `q` multi-user
  advantages, of reductions `rAdv j` that forward challenge `j` and encrypt the others themselves
  (refusing those ciphertexts at decryption): no factor `n`.
* `mu_le_su`: the generic multi-user to single-user step, `n` one-note IND-CCA advantages.
* `multi_cca_le_mu_su`: both together, the `q · n` form.

The multi-user notion is for the whole KEM/DEM note encryption, not for the KEM alone.
-/

namespace Tzel.Spec.MultiUser

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.NoteEncCCA Tzel.Spec.MultiCCA

variable {K PK SK CK M CD : Type} {n : ℕ} [DecidableEq CK] [DecidableEq CD]

/-- A stateful handler run under a stateful handler, as one handler on the pair of states. -/
def nest {ι₁ ι₂ σ τ : Type} {s₁ : OracleSpec ι₁} {s₂ : OracleSpec ι₂}
    (G : QueryImpl s₂ (StateT τ ProbComp)) (R : QueryImpl s₁ (StateT σ (OracleComp s₂))) :
    QueryImpl s₁ (StateT (σ × τ) ProbComp) :=
  ⟨fun q => StateT.mk fun st =>
    (fun p => (p.1.1, (p.1.2, p.2))) <$> (simulateQ G ((R q).run st.1)).run st.2⟩

omit [DecidableEq CK] [DecidableEq CD] in
theorem nest_run {ι₁ ι₂ σ τ α : Type} {s₁ : OracleSpec ι₁} {s₂ : OracleSpec ι₂}
    (G : QueryImpl s₂ (StateT τ ProbComp)) (R : QueryImpl s₁ (StateT σ (OracleComp s₂)))
    (X : OracleComp s₁ α) (s : σ) (t : τ) :
    (simulateQ G ((simulateQ R X).run s)).run t =
      (fun p => ((p.1, p.2.1), p.2.2)) <$> (simulateQ (nest G R) X).run (s, t) := by
  induction X using OracleComp.inductionOn generalizing s t with
  | pure a => simp
  | query_bind q k ih =>
      simp only [simulateQ_bind, simulateQ_spec_query, StateT.run_bind, map_bind]
      simp only [nest, StateT.run_mk, bind_map_left]
      exact bind_congr fun p => ih p.1.1 p.1.2 p.2

/-- The game's handler runs a lifted sampling computation as itself. -/
theorem gImpl_liftM (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)
    (keys : Fin n → PK × SK) (sel : ℕ → Fin n → Bool) {β : Type} (oa : ProbComp β)
    (t : St n (CK × CD)) :
    (simulateQ (gImpl kem dem keys sel) (liftM oa : OracleComp (mSpec n (CK × CD) M) β)).run t =
      (fun a => (a, t)) <$> oa := by
  induction oa using OracleComp.inductionOn generalizing t with
  | pure a => simp
  | query_bind q k ih =>
      have hq : (simulateQ (gImpl kem dem keys sel)
          (liftM (liftM (unifSpec.query q) : ProbComp _) : OracleComp (mSpec n (CK × CD) M) _)).run t =
          (fun u => (u, t)) <$> (liftM (unifSpec.query q) : ProbComp _) := by
        simp [gImpl]
        rfl
      rw [liftM_bind, simulateQ_bind, StateT.run_bind, hq, bind_map_left, map_bind]
      exact bind_congr fun u => ih u t

/-- The reduction's oracles for hybrid step `j`: sampling and decryption are forwarded (its own
challenge ciphertexts refused), challenge `j` is forwarded to the multi-user challenge oracle,
the others it encrypts itself (`m₀` before `j`, `m₁` after). -/
def rImpl (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (j : ℕ) (pks : Fin n → PK) :
    QueryImpl (mSpec n (CK × CD) M)
      (StateT (St n (CK × CD)) (OracleComp (mSpec n (CK × CD) M))) :=
  QueryImpl.add (QueryImpl.add
    ⟨fun t s => (fun u => (u, s)) <$>
      (liftM ((mSpec n (CK × CD) M).query (Sum.inl (Sum.inl t))) :
        OracleComp (mSpec n (CK × CD) M) _)⟩
    ⟨fun q s => if q ∈ s.2 then pure (none, s) else (fun r => (r, s)) <$>
      (liftM ((mSpec n (CK × CD) M).query (Sum.inl (Sum.inr q))) :
        OracleComp (mSpec n (CK × CD) M) (Option M))⟩)
    ⟨fun q s => (fun c => (c, (s.1 + 1, (q.1, c) :: s.2))) <$>
      if s.1 = j then
        (liftM ((mSpec n (CK × CD) M).query (Sum.inr q)) : OracleComp (mSpec n (CK × CD) M) _)
      else (liftM (pkeEnc kem dem (pks q.1) (if s.1 < j then q.2.1 else q.2.2)) :
        OracleComp (mSpec n (CK × CD) M) _)⟩

/-- The multi-user adversary of hybrid step `j`: it runs the many-note adversary, forwarding its
challenge `j`. -/
def rAdv (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (j : ℕ)
    (A : MAdversary n PK M (CK × CD)) : MAdversary n PK M (CK × CD) :=
  ⟨fun pks => (simulateQ (rImpl kem dem j pks) (A.run pks)).run' (0, [])⟩

section Q

variable (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD)

theorem rImpl_u (j : ℕ) (pks : Fin n → PK) (t : ℕ) (s : St n (CK × CD)) :
    (rImpl kem dem j pks (Sum.inl (Sum.inl t))).run s = (fun u => (u, s)) <$>
      (liftM ((mSpec n (CK × CD) M).query (Sum.inl (Sum.inl t))) :
        OracleComp (mSpec n (CK × CD) M) _) := rfl

theorem rImpl_d (j : ℕ) (pks : Fin n → PK) (d : Fin n × (CK × CD)) (s : St n (CK × CD)) :
    (rImpl kem dem j pks (Sum.inl (Sum.inr d))).run s =
      if d ∈ s.2 then pure (none, s) else (fun r => (r, s)) <$>
        (liftM ((mSpec n (CK × CD) M).query (Sum.inl (Sum.inr d))) :
          OracleComp (mSpec n (CK × CD) M) (Option M)) := rfl

theorem rImpl_c (j : ℕ) (pks : Fin n → PK) (c : Fin n × M × M) (s : St n (CK × CD)) :
    (rImpl kem dem j pks (Sum.inr c)).run s = (fun e => (e, (s.1 + 1, (c.1, e) :: s.2))) <$>
      if s.1 = j then
        (liftM ((mSpec n (CK × CD) M).query (Sum.inr c)) : OracleComp (mSpec n (CK × CD) M) _)
      else (liftM (pkeEnc kem dem (pks c.1) (if s.1 < j then c.2.1 else c.2.2)) :
        OracleComp (mSpec n (CK × CD) M) _) := rfl

theorem gImpl_u (keys : Fin n → PK × SK) (sel : ℕ → Fin n → Bool) (t : ℕ) (s : St n (CK × CD)) :
    (gImpl (M := M) kem dem keys sel (Sum.inl (Sum.inl t))).run s =
      (fun u => (u, s)) <$> (liftM (unifSpec.query t) : ProbComp _) := rfl

theorem gImpl_d (keys : Fin n → PK × SK) (sel : ℕ → Fin n → Bool) (d : Fin n × (CK × CD))
    (s : St n (CK × CD)) :
    (gImpl (M := M) kem dem keys sel (Sum.inl (Sum.inr d))).run s =
      if d ∈ s.2 then pure (none, s) else (fun r => (r, s)) <$> pkeDec kem dem (keys d.1).2 d.2 :=
  rfl

theorem gImpl_c (keys : Fin n → PK × SK) (sel : ℕ → Fin n → Bool) (c : Fin n × M × M)
    (s : St n (CK × CD)) :
    (gImpl kem dem keys sel (Sum.inr c)).run s = (fun e => (e, (s.1 + 1, (c.1, e) :: s.2))) <$>
      pkeEnc kem dem (keys c.1).1 (if sel s.1 c.1 then c.2.1 else c.2.2) := rfl

end Q

/-- The invariant: before challenge `j` the external game has seen no challenge, and every
external challenge ciphertext is in the reduction's list. -/
def RInv (j : ℕ) (s : St n (CK × CD) × St n (CK × CD)) : Prop :=
  (s.1.1 ≤ j → s.2.1 = 0) ∧ ∀ x ∈ s.2.2, x ∈ s.1.2

theorem mGame_rAdv (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (j : ℕ)
    (A : MAdversary n PK M (CK × CD)) (b : Bool) :
    mGame kem dem (rAdv kem dem j A) (fun k _ => b && decide (k < 1)) =
      mGame kem dem A (fun k _ => if k = j then b else decide (k < j)) := by
  simp only [mGame, rAdv]
  refine bind_congr fun keys => ?_
  have hproj : ∀ t s, RInv j s →
      Prod.map id Prod.fst <$>
        ((nest (gImpl kem dem keys fun k _ => b && decide (k < 1))
          (rImpl kem dem j fun u => (keys u).1)) t).run s =
      ((gImpl kem dem keys fun k _ => if k = j then b else decide (k < j)) t).run s.1 := by
    intro t s hs
    rcases t with (t | d) | c
    · simp only [nest, StateT.run_mk, rImpl_u, gImpl_u, simulateQ_map, simulateQ_spec_query,
        StateT.run_map, Functor.map_map]
      rfl
    · by_cases hd : d ∈ s.1.2
      · simp only [nest, StateT.run_mk, rImpl_d, gImpl_d, hd, ite_true, simulateQ_pure,
          StateT.run_pure, map_pure]
        rfl
      · have hd' : d ∉ s.2.2 := fun h => hd (hs.2 d h)
        simp only [nest, StateT.run_mk, rImpl_d, gImpl_d, hd, ite_false, simulateQ_map,
          simulateQ_spec_query, StateT.run_map, Functor.map_map]
        erw [gImpl_d]
        simp only [hd', ite_false, Functor.map_map]
        rfl
    · by_cases hk : s.1.1 = j
      · have h0 : s.2.1 = 0 := hs.1 hk.le
        simp only [nest, StateT.run_mk, rImpl_c, gImpl_c, hk, ite_true, simulateQ_map,
          simulateQ_spec_query, StateT.run_map, Functor.map_map]
        erw [gImpl_c]
        simp only [h0, Nat.zero_lt_one, decide_true, Bool.and_true, Functor.map_map]
        rfl
      · simp only [nest, StateT.run_mk, rImpl_c, gImpl_c, hk, ite_false, simulateQ_map,
          StateT.run_map, gImpl_liftM, Functor.map_map, decide_eq_true_eq]
        rfl
  have hinv : ∀ t s, RInv j s → ∀ y ∈ support (((nest (gImpl kem dem keys
      fun k _ => b && decide (k < 1)) (rImpl kem dem j fun u => (keys u).1)) t).run s),
      RInv j y.2 := by
    intro t s hs y hy
    rcases t with (t | d) | c
    · simp only [nest, StateT.run_mk, rImpl_u, simulateQ_map, simulateQ_spec_query,
        StateT.run_map] at hy
      erw [gImpl_u] at hy
      simp only [support_map, Set.mem_image] at hy
      obtain ⟨_, ⟨_, ⟨_, _, rfl⟩, rfl⟩, rfl⟩ := hy
      exact hs
    · by_cases hd : d ∈ s.1.2
      · simp only [nest, StateT.run_mk, rImpl_d, hd, ite_true, simulateQ_pure,
          StateT.run_pure, map_pure, support_pure, Set.mem_singleton_iff] at hy
        subst hy
        exact hs
      · simp only [nest, StateT.run_mk, rImpl_d, hd, ite_false, simulateQ_map,
          simulateQ_spec_query, StateT.run_map] at hy
        erw [gImpl_d] at hy
        have hd' : d ∉ s.2.2 := fun h => hd (hs.2 d h)
        simp only [hd', ite_false, support_map, Set.mem_image] at hy
        obtain ⟨_, ⟨_, ⟨_, _, rfl⟩, rfl⟩, rfl⟩ := hy
        exact hs
    · by_cases hk : s.1.1 = j
      · simp only [nest, StateT.run_mk, rImpl_c, hk, ite_true, simulateQ_map,
          simulateQ_spec_query, StateT.run_map] at hy
        erw [gImpl_c] at hy
        simp only [support_map, Set.mem_image] at hy
        obtain ⟨_, ⟨_, ⟨e, _, rfl⟩, rfl⟩, rfl⟩ := hy
        refine ⟨fun h => by simp at h, fun x hx => ?_⟩
        simp only [List.mem_cons] at hx ⊢
        rcases hx with hx | hx
        · exact Or.inl hx
        · exact Or.inr (hs.2 x hx)
      · simp only [nest, StateT.run_mk, rImpl_c, hk, ite_false, simulateQ_map,
          StateT.run_map, gImpl_liftM, support_map, Set.mem_image] at hy
        obtain ⟨_, ⟨_, ⟨e, _, rfl⟩, rfl⟩, rfl⟩ := hy
        refine ⟨fun h => hs.1 (by simp at h; omega), fun x hx => ?_⟩
        exact List.mem_cons_of_mem _ (hs.2 x hx)
  have key := map_run_simulateQ_eq_of_query_map_eq_inv' _ _ (RInv j) Prod.fst hinv hproj
    (A.run fun u => (keys u).1) ((0, []), (0, [])) ⟨fun _ => rfl, fun _ h => by simp at h⟩
  rw [StateT.run'_eq, StateT.run'_eq, simulateQ_map, StateT.run_map, nest_run, StateT.run'_eq]
  have e : ((((0 : ℕ), ([] : List (Fin n × (CK × CD)))), ((0 : ℕ), ([] : List (Fin n × (CK × CD)))))).1
      = (0, []) := rfl
  rw [e] at key
  rw [← key]
  simp only [Functor.map_map]
  rfl

/-- **Many notes from multi-user security.** With `n` recipients and a budget of `q` challenges,
the many-note advantage is at most the sum of `q` multi-user advantages with one challenge
(`mAdvantage … 1`: `n` public keys, decryption oracles for all users, one challenge to a user of
the adversary's choice), one per challenge index. No factor `n`. -/
theorem multi_cca_le_mu (kem : KEMScheme ProbComp K PK SK CK) (dem : DemR K M CD) (q : ℕ)
    (A : MAdversary n PK M (CK × CD)) :
    mAdvantage kem dem q A ≤ ∑ j ∈ Finset.range q, mAdvantage kem dem 1 (rAdv kem dem j A) := by
  have hR : (fun (_ : ℕ) (_ : Fin n) => false) = fun k _ => decide (k < 0) := by
    funext k u; simp
  rw [mAdvantage, hR, Measure.boolDist_comm]
  refine (Measure.boolDist_le_sum_range
    (fun i => 𝒟[mGame kem dem A fun k _ => decide (k < i)]) q).trans_eq
    (Finset.sum_congr rfl fun j _ => ?_)
  have hT := mGame_rAdv kem dem j A true
  have hF := mGame_rAdv kem dem j A false
  simp only [Bool.true_and, Bool.false_and] at hT hF
  have eT : (fun k (_ : Fin n) => if k = j then true else decide (k < j)) =
      fun k _ => decide (k < j + 1) := by
    funext k u
    by_cases h : k = j
    · simp [h]
    · simp only [h, ite_false]
      exact decide_eq_decide.2 ⟨fun h' => by omega, fun h' => by omega⟩
  have eF : (fun k (_ : Fin n) => if k = j then false else decide (k < j)) =
      fun k _ => decide (k < j) := by
    funext k u
    by_cases h : k = j
    · simp [h]
    · simp [h]
  rw [eT] at hT
  rw [eF] at hF
  rw [mAdvantage, hT, hF, Measure.boolDist_comm]

/-- **Multi-user to single-user.** The multi-user advantage with one challenge is at most `n`
one-note IND-CCA advantages (`multi_cca_le` with `q = 1`: the reduction embeds its key as one
user). With `multi_cca_le_mu` this recovers the `q · n` bound. -/
theorem mu_le_su [NeZero n] [Inhabited M] (kem : KEMScheme ProbComp K PK SK CK)
    (dem : DemR K M CD) (B : MAdversary n PK M (CK × CD)) :
    mAdvantage kem dem 1 B ≤ ∑ i ∈ Finset.range n, ccaAdvantage kem dem (redAdv kem dem i B) := by
  simpa using multi_cca_le kem dem 1 B

/-- Both forms together: `q` multi-user terms, each at most `n` single-user terms. -/
theorem multi_cca_le_mu_su [NeZero n] [Inhabited M] (kem : KEMScheme ProbComp K PK SK CK)
    (dem : DemR K M CD) (q : ℕ) (A : MAdversary n PK M (CK × CD)) :
    mAdvantage kem dem q A ≤
      ∑ j ∈ Finset.range q, ∑ i ∈ Finset.range n,
        ccaAdvantage kem dem (redAdv kem dem i (rAdv kem dem j A)) :=
  (multi_cca_le_mu kem dem q A).trans (Finset.sum_le_sum fun _ _ => mu_le_su kem dem _)

end Tzel.Spec.MultiUser
