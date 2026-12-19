import Tzel.Spec.NoteEnc
import Tzel.Common.UntilBad
import VCVio.OracleComp.QueryTracking.RandomOracle.Simulation

/-!
# Spec.NonceRO — the derived nonce in the random-oracle model (ROADMAP E1)

The memo ciphertext uses one key for the AEAD and for its nonce (`core/src/lib.rs`
`derive_note_aead_nonce`, called by `encrypt_note_deterministic`):

```
key            = H(ss_v)
nonce          = BLAKE2s("mnonSP__", key || pt)[0..12)
encrypted_data = ChaCha20-Poly1305(key, nonce, pt)
```

`Spec/NoteEnc.lean` leaves the derived nonce as a joint assumption on BLAKE2s and
ChaCha20-Poly1305 (`nonceAdvantage`), and shows that "`H_mnon` is a PRF" and "the AEAD is
IND-CPA" do not imply it. Here `H_mnon` is a random oracle on `(key, pt)` (`HSpec`; a 12-byte
truncation of a random oracle is a random oracle), lazily sampled (`roImpl`), and the
distinguisher may query it before and after it sees the ciphertext.

## What is proved

* `roNonceAdvantage_le_bad`: the real world (`nonce = H_mnon(k, pt)`) and the ideal world (uniform
  nonce) are identical until the distinguisher asks `H_mnon(k, pt)`. The proof programs the oracle
  at `(k, pt)` (`progRO`, `prog_run_eq`) and uses the identical-until-bad lemma of
  `Common/UntilBad.lean` (`prog_agree`, `roImpl_preserves`).
* `roNonceAdvantage_le`: asking `H_mnon(k, pt)` is recovering the AEAD key. The IND$ adversary
  `krRed` answers `H_mnon` itself and outputs `true` if a key it was asked about encrypts the
  plaintext to the ciphertext it got. On a real ciphertext that happens whenever the bad event
  does; on a uniform string at most `|Key| / |CT|` of the time (the string must be one of at most
  `|Key|` encryptions). So

  ```
  roNonceAdvantage ≤ randAdvantage(krRed) + |Key| / |CT|
  ```

  where `randAdvantage` is the one-time IND$ advantage of the AEAD: ciphertext under a uniform key
  against a uniform string, for a nonce and a plaintext chosen by the adversary. For
  ChaCha20-Poly1305 this is the standard pseudorandomness of the ChaCha20 keystream and the
  Poly1305 tag under a fresh key; `|Key| / |CT| = 2^256 / 2^(8·1080)` for TzEL's 1064-byte
  plaintexts.
* `demAdvantage_le`: TzEL's DEM, one-time IND-CPA, in the random-oracle model with
  oracle-querying adversaries: at most two IND$ terms and `|Key| / |CT|` per world. This replaces
  `tzDem_ind_cpa_le`'s AEAD and derived-nonce terms.
* `noteAdvantage_le`, `noteEnc_ro_le`: the whole note encryption (KEM, KDF, DEM) in the
  random-oracle model. The KEM reductions `kemRedRO` answer `H_mnon` themselves; the result is
  `noteEnc_ind_cpa_le` with its AEAD and derived-nonce terms replaced by IND$ terms and
  `|Key| / |CT|`. No joint assumption on BLAKE2s and ChaCha20-Poly1305 remains.

## Limitations

* The bound has no query count: the only way to hit `H_mnon(k, pt)` is to know `k`, and IND$
  bounds that by `|Key| / |CT|` whatever the number of queries.
* One note, IND-CPA. The many-note and IND-CCA bounds (`Spec/NoteEncMulti.lean`,
  `Spec/DemCCA.lean`, `Spec/NoteEncMultiCCA.lean`) are proved in the standard model with the
  `nonceAdvantage` term; their random-oracle versions are not formalized.
* IND$ is stronger than the one-time IND-CPA used by the standard-model bound. For
  ChaCha20-Poly1305 both follow from ChaCha20 being a PRF.
-/

namespace Tzel.Spec.NonceRO

open OracleSpec OracleComp ENNReal MeasureTheory

variable {Key Pt Nonce CT : Type} [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce]

/-- `H_mnon` as an oracle on `(key, plaintext)`. -/
abbrev HSpec (Key Pt Nonce : Type) := (Key × Pt →ₒ Nonce)
/-- The distinguisher's oracles: uniform sampling and `H_mnon`. -/
abbrev RSpec (Key Pt Nonce : Type) := unifSpec + HSpec Key Pt Nonce
/-- The random oracle's table. -/
abbrev Cache (Key Pt Nonce : Type) := (HSpec Key Pt Nonce).QueryCache

/-- The random-oracle model: sampling forwarded, `H_mnon` a lazy random oracle. -/
def roImpl : QueryImpl (RSpec Key Pt Nonce) (StateT (Cache Key Pt Nonce) ProbComp) :=
  unifFwdImpl (HSpec Key Pt Nonce) + (HSpec Key Pt Nonce).randomOracle

/-- The random oracle programmed at `x₀` with the answer `n`. -/
def progRO (x₀ : Key × Pt) (n : Nonce) :
    QueryImpl (HSpec Key Pt Nonce) (StateT (Cache Key Pt Nonce) ProbComp) := ⟨fun x =>
  if x = x₀ then (StateT.mk fun c => pure (n, c.cacheQuery x₀ n) : StateT _ ProbComp Nonce)
  else (HSpec Key Pt Nonce).randomOracle x⟩

/-- The random-oracle model with `H_mnon` programmed at `x₀`. -/
def progImpl (x₀ : Key × Pt) (n : Nonce) :
    QueryImpl (RSpec Key Pt Nonce) (StateT (Cache Key Pt Nonce) ProbComp) :=
  unifFwdImpl (HSpec Key Pt Nonce) + progRO x₀ n

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] in
theorem unif_run (t : unifSpec.Domain) (c : Cache Key Pt Nonce) :
    ((unifFwdImpl (HSpec Key Pt Nonce) t).run c : ProbComp (unifSpec.Range t × _)) =
      (fun u => (u, c)) <$> (query t : ProbComp _) := by
  simp [unifFwdImpl, QueryImpl.liftTarget_apply]

/-- Running the programmed oracle from `c` is running the random oracle from `c` with `x₀ ↦ n`
added, as long as `c` has nothing else at `x₀`. -/
theorem prog_run_eq {α : Type} (x₀ : Key × Pt) (n : Nonce)
    (oa : OracleComp (RSpec Key Pt Nonce) α) (c : Cache Key Pt Nonce)
    (hc : c x₀ = none ∨ c x₀ = some n) :
    Prod.map id (fun c => c.cacheQuery x₀ n) <$> (simulateQ (progImpl x₀ n) oa).run c =
      (simulateQ roImpl oa).run (c.cacheQuery x₀ n) := by
  refine OracleComp.map_run_simulateQ_eq_of_query_map_eq_inv' (progImpl x₀ n) roImpl
    (fun c => c x₀ = none ∨ c x₀ = some n) (fun c => c.cacheQuery x₀ n) ?_ ?_ oa c hc
  · intro t s hs y hy
    rcases t with t | x
    · simp only [progImpl, QueryImpl.add_apply_inl] at hy
      rw [unifFwdImpl.snd_eq_of_mem_support_run t s hy]
      exact hs
    · simp only [progImpl, QueryImpl.add_apply_inr, progRO] at hy
      by_cases hx : x = x₀
      · subst hx
        simp only [ite_true, StateT.run_mk, support_pure, Set.mem_singleton_iff] at hy
        subst hy
        simp
      · simp only [hx, ite_false, randomOracle.run_eq] at hy
        cases hsx : s x with
        | some u =>
            simp only [hsx, support_pure, Set.mem_singleton_iff] at hy
            subst hy; exact hs
        | none =>
            simp only [hsx, support_bind, support_pure, Set.mem_iUnion,
              Set.mem_singleton_iff] at hy
            obtain ⟨u, -, rfl⟩ := hy
            simpa [Ne.symm hx] using hs
  · intro t s hs
    rcases t with t | x
    · simp only [progImpl, roImpl, QueryImpl.add_apply_inl]
      rfl
    · simp only [progImpl, roImpl, QueryImpl.add_apply_inr, progRO]
      by_cases hx : x = x₀
      · subst hx
        simp only [ite_true, StateT.run_mk, map_pure, randomOracle.run_eq,
          QueryCache.cacheQuery_self, Prod.map]
        congr 2
        ext t
        by_cases ht : t = x
        · subst ht; simp
        · simp [ht]
      · simp only [hx, ite_false, randomOracle.run_eq, QueryCache.cacheQuery_of_ne _ _ hx]
        cases hsx : s x with
        | some u => simp
        | none =>
            simp only [map_bind, map_pure, Prod.map]
            refine bind_congr fun u => ?_
            congr 2
            ext t
            by_cases ht : t = x
            · subst ht; simp [hx]
            · by_cases ht0 : t = x₀
              · subst ht0; simp [ht]
              · simp [ht, ht0]

/-- The flag: `H_mnon` has been asked at `x₀`. -/
def Bad (x₀ : Key × Pt) (c : Cache Key Pt Nonce) : Prop := (c x₀).isSome

instance (x₀ : Key × Pt) (c : Cache Key Pt Nonce) : Decidable (Bad x₀ c) := by
  unfold Bad; infer_instance

theorem roImpl_preserves (x₀ : Key × Pt) :
    QueryImpl.PreservesInv (roImpl (Key := Key) (Pt := Pt) (Nonce := Nonce)) (Bad x₀) := by
  intro t s hs y hy
  rcases t with t | x
  · simp only [roImpl, QueryImpl.add_apply_inl] at hy
    rw [unifFwdImpl.snd_eq_of_mem_support_run t s hy]
    exact hs
  · simp only [roImpl, QueryImpl.add_apply_inr, randomOracle.run_eq] at hy
    cases hsx : s x with
    | some u =>
        simp only [hsx, support_pure, Set.mem_singleton_iff] at hy
        subst hy; exact hs
    | none =>
        simp only [hsx, support_bind, support_pure, Set.mem_iUnion, Set.mem_singleton_iff] at hy
        obtain ⟨u, -, rfl⟩ := hy
        by_cases hx : x₀ = x
        · subst hx; simp [Bad]
        · simpa [Bad, hx] using hs

/-- The programmed and the plain random oracle agree until `H_mnon` is asked at `x₀`. -/
theorem prog_agree (x₀ : Key × Pt) (n : Nonce) :
    QueryImpl.AgreeUntilBad (progImpl x₀ n) roImpl (Bad x₀) := by
  refine QueryImpl.AgreeUntilBad.add (QueryImpl.AgreeUntilBad.of_run_eq fun _ _ _ => rfl)
    (QueryImpl.AgreeUntilBad.of_run_eq_or_bad fun x s hs => ?_)
  by_cases hx : x = x₀
  · subst hx
    refine Or.inr ⟨fun z hz => ?_, fun z hz => ?_⟩
    · simp only [progRO, ite_true, StateT.run_mk, support_pure, Set.mem_singleton_iff] at hz
      subst hz; simp [Bad]
    · have hs' : s x = none := by simpa [Bad] using hs
      simp only [randomOracle.run_eq, hs', support_bind, support_pure, Set.mem_iUnion,
        Set.mem_singleton_iff] at hz
      obtain ⟨u, -, rfl⟩ := hz
      simp [Bad]
  · exact Or.inl (by simp [progRO, hx])

/-! ## The derived-nonce game with `H_mnon` a random oracle -/

/-- A derived-nonce distinguisher with access to `H_mnon`: it chooses a plaintext, then gets a
nonce and the AEAD ciphertext under it. -/
structure RONonceAdversary (Key Pt Nonce CT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the plaintext. -/
  choose : OracleComp (RSpec Key Pt Nonce) (Pt × State)
  /-- Guess whether the nonce is `H_mnon(key, pt)`. -/
  guess : State → Nonce → CT → OracleComp (RSpec Key Pt Nonce) Bool

variable [SampleableType Key]

/-- Real world: the nonce is `H_mnon(k, pt)`, from the oracle the distinguisher queries. -/
def roReal (aead : Key → Nonce → Pt → CT) (D : RONonceAdversary Key Pt Nonce CT) :
    ProbComp Bool := do
  let k ← $ᵗ Key
  let z ← (simulateQ roImpl D.choose).run ∅
  let w ← ((HSpec Key Pt Nonce).randomOracle (k, z.1.1)).run z.2
  (simulateQ roImpl (D.guess z.1.2 w.1 (aead k w.1 z.1.1))).run' w.2

/-- Ideal world: the nonce is uniform and independent of the oracle. -/
def roIdeal (aead : Key → Nonce → Pt → CT) (D : RONonceAdversary Key Pt Nonce CT) :
    ProbComp Bool := do
  let k ← $ᵗ Key
  let z ← (simulateQ roImpl D.choose).run ∅
  let n ← $ᵗ Nonce
  (simulateQ roImpl (D.guess z.1.2 n (aead k n z.1.1))).run' z.2

/-- The derived-nonce advantage with `H_mnon` a random oracle. -/
noncomputable def roNonceAdvantage (aead : Key → Nonce → Pt → CT)
    (D : RONonceAdversary Key Pt Nonce CT) : ℝ≥0∞ :=
  𝒟[roReal aead D].boolDist 𝒟[roIdeal aead D]

/-- The bad event, in the ideal world: the distinguisher asked `H_mnon(k, pt)`. -/
def roBad (aead : Key → Nonce → Pt → CT) (D : RONonceAdversary Key Pt Nonce CT) :
    ProbComp Bool := do
  let k ← $ᵗ Key
  let z ← (simulateQ roImpl D.choose).run ∅
  let n ← $ᵗ Nonce
  let w ← (simulateQ roImpl (D.guess z.1.2 n (aead k n z.1.1))).run z.2
  pure (decide (Bad (k, z.1.1) w.2))

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [SampleableType Key] in
theorem ev_fst {σ : Type} (mx : ProbComp (Bool × σ)) :
    𝒟[Prod.fst <$> mx] {true} = Pr{let z ← mx}[z.1 = true] := by
  rw [prEvent_eq_evalDist_decide]
  simp only [Bool.decide_eq_true]
  rw [map_eq_bind_pure_comp]
  rfl

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [SampleableType Key] in
theorem ev_dec {α : Type} (mx : ProbComp α) (p : α → Prop) [DecidablePred p] :
    𝒟[mx >>= fun w => pure (decide (p w))] {true} = Pr{let z ← mx}[p z] := by
  rw [prEvent_eq_evalDist_decide]

omit [SampleableType Key] in
/-- One step for a fixed nonce, when `x₀` is not cached: the run with `x₀ ↦ n` programmed and
the plain run differ on `true` by at most the bad mass of the plain run. -/
theorem step_le (x₀ : Key × Pt) (n : Nonce) (G : OracleComp (RSpec Key Pt Nonce) Bool)
    (c : Cache Key Pt Nonce) (hc : c x₀ = none) :
    𝒟[(simulateQ roImpl G).run' (c.cacheQuery x₀ n)] {true} ≤
        𝒟[(simulateQ roImpl G).run' c] {true} +
          𝒟[(simulateQ roImpl G).run c >>= fun w => pure (decide (Bad x₀ w.2))] {true} ∧
      𝒟[(simulateQ roImpl G).run' c] {true} ≤
        𝒟[(simulateQ roImpl G).run' (c.cacheQuery x₀ n)] {true} +
          𝒟[(simulateQ roImpl G).run c >>= fun w => pure (decide (Bad x₀ w.2))] {true} := by
  have hp : (simulateQ roImpl G).run' (c.cacheQuery x₀ n) =
      Prod.fst <$> (simulateQ (progImpl x₀ n) G).run c := by
    rw [StateT.run'_eq, ← prog_run_eq x₀ n G c (Or.inl hc), Functor.map_map]
    rfl
  rw [hp, StateT.run'_eq, ev_fst, ev_fst, ev_dec]
  exact ⟨(prog_agree x₀ n).prEvent_simulateQ_run_le_add_bad_right (roImpl_preserves x₀) G c _,
    (prog_agree x₀ n).symm.prEvent_simulateQ_run_le_add_bad_left (roImpl_preserves x₀) G c _⟩

omit [SampleableType Key] in
/-- Once `x₀` is cached, every later run of the random oracle keeps it cached. -/
theorem bad_one (x₀ : Key × Pt) (G : Nonce → OracleComp (RSpec Key Pt Nonce) Bool)
    (c : Cache Key Pt Nonce) (hc : Bad x₀ c) :
    𝒟[($ᵗ Nonce) >>= fun n => (simulateQ roImpl (G n)).run c >>= fun w =>
      pure (decide (Bad x₀ w.2))] {true} = 1 := by
  have h : (($ᵗ Nonce) >>= fun n => (simulateQ roImpl (G n)).run c >>= fun w =>
      (pure (decide (Bad x₀ w.2)) : ProbComp Bool)) =ᵈ (pure true : ProbComp Bool) := by
    refine EvalDistEq.trans (EvalDistEq.bind_right _ fun n => ?_)
      (OracleComp.EvalDistEq.bind_const _ _)
    refine EvalDistEq.trans (OracleComp.EvalDistEq.bind_congr_of_support _ fun w hw => ?_)
      (OracleComp.EvalDistEq.bind_const _ (pure true))
    have := OracleComp.simulateQ_run_preservesInv roImpl (Bad x₀) (roImpl_preserves x₀) (G n) c
      hc w hw
    simp only [this, decide_true]
    exact EvalDistEq.rfl
  rw [h.evalDist_eq]
  simp

/-- **The derived nonce is the uniform nonce until the distinguisher asks `H_mnon(k, pt)`.** The
random-oracle derived-nonce advantage is at most the probability, in the ideal world, that the
distinguisher queries `H_mnon` at the real key and its plaintext. -/
theorem roNonceAdvantage_le_bad (aead : Key → Nonce → Pt → CT)
    (D : RONonceAdversary Key Pt Nonce CT) :
    roNonceAdvantage aead D ≤ 𝒟[roBad aead D] {true} := by
  rw [roNonceAdvantage, Measure.boolDist, ENNReal.absDiff_le_iff]
  constructor
  all_goals
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun k _ => ?_
    refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
      (measurableSet_singleton true) fun z _ => ?_
    by_cases hb : Bad (k, z.1.1) z.2
    · rw [bad_one _ _ _ hb]
      exact prob_le_one.trans le_add_self
    · have hz : z.2 (k, z.1.1) = none := by simpa [Bad] using hb
      simp only [randomOracle.run_eq, hz, bind_assoc, pure_bind]
      refine OracleComp.evalDist_bind_apply_le_add_of_support _ _ _ _
        (measurableSet_singleton true) fun n _ => ?_
      first
        | exact (step_le (k, z.1.1) n _ z.2 hz).1
        | exact (step_le (k, z.1.1) n _ z.2 hz).2

/-! ## Asking `H_mnon(k, pt)` means recovering the key -/

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [SampleableType Key] in
/-- An upper bound on an event under every possible continuation bounds it after the bind. -/
theorem evalDist_bind_apply_le_of_support {α : Type} (mx : ProbComp α) (f : α → ProbComp Bool)
    {r : ℝ≥0∞} (h : ∀ a ∈ support mx, 𝒟[f a] {true} ≤ r) : 𝒟[mx >>= f] {true} ≤ r := by
  induction mx using OracleComp.inductionOn with
  | pure a => simpa only [pure_bind] using h a (by simp)
  | query_bind t k ih =>
    let : MeasurableSpace (unifSpec.Range t) := ⊤
    rw [bind_assoc, evalDist_bind_of_discrete,
      Measure.bind_apply (measurableSet_singleton true) Measurable.of_discrete.aemeasurable]
    calc
      _ ≤ ∫⁻ _u, r ∂𝒟[(query t : ProbComp (unifSpec.Range t))] :=
        lintegral_mono fun u ↦ ih u fun a ha ↦
          h a (MonadAttach.mem_support_bind.mpr ⟨u, by simp, ha⟩)
      _ = r := by rw [lintegral_const, evalDist_apply_univ_eq_one, mul_one]

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [SampleableType Key] in
theorem pure_decide_le {P Q : Prop} [Decidable P] [Decidable Q] (h : P → Q) :
    𝒟[(pure (decide P) : ProbComp Bool)] {true} ≤ 𝒟[(pure (decide Q) : ProbComp Bool)] {true} := by
  by_cases hq : Q
  · have h1 : 𝒟[(pure (decide Q) : ProbComp Bool)] {true} = 1 := by simp [hq]
    rw [h1]
    exact prob_le_one
  · have hp : ¬P := fun hp => hq (h hp)
    simp [hp, hq]

/-- One-time IND$ adversary against nonce-based encryption: it chooses the nonce and the
plaintext, and gets the ciphertext under a uniform key or a uniform string. -/
structure RandAdversary (Nonce Pt CT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the nonce and the plaintext. -/
  choose : ProbComp (Nonce × Pt × State)
  /-- Guess whether the ciphertext is real. -/
  guess : State → CT → ProbComp Bool

variable [SampleableType CT]

/-- IND$ real world: `aead k n pt` under a uniform key. -/
def randReal (aead : Key → Nonce → Pt → CT) (B : RandAdversary Nonce Pt CT) : ProbComp Bool := do
  let k ← $ᵗ Key
  let y ← B.choose
  B.guess y.2.2 (aead k y.1 y.2.1)

/-- IND$ random world: a uniform string. -/
def randIdeal (B : RandAdversary Nonce Pt CT) : ProbComp Bool := do
  let y ← B.choose
  let c ← $ᵗ CT
  B.guess y.2.2 c

/-- One-time IND$ advantage of the AEAD (ChaCha20-Poly1305: the ChaCha20 keystream and the
Poly1305 tag under a fresh key look uniform). -/
noncomputable def randAdvantage (aead : Key → Nonce → Pt → CT) (B : RandAdversary Nonce Pt CT) :
    ℝ≥0∞ :=
  𝒟[randReal aead B].boolDist 𝒟[randIdeal B]

variable [Fintype Key] [DecidableEq CT]

/-- The IND$ adversary: it runs the distinguisher with a uniform nonce, answering `H_mnon` itself,
and outputs `true` if some key it asked `H_mnon` about, with the chosen plaintext, explains the
ciphertext. -/
def krRed (aead : Key → Nonce → Pt → CT) (D : RONonceAdversary Key Pt Nonce CT) :
    RandAdversary Nonce Pt CT where
  State := ((Pt × D.State) × Cache Key Pt Nonce) × Nonce
  choose := do
    let z ← (simulateQ roImpl D.choose).run ∅
    let n ← $ᵗ Nonce
    pure (n, z.1.1, (z, n))
  guess st c := do
    let w ← (simulateQ roImpl (D.guess st.1.1.2 st.2 c)).run st.1.2
    pure (decide (∃ k' : Key, (w.2 (k', st.1.1.1)).isSome ∧ aead k' st.2 st.1.1.1 = c))

omit [SampleableType CT] in
/-- The bad event implies that `krRed` outputs `true` on a real ciphertext. -/
theorem bad_le_randReal (aead : Key → Nonce → Pt → CT) (D : RONonceAdversary Key Pt Nonce CT) :
    𝒟[roBad aead D] {true} ≤ 𝒟[randReal aead (krRed aead D)] {true} := by
  simp only [roBad, randReal, krRed, bind_assoc, pure_bind]
  refine OracleComp.evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true)
    fun k _ => ?_
  refine OracleComp.evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true)
    fun z _ => ?_
  refine OracleComp.evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true)
    fun n _ => ?_
  refine OracleComp.evalDist_bind_apply_mono_of_support _ _ _ (measurableSet_singleton true)
    fun w _ => ?_
  exact pure_decide_le fun hb => ⟨k, hb, rfl⟩

omit [SampleableType Key] in
/-- On a uniform string, `krRed` outputs `true` with probability at most `|Key| / |CT|`: the
string must be one of the at most `|Key|` encryptions of the plaintext under the nonce. -/
theorem randIdeal_le (aead : Key → Nonce → Pt → CT) (D : RONonceAdversary Key Pt Nonce CT) :
    𝒟[randIdeal (krRed aead D)] {true} ≤ (Nat.card Key : ℝ≥0∞) / Nat.card CT := by
  simp only [randIdeal, krRed, bind_assoc, pure_bind]
  refine evalDist_bind_apply_le_of_support _ _ fun z _ => ?_
  refine evalDist_bind_apply_le_of_support _ _ fun n _ => ?_
  let S : Set CT := Set.range fun k' : Key => aead k' n z.1.1
  calc _ ≤ 𝒟[($ᵗ CT) >>= fun c => (pure (decide (c ∈ S)) : ProbComp Bool)] {true} := by
        refine OracleComp.evalDist_bind_apply_mono_of_support _ _ _
          (measurableSet_singleton true) fun c _ => ?_
        refine evalDist_bind_apply_le_of_support _ _ fun w _ => ?_
        exact pure_decide_le fun ⟨k', _, hk'⟩ => ⟨k', hk'⟩
    _ ≤ (S.encard : ℝ≥0∞) / Nat.card CT := by
        let _ : MeasurableSpace CT := ⊤
        have : DiscreteMeasurableSpace CT := ⟨fun _ => trivial⟩
        rw [ev_dec ($ᵗ CT) (fun c => c ∈ S), prEvent_eq_evalDist_of_discrete, Set.ofPred_mem_eq]
        exact SampleableType.evalDist_uniformSample_le_encard_div S
    _ ≤ (Nat.card Key : ℝ≥0∞) / Nat.card CT := by
        gcongr
        calc (S.encard : ℝ≥0∞) ≤ ((Set.univ : Set Key).encard : ℝ≥0∞) := by
              gcongr
              show (Set.range _).encard ≤ _
              rw [← Set.image_univ]
              exact Set.encard_image_le _ _
          _ = Nat.card Key := by simp [Set.encard_univ]

/-- **The derived nonce in the random-oracle model.** With `H_mnon` a random oracle that the
distinguisher may query, the derived-nonce advantage is at most the one-time IND$ advantage of
the AEAD for `krRed` plus `|Key| / |CT|`. -/
theorem roNonceAdvantage_le (aead : Key → Nonce → Pt → CT) (D : RONonceAdversary Key Pt Nonce CT) :
    roNonceAdvantage aead D ≤
      randAdvantage aead (krRed aead D) + (Nat.card Key : ℝ≥0∞) / Nat.card CT := by
  have hr : 𝒟[randReal aead (krRed aead D)] {true} ≤
      𝒟[randIdeal (krRed aead D)] {true} + randAdvantage aead (krRed aead D) :=
    (ENNReal.absDiff_le_iff.mp le_rfl).1
  refine (roNonceAdvantage_le_bad aead D).trans ((bad_le_randReal aead D).trans (hr.trans ?_))
  rw [add_comm]
  gcongr
  exact randIdeal_le aead D

/-! ## TzEL's DEM in the random-oracle model -/

/-- A one-time DEM adversary with access to `H_mnon`: two plaintexts, then a guess from the
ciphertext `(nonce, encrypted_data)`. -/
structure RODemAdversary (Key Pt Nonce CT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the two plaintexts. -/
  choose : OracleComp (RSpec Key Pt Nonce) (Pt × Pt × State)
  /-- Guess from the ciphertext. -/
  guess : State → Nonce × CT → OracleComp (RSpec Key Pt Nonce) Bool

/-- The DEM adversary encrypting its left (`b = true`) or right plaintext, as a derived-nonce
distinguisher. -/
def demRed (A : RODemAdversary Key Pt Nonce CT) (b : Bool) : RONonceAdversary Key Pt Nonce CT where
  State := A.State
  choose := do
    let m ← A.choose
    pure (if b then m.1 else m.2.1, m.2.2)
  guess st n c := A.guess st (n, c)

/-- TzEL's DEM with `H_mnon` a random oracle, world `b`: `k` uniform, `nonce = H_mnon(k, m_b)`,
the adversary sees `(nonce, aead k nonce m_b)` and may query `H_mnon` before and after. This is
`roReal` for `demRed A b`. -/
def demExp (aead : Key → Nonce → Pt → CT) (A : RODemAdversary Key Pt Nonce CT) (b : Bool) :
    ProbComp Bool :=
  roReal aead (demRed A b)

/-- One-time IND-CPA advantage of TzEL's DEM in the random-oracle model. -/
noncomputable def demAdvantage (aead : Key → Nonce → Pt → CT) (A : RODemAdversary Key Pt Nonce CT) :
    ℝ≥0∞ :=
  𝒟[demExp aead A true].boolDist 𝒟[demExp aead A false]

/-- The IND$ adversary for the uniform-nonce world: it answers `H_mnon` itself and submits the
plaintext of world `b` with a uniform nonce. -/
def randRed (A : RODemAdversary Key Pt Nonce CT) (b : Bool) : RandAdversary Nonce Pt CT where
  State := (A.State × Cache Key Pt Nonce) × Nonce
  choose := do
    let z ← (simulateQ roImpl A.choose).run ∅
    let n ← $ᵗ Nonce
    pure (n, if b then z.1.1 else z.1.2.1, ((z.1.2.2, z.2), n))
  guess st c := (simulateQ roImpl (A.guess st.1.1 (st.2, c))).run' st.1.2

omit [Fintype Key] [DecidableEq CT] [SampleableType CT] in
theorem randReal_randRed (aead : Key → Nonce → Pt → CT) (A : RODemAdversary Key Pt Nonce CT)
    (b : Bool) : randReal aead (randRed A b) = roIdeal aead (demRed A b) := by
  simp only [randReal, randRed, roIdeal, demRed, simulateQ_bind, simulateQ_pure, StateT.run_bind,
    StateT.run_pure, bind_assoc, pure_bind]

omit [Fintype Key] [DecidableEq CT] [SampleableType Key] in
theorem randIdeal_randRed (A : RODemAdversary Key Pt Nonce CT) :
    randIdeal (randRed A true) = randIdeal (randRed A false) := by
  simp only [randIdeal, randRed, bind_assoc, pure_bind]

/-- **TzEL's DEM in the random-oracle model.** With `H_mnon` a random oracle that the adversary
may query, the one-time IND-CPA advantage of the DEM (derived nonce, shared key) is at most, per
world, two one-time IND$ advantages of the AEAD plus `|Key| / |CT|`. No joint assumption on
BLAKE2s and ChaCha20-Poly1305 remains. -/
theorem demAdvantage_le (aead : Key → Nonce → Pt → CT) (A : RODemAdversary Key Pt Nonce CT) :
    demAdvantage aead A ≤
      (randAdvantage aead (krRed aead (demRed A true)) + (Nat.card Key : ℝ≥0∞) / Nat.card CT +
        randAdvantage aead (randRed A true)) +
      (randAdvantage aead (randRed A false) +
        (randAdvantage aead (krRed aead (demRed A false)) +
          (Nat.card Key : ℝ≥0∞) / Nat.card CT)) := by
  have hT := roNonceAdvantage_le aead (demRed A true)
  have hF := roNonceAdvantage_le aead (demRed A false)
  have hrT : randAdvantage aead (randRed A true) =
      𝒟[roIdeal aead (demRed A true)].boolDist 𝒟[randIdeal (randRed A true)] := by
    rw [randAdvantage, randReal_randRed]
  have hrF : randAdvantage aead (randRed A false) =
      𝒟[randIdeal (randRed A true)].boolDist 𝒟[roIdeal aead (demRed A false)] := by
    rw [randAdvantage, randReal_randRed, randIdeal_randRed, Measure.boolDist_comm]
  rw [demAdvantage, demExp, demExp, hrT, hrF]
  rw [roNonceAdvantage] at hT hF
  refine (Measure.boolDist_triangle _ 𝒟[randIdeal (randRed A true)] _).trans
    (add_le_add ?_ ?_)
  · exact (Measure.boolDist_triangle _ 𝒟[roIdeal aead (demRed A true)] _).trans
      (add_le_add hT le_rfl)
  · refine (Measure.boolDist_triangle _ 𝒟[roIdeal aead (demRed A false)] _).trans
      (add_le_add le_rfl ?_)
    rw [Measure.boolDist_comm]
    exact hF

/-! ## TzEL note encryption in the random-oracle model -/

section Note

variable {PK SK CK : Type}

/-- A one-time IND-CPA adversary against note encryption with access to `H_mnon`. -/
structure RONoteAdversary (PK Key Pt Nonce CT CK : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose two plaintexts from the recipient's public key. -/
  choose : PK → OracleComp (RSpec Key Pt Nonce) (Pt × Pt × State)
  /-- Guess from the ciphertext `(ct_v, (nonce, encrypted_data))`. -/
  guess : State → CK × (Nonce × CT) → OracleComp (RSpec Key Pt Nonce) Bool

/-- Note encryption with `H_mnon` a random oracle, world `b`: the KEM `kem` (for TzEL
`tzKem kem kdf`, FrodoKEM with `H` on the shared secret) gives `(ct_v, key)`, the nonce is
`H_mnon(key, m_b)`. -/
def noteExp (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (A : RONoteAdversary PK Key Pt Nonce CT CK) (b : Bool) : ProbComp Bool := do
  let ks ← kem.keygen
  let z ← (simulateQ roImpl (A.choose ks.1)).run ∅
  let ck ← kem.encaps ks.1
  let w ← ((HSpec Key Pt Nonce).randomOracle (ck.2, if b then z.1.1 else z.1.2.1)).run z.2
  (simulateQ roImpl (A.guess z.1.2.2
    (ck.1, (w.1, aead ck.2 w.1 (if b then z.1.1 else z.1.2.1))))).run' w.2

/-- One-time IND-CPA advantage of note encryption in the random-oracle model. -/
noncomputable def noteAdvantage (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (A : RONoteAdversary PK Key Pt Nonce CT CK) : ℝ≥0∞ :=
  𝒟[noteExp kem aead A true].boolDist 𝒟[noteExp kem aead A false]

/-- The KEM IND-CPA game with the bit fixed. -/
def kemCpaExp (kem : KEMScheme ProbComp Key PK SK CK) (B : kem.IND_CPA_Adversary) (real : Bool) :
    ProbComp Bool := do
  let ks ← kem.keygen
  let st ← B.preChallenge ks.1
  let ck ← kem.encaps ks.1
  let kr ← $ᵗ Key
  B.postChallenge st ck.1 (if real then ck.2 else kr)

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [SampleableType CT]
  [Fintype Key] [DecidableEq CT] in
theorem kemCpa_advantage_eq (kem : KEMScheme ProbComp Key PK SK CK) (B : kem.IND_CPA_Adversary) :
    kem.IND_CPA_Advantage ProbCompRuntime.probComp B =
      𝒟[kemCpaExp kem B true].boolDist 𝒟[kemCpaExp kem B false] := by
  rw [KEMScheme.IND_CPA_Advantage, ProbCompRuntime.probComp_evalDist,
    ← evalDist_boolBias_bind_uniformBool]
  congr 1
  refine EvalDistEq.evalDist_eq ?_
  have hc : (do
      let b ← ($ᵗ Bool : ProbComp Bool)
      let z ← if b then kemCpaExp kem B true else kemCpaExp kem B false
      pure (b == z)) = (do
      let b ← ($ᵗ Bool : ProbComp Bool)
      let z ← kemCpaExp kem B b
      pure (b == z)) := by
    refine bind_congr fun b => ?_
    cases b <;> rfl
  rw [hc]
  simp only [KEMScheme.IND_CPA_Game, kemCpaExp, ProbCompRuntime.probComp_liftProbComp, bind_assoc]
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
  refine EvalDistEq.bind_right _ fun ks => ?_
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _)
  refine EvalDistEq.bind_right _ fun st => ?_
  refine EvalDistEq.bind_right _ fun b => ?_
  rfl

/-- The KEM adversary for world `b`: it answers `H_mnon` itself and encrypts `m_b` under the
challenge key. -/
def kemRedRO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (A : RONoteAdversary PK Key Pt Nonce CT CK) (b : Bool) : kem.IND_CPA_Adversary where
  State := (Pt × Pt × A.State) × Cache Key Pt Nonce
  preChallenge pk := (simulateQ roImpl (A.choose pk)).run ∅
  postChallenge z c k := do
    let w ← ((HSpec Key Pt Nonce).randomOracle (k, if b then z.1.1 else z.1.2.1)).run z.2
    (simulateQ roImpl (A.guess z.1.2.2 (c, (w.1, aead k w.1 (if b then z.1.1 else z.1.2.1))))).run'
      w.2

/-- The DEM adversary: it makes the recipient's key pair and the KEM ciphertext itself. -/
def demRedN (kem : KEMScheme ProbComp Key PK SK CK) (A : RONoteAdversary PK Key Pt Nonce CT CK) :
    RODemAdversary Key Pt Nonce CT where
  State := A.State × CK
  choose := do
    let ks ← (liftM kem.keygen : OracleComp (RSpec Key Pt Nonce) _)
    let z ← A.choose ks.1
    let ck ← (liftM (kem.encaps ks.1) : OracleComp (RSpec Key Pt Nonce) _)
    pure (z.1, z.2.1, (z.2.2, ck.1))
  guess st c := A.guess st.1 (st.2, c)

omit [Fintype Key] [DecidableEq CT] [SampleableType CT] in
theorem kemCpaExp_real (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (A : RONoteAdversary PK Key Pt Nonce CT CK) (b : Bool) :
    kemCpaExp kem (kemRedRO kem aead A b) true =ᵈ noteExp kem aead A b := by
  simp only [kemCpaExp, kemRedRO, noteExp, ite_true]
  refine EvalDistEq.bind_right _ fun ks => EvalDistEq.bind_right _ fun z =>
    EvalDistEq.bind_right _ fun ck => OracleComp.EvalDistEq.bind_const _ _

omit [Fintype Key] [DecidableEq CT] [SampleableType CT] in
theorem kemCpaExp_rand (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (A : RONoteAdversary PK Key Pt Nonce CT CK) (b : Bool) :
    kemCpaExp kem (kemRedRO kem aead A b) false =ᵈ demExp aead (demRedN kem A) b := by
  simp only [kemCpaExp, kemRedRO, demExp, roReal, demRedN, demRed, Bool.false_eq_true, ite_false,
    simulateQ_bind, simulateQ_pure, StateT.run_bind, StateT.run_pure, bind_assoc, pure_bind,
    roImpl, roSim.run_liftM, map_eq_bind_pure_comp, Function.comp_def]
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
  refine EvalDistEq.bind_right _ fun ks => ?_
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
  refine EvalDistEq.bind_right _ fun z => ?_
  refine EvalDistEq.trans ?_ (OracleComp.EvalDistEq.bind_bind_swap _ _ _).symm
  refine EvalDistEq.bind_right _ fun ck => ?_
  cases b <;> exact EvalDistEq.rfl

omit [SampleableType CT] [Fintype Key] [DecidableEq CT] in
/-- **Note encryption in the random-oracle model.** With `H_mnon` a random oracle that the
adversary may query, the one-time IND-CPA advantage of note encryption is at most two KEM IND-CPA
advantages (of reductions that answer `H_mnon` themselves) and the random-oracle DEM advantage. -/
theorem noteAdvantage_le (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (A : RONoteAdversary PK Key Pt Nonce CT CK) :
    noteAdvantage kem aead A ≤
      kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemRedRO kem aead A true) +
        demAdvantage aead (demRedN kem A) +
        kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemRedRO kem aead A false) := by
  rw [kemCpa_advantage_eq, kemCpa_advantage_eq, noteAdvantage, demAdvantage,
    (kemCpaExp_real kem aead A true).evalDist_eq, (kemCpaExp_real kem aead A false).evalDist_eq,
    (kemCpaExp_rand kem aead A true).evalDist_eq, (kemCpaExp_rand kem aead A false).evalDist_eq,
    Measure.boolDist_comm 𝒟[noteExp kem aead A false]]
  exact (Measure.boolDist_triangle _ 𝒟[demExp aead (demRedN kem A) false] _).trans
    (add_le_add (Measure.boolDist_triangle _ _ _) le_rfl)

/-- **TzEL note encryption in the random-oracle model, on standard assumptions.** With `H_mnon`
a random oracle that the adversary may query, the one-time IND-CPA advantage of TzEL note
encryption (FrodoKEM, `key = H(ss_v)`, derived nonce, ChaCha20-Poly1305) is at most, for each of
two KEM reductions, KEM IND-CPA plus twice the PRG advantage of the KDF; plus, per world, two
one-time IND$ advantages of the AEAD and `|Key| / |CT|`. The joint derived-nonce assumption of
`noteEnc_ind_cpa_le` is gone. -/
theorem noteEnc_ro_le {SS : Type} [SampleableType SS] [Countable SS] [Countable Key]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (aead : Key → Nonce → Pt → CT)
    (A : RONoteAdversary PK Key Pt Nonce CT CK) :
    noteAdvantage (Tzel.Spec.NoteEnc.tzKem kem kdf) aead A ≤
      (kem.IND_CPA_Advantage ProbCompRuntime.probComp
          (Tzel.Spec.NoteEnc.kemReduction kem kdf (kemRedRO _ aead A true)) +
        2 * PRGScheme.prgAdvantage ⟨kdf⟩
          (Tzel.Spec.NoteEnc.kdfReduction kem kdf (kemRedRO _ aead A true))) +
      ((randAdvantage aead (krRed aead (demRed (demRedN (Tzel.Spec.NoteEnc.tzKem kem kdf) A) true)) +
          (Nat.card Key : ℝ≥0∞) / Nat.card CT +
          randAdvantage aead (randRed (demRedN (Tzel.Spec.NoteEnc.tzKem kem kdf) A) true)) +
        (randAdvantage aead (randRed (demRedN (Tzel.Spec.NoteEnc.tzKem kem kdf) A) false) +
          (randAdvantage aead
              (krRed aead (demRed (demRedN (Tzel.Spec.NoteEnc.tzKem kem kdf) A) false)) +
            (Nat.card Key : ℝ≥0∞) / Nat.card CT))) +
      (kem.IND_CPA_Advantage ProbCompRuntime.probComp
          (Tzel.Spec.NoteEnc.kemReduction kem kdf (kemRedRO _ aead A false)) +
        2 * PRGScheme.prgAdvantage ⟨kdf⟩
          (Tzel.Spec.NoteEnc.kdfReduction kem kdf (kemRedRO _ aead A false))) :=
  (noteAdvantage_le _ aead A).trans <| add_le_add (add_le_add
    (Tzel.Spec.NoteEnc.tzKem_ind_cpa_le kem kdf _) (demAdvantage_le aead _))
    (Tzel.Spec.NoteEnc.tzKem_ind_cpa_le kem kdf _)

end Note

end Tzel.Spec.NonceRO
