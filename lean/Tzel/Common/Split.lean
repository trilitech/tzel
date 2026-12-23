import VCVio.OracleComp.SimSemantics.StateT.StateProjection
import VCVio.OracleComp.SimSemantics.QueryImpl.Compose

/-!
# Running a stateful simulation up to a chosen query

`runUntil h stop oa s` runs `oa` under the stateful handler `h`, but stops at the first query
`d` of the last oracle `D →ₒ R` for which `stop d s` holds, returning `d`, the continuation of
`oa` and the state. `simulateQ_run_eq_runUntil` says that a handler `full` agreeing with `h`
off the stopping queries runs as `runUntil` followed by `full` on the stopped query and the
continuation. This splits an adaptive adversary into the two phases of a one-challenge game.
-/

namespace Tzel.Common.Split

open OracleSpec OracleComp

variable {ι ι' ι'' : Type} {spec : OracleSpec ι} {spec' : OracleSpec ι'} {spec'' : OracleSpec ι''}
  {D R σ α : Type}

/-- The result of `runUntil`: the run finished, or it stopped at a query with its continuation. -/
abbrev Res (spec : OracleSpec ι) (D R σ α : Type) :=
  (α × σ) ⊕ (D × (R → OracleComp (spec + (D →ₒ R)) α) × σ)

/-- Run under `h` until the first query `d` to `D →ₒ R` with `stop d s`. -/
def runUntil {m : Type → Type} [Monad m]
    (h : QueryImpl (spec + (D →ₒ R)) (StateT σ m)) (stop : D → σ → Bool)
    (oa : OracleComp (spec + (D →ₒ R)) α) : σ → m (Res spec D R σ α) :=
  OracleComp.construct (C := fun _ => σ → m (Res spec D R σ α))
    (fun a s => pure (Sum.inl (a, s)))
    (fun t k rec s => match t with
      | Sum.inl t => (h (Sum.inl t)).run s >>= fun p => rec p.1 p.2
      | Sum.inr d => if stop d s then pure (Sum.inr (d, k, s)) else
          (h (Sum.inr d)).run s >>= fun p => rec p.1 p.2)
    oa

/-- Continue a stopped run with `full`. -/
def resume {m : Type → Type} [Monad m] (full : QueryImpl (spec + (D →ₒ R)) (StateT σ m)) :
    Res spec D R σ α → m (α × σ)
  | Sum.inl p => pure p
  | Sum.inr (d, k, s) => (full (Sum.inr d)).run s >>= fun p => (simulateQ full (k p.1)).run p.2

theorem runUntil_pure {m : Type → Type} [Monad m]
    (h : QueryImpl (spec + (D →ₒ R)) (StateT σ m)) (stop : D → σ → Bool) (a : α) (s : σ) :
    runUntil h stop (pure a) s = pure (Sum.inl (a, s)) := rfl

theorem runUntil_query_bind {m : Type → Type} [Monad m]
    (h : QueryImpl (spec + (D →ₒ R)) (StateT σ m)) (stop : D → σ → Bool)
    (t : (spec + (D →ₒ R)).Domain) (k : (spec + (D →ₒ R)).Range t → OracleComp (spec + (D →ₒ R)) α)
    (s : σ) :
    runUntil h stop ((liftM ((spec + (D →ₒ R)).query t) : OracleComp (spec + (D →ₒ R)) _) >>= k) s =
      (match t, k with
      | Sum.inl t, k => (h (Sum.inl t)).run s >>= fun p => runUntil h stop (k p.1) p.2
      | Sum.inr d, k => if stop d s then pure (Sum.inr (d, k, s)) else
          (h (Sum.inr d)).run s >>= fun p => runUntil h stop (k p.1) p.2) := by
  rcases t with t | d <;> rfl

/-- **Resuming.** A handler that agrees with `h` off the stopping queries runs as `runUntil`
followed by `resume`. -/
theorem simulateQ_run_eq_runUntil {m : Type → Type} [Monad m] [LawfulMonad m]
    (h full : QueryImpl (spec + (D →ₒ R)) (StateT σ m)) (stop : D → σ → Bool)
    (hinl : ∀ t s, (full (Sum.inl t)).run s = (h (Sum.inl t)).run s)
    (hinr : ∀ d s, stop d s = false → (full (Sum.inr d)).run s = (h (Sum.inr d)).run s)
    (oa : OracleComp (spec + (D →ₒ R)) α) (s : σ) :
    (simulateQ full oa).run s = runUntil h stop oa s >>= resume full := by
  induction oa using OracleComp.inductionOn generalizing s with
  | pure a => simp [runUntil_pure, resume]
  | query_bind t k ih =>
    rw [runUntil_query_bind]
    simp only [simulateQ_query_bind, OracleQuery.input_query, OracleQuery.cont_query, id_eq]
    change ((full t).run s >>= fun p => (simulateQ full (k p.1)).run p.2) = _
    rcases t with t | d
    · simp only [hinl, bind_assoc]
      exact bind_congr fun p => ih p.1 p.2
    · by_cases hs : stop d s
      · simp [hs, resume]
      · simp only [hs, Bool.false_eq_true, ite_false, hinr d s (by simpa using hs), bind_assoc]
        exact bind_congr fun p => ih p.1 p.2

/-- Composing a stateful handler with an outer handler of its target oracles. -/
def outerComp (O : QueryImpl spec' (OracleComp spec''))
    (h : QueryImpl (spec + (D →ₒ R)) (StateT σ (OracleComp spec'))) :
    QueryImpl (spec + (D →ₒ R)) (StateT σ (OracleComp spec'')) :=
  ⟨fun t => StateT.mk fun s => simulateQ O ((h t).run s)⟩

/-- `runUntil` commutes with simulating its target oracles. -/
theorem simulateQ_runUntil (O : QueryImpl spec' (OracleComp spec''))
    (h : QueryImpl (spec + (D →ₒ R)) (StateT σ (OracleComp spec'))) (stop : D → σ → Bool)
    (oa : OracleComp (spec + (D →ₒ R)) α) (s : σ) :
    simulateQ O (runUntil h stop oa s) = runUntil (outerComp O h) stop oa s := by
  induction oa using OracleComp.inductionOn generalizing s with
  | pure a => simp [runUntil_pure]
  | query_bind t k ih =>
    rw [runUntil_query_bind, runUntil_query_bind]
    rcases t with t | d
    · simp only [simulateQ_bind]
      exact bind_congr fun p => ih p.1 p.2
    · by_cases hs : stop d s
      · simp [hs]
      · simp only [hs, Bool.false_eq_true, ite_false, simulateQ_bind]
        exact bind_congr fun p => ih p.1 p.2

/-- Every stopped result of `runUntil` satisfies `stop`. -/
theorem runUntil_stop (h : QueryImpl (spec + (D →ₒ R)) (StateT σ ProbComp)) (stop : D → σ → Bool)
    (oa : OracleComp (spec + (D →ₒ R)) α) (s : σ) :
    ∀ d k s', Sum.inr (d, k, s') ∈ support (runUntil h stop oa s) → stop d s' = true := by
  induction oa using OracleComp.inductionOn generalizing s with
  | pure a => intro d k s' hr; simp [runUntil_pure] at hr
  | query_bind t k ih =>
    intro d k' s' hr
    rw [runUntil_query_bind] at hr
    rcases t with t | d₀
    · simp only [support_bind, Set.mem_iUnion] at hr
      obtain ⟨p, -, hp⟩ := hr
      exact ih p.1 p.2 d k' s' hp
    · by_cases hs : stop d₀ s
      · simp only [hs, ite_true, support_pure, Set.mem_singleton_iff, Sum.inr.injEq,
          Prod.mk.injEq] at hr
        obtain ⟨rfl, -, rfl⟩ := hr
        exact hs
      · simp only [hs, Bool.false_eq_true, ite_false, support_bind, Set.mem_iUnion] at hr
        obtain ⟨p, -, hp⟩ := hr
        exact ih p.1 p.2 d k' s' hp

end Tzel.Common.Split
