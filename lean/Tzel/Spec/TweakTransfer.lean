import VCVio.CryptoFoundations.HardnessAssumptions.TweakableHash.SMDTUD
import VCVio.CryptoFoundations.HardnessAssumptions.TweakableHash.SMDTPRE
import VCVio.CryptoFoundations.HardnessAssumptions.TweakableHash.SMDTTCR

/-!
# Spec.TweakTransfer — moving tweakable-hash games along a tweak map

Generic reductions between the stand-alone SM-DT games of VCV-io for two
tweakable hashes `th` and `thB` with the same seed sampler, related by an
injective tweak map `β`.
-/

namespace Tzel.Spec.TweakTransfer

open TweakableHash OracleComp OracleSpec ENNReal

variable {PK T T' M M' X Y : Type} [DecidableEq T] [DecidableEq T']

theorem tweakFresh_map {Q Q' : Type} (β : T → T') (hβ : Function.Injective β)
    (f : Q → Q') (tw : Q → T) (tw' : Q' → T') (hf : ∀ q, tw' (f q) = β (tw q))
    (l : List Q) (c : List T) (t : T) :
    TweakFresh tw' (l.map f) (c.map β) (β t) ↔ TweakFresh tw l c t := by
  simp only [TweakFresh, TweakReserved, List.mem_map, hf]
  constructor
  · rintro ⟨h1, h2⟩
    refine ⟨fun ⟨e, he, het⟩ => h1 ⟨f e, ⟨e, he, rfl⟩, by rw [hf, het]⟩, fun hc => h2 ⟨t, hc, rfl⟩⟩
  · rintro ⟨h1, h2⟩
    refine ⟨fun ⟨e', ⟨e, he, hee⟩, het⟩ => h1 ⟨e, he, hβ (by rw [← het, ← hee, hf])⟩, ?_⟩
    rintro ⟨t', ht', hbt⟩
    exact h2 (hβ hbt ▸ ht')

/-! ## Undetectability -/

section UD

/-- Forward the adversary's queries, mapping challenge tweaks by `β`. -/
def udRelabel {probA : SM_DT_UD_Problem Empty PK T M X Y} {probB : SM_DT_UD_Problem Empty PK T' M' X Y}
    (β : T → T') :
    QueryImpl (unifSpec + (SM_DT_UD_challengeSpec T Y + collectionSpec probA.thColl))
      (OracleComp (unifSpec + (SM_DT_UD_challengeSpec T' Y + collectionSpec probB.thColl))) where
  toFun
    | .inl n => liftM ((unifSpec + (SM_DT_UD_challengeSpec T' Y +
        collectionSpec probB.thColl)).query (.inl n))
    | .inr (.inl t) => liftM ((unifSpec + (SM_DT_UD_challengeSpec T' Y +
        collectionSpec probB.thColl)).query (.inr (.inl (β t))))
    | .inr (.inr q) => q.1.elim

/-- The SM-UD adversary against `thB` of an SM-UD adversary against `th`. -/
def udReduction (th : TweakableHash PK T M Y) (thB : TweakableHash PK T' M' Y) (β : T → T')
    (emb : X → M) (hemb : Function.Injective emb) (embB : X → M') (hembB : Function.Injective embB)
    (inputGen : ProbComp X) (outputGen : ProbComp Y) (N : ℕ)
    (A : SM_DT_UD_Adversary (.standalone th emb hemb inputGen outputGen N)) :
    SM_DT_UD_Adversary (.standalone thB embB hembB inputGen outputGen N) where
  State := A.State
  pick := simulateQ (udRelabel β) A.pick
  distinguish := A.distinguish

theorem ud_experiment_eq (th : TweakableHash PK T M Y) (thB : TweakableHash PK T' M' Y)
    (β : T → T') (hβ : Function.Injective β)
    (emb : X → M) (hemb : Function.Injective emb) (embB : X → M') (hembB : Function.Injective embB)
    (hseed : th.seedGen = thB.seedGen)
    (heval : ∀ pk t x, th.eval pk t (emb x) = thB.eval pk (β t) (embB x))
    (inputGen : ProbComp X) (outputGen : ProbComp Y) (N : ℕ)
    (A : SM_DT_UD_Adversary (.standalone th emb hemb inputGen outputGen N))
    (world : SM_DT_UD_World) :
    SM_DT_UD_Experiment world (udReduction th thB β emb hemb embB hembB inputGen outputGen N A) =
      SM_DT_UD_Experiment world A := by
  unfold SM_DT_UD_Experiment
  change thB.seedGen >>= _ = th.seedGen >>= _
  rw [hseed]
  refine bind_congr fun pk => ?_
  simp only [udReduction]
  erw [← QueryImpl.simulateQ_compose]
  have key := map_run_simulateQ_eq_of_query_map_eq
    (SM_DT_UD_oracles world (.standalone th emb hemb inputGen outputGen N) pk)
    ((SM_DT_UD_oracles world (.standalone thB embB hembB inputGen outputGen N) pk) ∘ₛ
      udRelabel β)
    (fun s : List T × List T => (s.1.map β, s.2.map β)) ?_ A.pick ([], [])
  · simp only [List.map_nil] at key
    erw [← key]
    simp only [bind_map_left, Prod.map]
    rfl
  · intro q s
    rcases q with n | t | q
    · unfold QueryImpl.compose
      simp only [udRelabel]
      rw [simulateQ_spec_query]
      simp [SM_DT_UD_oracles]
    · unfold QueryImpl.compose
      simp only [udRelabel]
      rw [SM_DT_UD_oracles_run_challenge, SM_DT_UD_oracles, QueryImpl.add_apply_inr,
        QueryImpl.add_apply_inl]
      obtain ⟨l1, l2⟩ := s
      have hf := tweakFresh_map β hβ β id id (fun _ => rfl) l1 l2 t
      by_cases hr : N ≤ l1.length ∨ ¬ TweakFresh id l1 l2 t
      · rw [SM_DT_UD_challengeOracle_run_of_refused (by simpa [SM_DT_UD_Problem.standalone] using hr),
          SM_DT_UD_challengeOracle_run_of_refused
          (by simpa [hf, SM_DT_UD_Problem.standalone] using hr)]
        simp
      · simp only [not_or, not_le, not_not] at hr
        rw [SM_DT_UD_challengeOracle_run_of_fresh (by simpa [SM_DT_UD_Problem.standalone] using hr.1) hr.2,
          SM_DT_UD_challengeOracle_run_of_fresh
          (by simpa [SM_DT_UD_Problem.standalone] using hr.1) (hf.mpr hr.2)]
        cases world <;> simp [SM_DT_UD_response, heval, Functor.map_map, SM_DT_UD_Problem.standalone]
    · exact q.1.elim

theorem ud_advantage_eq (th : TweakableHash PK T M Y) (thB : TweakableHash PK T' M' Y)
    (β : T → T') (hβ : Function.Injective β)
    (emb : X → M) (hemb : Function.Injective emb) (embB : X → M') (hembB : Function.Injective embB)
    (hseed : th.seedGen = thB.seedGen)
    (heval : ∀ pk t x, th.eval pk t (emb x) = thB.eval pk (β t) (embB x))
    (inputGen : ProbComp X) (outputGen : ProbComp Y) (N : ℕ)
    (A : SM_DT_UD_Adversary (.standalone th emb hemb inputGen outputGen N)) :
    SM_DT_UD_Advantage (udReduction th thB β emb hemb embB hembB inputGen outputGen N A) =
      SM_DT_UD_Advantage A := by
  unfold SM_DT_UD_Advantage
  rw [ud_experiment_eq th thB β hβ emb hemb embB hembB hseed heval,
    ud_experiment_eq th thB β hβ emb hemb embB hembB hseed heval]

end UD

/-! ## Preimage resistance -/

section PRE

variable [SampleableType X] [DecidableEq Y]

/-- Forward the adversary's queries, mapping challenge tweaks by `β`. -/
def preRelabel {probA : SM_DT_PRE_Problem Empty PK T M X Y}
    {probB : SM_DT_PRE_Problem Empty PK T' M' X Y} (β : T → T') :
    QueryImpl (unifSpec + (SM_DT_PRE_challengeSpec T Y + collectionSpec probA.thColl))
      (OracleComp (unifSpec + (SM_DT_PRE_challengeSpec T' Y + collectionSpec probB.thColl))) where
  toFun
    | .inl n => liftM ((unifSpec + (SM_DT_PRE_challengeSpec T' Y +
        collectionSpec probB.thColl)).query (.inl n))
    | .inr (.inl t) => liftM ((unifSpec + (SM_DT_PRE_challengeSpec T' Y +
        collectionSpec probB.thColl)).query (.inr (.inl (β t))))
    | .inr (.inr q) => q.1.elim

/-- The SM-PRE adversary against `thB` of an SM-PRE adversary against `th`. -/
noncomputable def preReduction (th : TweakableHash PK T M Y) (thB : TweakableHash PK T' M' Y)
    (β : T → T') (emb : X → M) (hemb : Function.Injective emb) (embB : X → M')
    (hembB : Function.Injective embB) (N : ℕ)
    (A : SM_DT_PRE_Adversary (.standalone th emb hemb N)) :
    SM_DT_PRE_Adversary (.standalone thB embB hembB N) where
  State := A.State
  choose := simulateQ (preRelabel β) A.choose
  invert := A.invert

theorem pre_experiment_eq (th : TweakableHash PK T M Y) (thB : TweakableHash PK T' M' Y)
    (β : T → T') (hβ : Function.Injective β)
    (emb : X → M) (hemb : Function.Injective emb) (embB : X → M') (hembB : Function.Injective embB)
    (hseed : th.seedGen = thB.seedGen)
    (heval : ∀ pk t x, th.eval pk t (emb x) = thB.eval pk (β t) (embB x)) (N : ℕ)
    (A : SM_DT_PRE_Adversary (.standalone th emb hemb N)) :
    SM_DT_PRE_Experiment (preReduction th thB β emb hemb embB hembB N A) =
      SM_DT_PRE_Experiment A := by
  unfold SM_DT_PRE_Experiment
  change thB.seedGen >>= _ = th.seedGen >>= _
  rw [hseed]
  refine bind_congr fun pk => ?_
  simp only [preReduction]
  rw [← QueryImpl.simulateQ_compose]
  have key := map_run_simulateQ_eq_of_query_map_eq
    (SM_DT_PRE_oracles (.standalone th emb hemb N) pk)
    ((SM_DT_PRE_oracles (.standalone thB embB hembB N) pk) ∘ₛ preRelabel β)
    (fun s : List (T × X) × List T => (s.1.map (Prod.map β id), s.2.map β)) ?_ A.choose ([], [])
  · simp only [List.map_nil] at key
    rw [← key]
    simp only [bind_map_left, Prod.map]
    refine bind_congr fun r => bind_congr fun jm => ?_
    rw [List.getElem?_map]
    rcases r.2.1[jm.1]? with _ | ⟨t, x⟩
    · rfl
    · simp only [SM_DT_PRE_Problem.standalone, Option.map_some, Prod.map, id, heval]
      exact congrArg pure (decide_eq_decide.mpr Iff.rfl)
  · intro q s
    rcases q with n | t | q
    · unfold QueryImpl.compose
      simp only [preRelabel]
      rw [simulateQ_spec_query]
      simp [SM_DT_PRE_oracles]
    · unfold QueryImpl.compose
      simp only [preRelabel]
      rw [SM_DT_PRE_oracles_run_challenge, SM_DT_PRE_oracles, QueryImpl.add_apply_inr,
        QueryImpl.add_apply_inl]
      obtain ⟨l1, l2⟩ := s
      have hf := tweakFresh_map β hβ (Prod.map β id) Prod.fst Prod.fst (fun _ => rfl) l1 l2 t
      by_cases hr : N ≤ l1.length ∨ ¬ TweakFresh Prod.fst l1 l2 t
      · have h1 : (SM_DT_PRE_challengeOracle (.standalone th emb hemb N) pk t).run (l1, l2) =
            pure (none, (l1, l2)) := by
          simp [SM_DT_PRE_challengeOracle_apply, SM_DT_PRE_Problem.standalone, hr]
        have h2 : (SM_DT_PRE_challengeOracle (.standalone thB embB hembB N) pk (β t)).run
            (l1.map (Prod.map β id), l2.map β) = pure (none, (l1.map (Prod.map β id), l2.map β)) := by
          simp [SM_DT_PRE_challengeOracle_apply, SM_DT_PRE_Problem.standalone, hf, hr]
        rw [h1, h2]
        simp
      · simp only [not_or, not_le, not_not] at hr
        rw [SM_DT_PRE_challengeOracle_run_of_fresh
            (by simpa [SM_DT_PRE_Problem.standalone] using hr.1) hr.2,
          SM_DT_PRE_challengeOracle_run_of_fresh
            (by simpa [SM_DT_PRE_Problem.standalone] using hr.1) (hf.mpr hr.2)]
        simp [heval, Functor.map_map, SM_DT_PRE_Problem.standalone]
    · exact q.1.elim

theorem pre_advantage_eq (th : TweakableHash PK T M Y) (thB : TweakableHash PK T' M' Y)
    (β : T → T') (hβ : Function.Injective β)
    (emb : X → M) (hemb : Function.Injective emb) (embB : X → M') (hembB : Function.Injective embB)
    (hseed : th.seedGen = thB.seedGen)
    (heval : ∀ pk t x, th.eval pk t (emb x) = thB.eval pk (β t) (embB x)) (N : ℕ)
    (A : SM_DT_PRE_Adversary (.standalone th emb hemb N)) :
    SM_DT_PRE_Advantage (preReduction th thB β emb hemb embB hembB N A) =
      SM_DT_PRE_Advantage A := by
  unfold SM_DT_PRE_Advantage
  rw [pre_experiment_eq th thB β hβ emb hemb embB hembB hseed heval]

end PRE

end Tzel.Spec.TweakTransfer
