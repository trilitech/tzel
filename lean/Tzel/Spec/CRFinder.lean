import Tzel.Spec.LmsGxmssBlake

/-!
# Spec.CRFinder — collision finding for a plain function

`crFinderAdvantage H A`: the probability that `A` outputs two different
inputs with the same `H` image.  For a tweakable hash that is `H` of an
encoding injective in the message (`th.eval pk t m = H (enc pk t m)`), an
SM-TCR win and a collision of `Spec.GxmssBlake`'s CR game are collisions of
`H` on different inputs: `tcr_le_finder` and `cr_le_finder` give explicit
collision finders, with loss factor 1.
-/

namespace Tzel.Spec.CRFinder

open TweakableHash OracleComp OracleSpec ENNReal Tzel.Spec.GxmssBlake

/-- A collision finder for a plain function on `X`. -/
structure CRFinder (X : Type) where
  find : ProbComp (X × X)

/-- Its experiment: two different inputs with one image. -/
def crFinderExperiment {X Y : Type} [DecidableEq X] [DecidableEq Y] (H : X → Y) (A : CRFinder X) :
    ProbComp Bool :=
  (fun p => decide (p.1 ≠ p.2 ∧ H p.1 = H p.2)) <$> A.find

/-- The probability that the finder outputs a collision of `H`. -/
noncomputable def crFinderAdvantage {X Y : Type} [DecidableEq X] [DecidableEq Y] (H : X → Y)
    (A : CRFinder X) : ℝ≥0∞ :=
  𝒟[crFinderExperiment H A] {true}

section TCR

variable {PK T M X Y : Type} [DecidableEq T] [DecidableEq M] [DecidableEq X] [DecidableEq Y]
  [Inhabited X]

/-- **The SM-TCR finder**: play the SM-TCR game of `th` (its oracles are
public), and output the encodings of the forged message and its target. -/
def tcrFinder (th : TweakableHash PK T M Y) (enc : PK → T → M → X) (N : ℕ)
    (A : SM_DT_TCR_Adversary (.standalone th N)) : CRFinder X :=
  ⟨do
    let pk ← th.seedGen
    let z ← (simulateQ (SM_DT_TCR_oracles (.standalone th N) pk) A.choose).run ([], [])
    let out ← A.forge z.1 pk
    pure (match z.2.1[out.1]? with
      | some (t, mj) => (enc pk t out.2, enc pk t mj)
      | none => (default, default))⟩

theorem tcr_le_finder (th : TweakableHash PK T M Y) (H : X → Y) (enc : PK → T → M → X)
    (hth : ∀ pk t m, th.eval pk t m = H (enc pk t m)) (henc : ∀ pk t, Function.Injective (enc pk t))
    (N : ℕ) (A : SM_DT_TCR_Adversary (.standalone th N)) :
    SM_DT_TCR_Advantage A ≤ crFinderAdvantage H (tcrFinder th enc N A) := by
  let big : ProbComp (PK × (A.State × SM_DT_TCR_State T M) × (ℕ × M)) := do
    let pk ← th.seedGen
    let z ← (simulateQ (SM_DT_TCR_oracles (.standalone th N) pk) A.choose).run ([], [])
    let out ← A.forge z.1 pk
    pure (pk, z, out)
  have hA : SM_DT_TCR_Experiment A = (fun w => SM_DT_TCR_IsCollision (.standalone th N) w.1
      w.2.1.2.1 w.2.2) <$> big := by
    unfold SM_DT_TCR_Experiment
    simp only [big, map_bind, map_pure]
    rfl
  let g : PK × (A.State × SM_DT_TCR_State T M) × (ℕ × M) → Bool := fun w =>
    let p : X × X := match w.2.1.2.1[w.2.2.1]? with
      | some (t, mj) => (enc w.1 t w.2.2.2, enc w.1 t mj)
      | none => (default, default)
    decide (p.1 ≠ p.2 ∧ H p.1 = H p.2)
  have hR : crFinderExperiment H (tcrFinder th enc N A) = g <$> big := by
    simp only [crFinderExperiment, tcrFinder, big, map_bind, map_pure]
    rfl
  unfold SM_DT_TCR_Advantage crFinderAdvantage
  rw [hA, hR]
  apply evalDist_map_true_le
  rintro ⟨pk, z, j, m⟩ - hw
  obtain ⟨t, mj, hj, hne, heq⟩ := SM_DT_TCR_isCollision_eq_true_iff.mp hw
  simp only [g, hj, decide_eq_true_eq]
  refine ⟨fun e => hne (henc pk t e), ?_⟩
  change th.eval pk t m = th.eval pk t mj at heq
  rwa [hth, hth] at heq

end TCR

section CR

variable {F X : Type} [DecidableEq F] [DecidableEq X]

/-- **The CR finder** of a collision finder for `B` (under one prefix). -/
def crFinderOf (B : TweakableHash F BTw (BIn F) F) (enc : F → BTw → BIn F → X) (A : CRAdversary B) :
    CRFinder X :=
  ⟨do
    let pk ← B.seedGen
    let c ← A.find pk
    pure (enc pk c.1 c.2.1, enc pk c.1 c.2.2)⟩

theorem cr_le_finder (B : TweakableHash F BTw (BIn F) F) (H : X → F) (enc : F → BTw → BIn F → X)
    (hth : ∀ pk t m, B.eval pk t m = H (enc pk t m)) (henc : ∀ pk t, Function.Injective (enc pk t))
    (A : CRAdversary B) :
    crAdvantage B A ≤ crFinderAdvantage H (crFinderOf B enc A) := by
  let big : ProbComp (F × (BTw × BIn F × BIn F)) := do
    let pk ← B.seedGen
    let c ← A.find pk
    pure (pk, c)
  have hA : crExperiment B A = (fun w => decide (w.2.2.1 ≠ w.2.2.2 ∧
      B.eval w.1 w.2.1 w.2.2.1 = B.eval w.1 w.2.1 w.2.2.2)) <$> big := by
    simp only [crExperiment, big, map_bind, map_pure]
  have hR : crFinderExperiment H (crFinderOf B enc A) = (fun w =>
      decide (enc w.1 w.2.1 w.2.2.1 ≠ enc w.1 w.2.1 w.2.2.2 ∧
        H (enc w.1 w.2.1 w.2.2.1) = H (enc w.1 w.2.1 w.2.2.2))) <$> big := by
    simp only [crFinderExperiment, crFinderOf, big, map_bind, map_pure]
  unfold crAdvantage crFinderAdvantage
  rw [hA, hR]
  apply evalDist_map_true_le
  rintro ⟨pk, t, a, b⟩ - hw
  simp only [decide_eq_true_eq] at hw ⊢
  refine ⟨fun e => hw.1 (henc pk t e), ?_⟩
  rw [← hth, ← hth]; exact hw.2

end CR

end Tzel.Spec.CRFinder
