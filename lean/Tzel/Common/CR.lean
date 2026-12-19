import Mathlib.Tactic

/-!
# Common.CR — collision resistance as injectivity

The cryptographic assumptions of the model are stated as *named predicates*
on hash functions, never as global axioms.  Every soundness theorem that needs
one takes it as an explicit hypothesis.

Collision resistance is modelled as injectivity (the Rocq development's
`injective_2`, `injective_4`, `node_injective`, `chain_injective`, ...).  This
is strictly stronger than computational collision resistance, and it is
*false* for any concrete compressing function on a finite type.  That is why
the `Spec` layer is generic over an abstract felt type `F` (on an infinite type
injective hash families exist, so the hypotheses are satisfiable and the
theorems are not vacuous), while for the concrete `Impl` instance every
headline theorem is restated in the hypothesis-free form

    property  ∨  an explicit collision of one of the named hash functions

(see `inj2_or_collision` etc. below).  The disjunctive form is the honest
reading of every `CR → property` theorem: a proof of it is a reduction that,
from any witness violating the property, *extracts* a concrete collision.
-/

namespace Tzel.CR

universe u v w x y z

/-- 2-input hash is injective (Rocq `injective_2`). -/
def Inj2 {α : Type u} {β : Type v} {γ : Type w} (H : α → β → γ) : Prop :=
  ∀ a b c d, H a b = H c d → a = c ∧ b = d

/-- 3-input hash is injective. -/
def Inj3 {α : Type u} {β : Type v} {γ : Type w} {δ : Type x} (H : α → β → γ → δ) : Prop :=
  ∀ a b c a' b' c', H a b c = H a' b' c' → a = a' ∧ b = b' ∧ c = c'

/-- 5-input hash is injective (Rocq `injective_5`). -/
def Inj5 {α β γ δ ε : Type u} {ζ : Type v} (H : α → β → γ → δ → ε → ζ) : Prop :=
  ∀ a b c d e a' b' c' d' e', H a b c d e = H a' b' c' d' e' →
    a = a' ∧ b = b' ∧ c = c' ∧ d = d' ∧ e = e'

/-- A collision of a (curried) function: two distinct argument tuples with the
same image.  Stated on the uncurried function. -/
def Collision {α : Type u} {β : Type v} (f : α → β) : Prop :=
  ∃ a b, a ≠ b ∧ f a = f b

theorem injective_iff_no_collision {α : Type u} {β : Type v} (f : α → β) :
    Function.Injective f ↔ ¬ Collision f := by
  unfold Collision Function.Injective
  constructor
  · rintro h ⟨a, b, hne, heq⟩; exact hne (h heq)
  · intro h a b heq
    by_contra hne
    exact h ⟨a, b, hne, heq⟩

/-- Generic: an injectivity-conditional statement yields the disjunctive one. -/
theorem or_collision {α : Type u} {β : Type v} (f : α → β) {P : Prop}
    (h : Function.Injective f → P) : P ∨ Collision f := by
  by_cases hc : Collision f
  · exact Or.inr hc
  · exact Or.inl (h ((injective_iff_no_collision f).2 hc))

theorem inj2_iff {α : Type u} {β : Type v} {γ : Type w} (H : α → β → γ) :
    Inj2 H ↔ Function.Injective (fun p : α × β => H p.1 p.2) := by
  constructor
  · rintro h ⟨a, b⟩ ⟨c, d⟩ e
    obtain ⟨rfl, rfl⟩ := h a b c d e; rfl
  · intro h a b c d e
    have := @h (a, b) (c, d) e
    simp only [Prod.mk.injEq] at this
    exact this

theorem inj3_iff {α : Type u} {β : Type v} {γ : Type w} {δ : Type x} (H : α → β → γ → δ) :
    Inj3 H ↔ Function.Injective (fun p : α × β × γ => H p.1 p.2.1 p.2.2) := by
  constructor
  · rintro h ⟨a, b, c⟩ ⟨a', b', c'⟩ e
    obtain ⟨rfl, rfl, rfl⟩ := h a b c a' b' c' e; rfl
  · intro h a b c a' b' c' e
    have := @h (a, b, c) (a', b', c') e
    simp only [Prod.mk.injEq] at this
    exact this

theorem inj5_iff {α β γ δ ε : Type u} {ζ : Type v} (H : α → β → γ → δ → ε → ζ) :
    Inj5 H ↔
      Function.Injective (fun p : α × β × γ × δ × ε => H p.1 p.2.1 p.2.2.1 p.2.2.2.1 p.2.2.2.2) := by
  constructor
  · rintro h ⟨a, b, c, d, e⟩ ⟨a', b', c', d', e'⟩ hh
    obtain ⟨rfl, rfl, rfl, rfl, rfl⟩ := h a b c d e a' b' c' d' e' hh; rfl
  · intro h a b c d e a' b' c' d' e' hh
    have := @h (a, b, c, d, e) (a', b', c', d', e') hh
    simp only [Prod.mk.injEq] at this
    exact this

end Tzel.CR
