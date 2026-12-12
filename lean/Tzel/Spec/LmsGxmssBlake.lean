import Tzel.Spec.LmsGxmss
import Tzel.Spec.TweakTransfer

/-!
# Spec.LmsGxmssBlake — the GXMSS instance over one domain-separated hash

ROADMAP B4 (2).  Every hash site of TzEL's LMS (chain step, message digest,
one-time public key, leaf, interior node) is one hash `B : I × prefix × payload
→ F` (BLAKE2s, personalised, in TzEL) under a distinct domain-separation
prefix `BTw`; `junk` (tree tweaks no RFC node uses) is `B` under its own
`node` prefix.  `B` is an abstract tweakable hash: its internals are not
modelled, and that distinct `(prefix, payload)` pairs are distinct byte strings
is the modelling assumption (TzEL's fixed-width, `D_*`-tagged layouts).

The instance's hash-property advantages are bounded by advantages against `B`
through explicit reductions:

* SM-TCR (`tcr_advantage_le`): loss factor 1, target budget doubled (a leaf is
  the two-hash composition `H(…‖D_LEAF‖H(…‖D_PBLC‖ys))`);
* encoding TCR (`enc_advantage_le`): collision resistance of `B` under
  `D_MESG`, loss factor 1, given `coef` injective;
* SM-UD and SM-PRE (`udReduction`, `preReduction`): equal advantages.

`tzel_lms_strong_unforgeability_blake` composes them with DKKW Theorem 1.
Hash properties stay advantage terms; nothing is assumed.
-/

namespace Tzel.Spec.GxmssBlake

open Tzel.Spec Tzel.Spec.Gxmss TweakableHash OracleComp OracleSpec ENNReal

variable {F : Type}

/-- Domain-separation prefixes of the hash: what follows `I` in the BLAKE2s
input before the payload. -/
inductive BTw where
  /-- `u32str(q) || u16str(i) || u8str(j)` (chain step) -/
  | chain (q i j : Nat)
  /-- `u32str(q) || D_MESG` (message digest) -/
  | mesg (q : Nat)
  /-- `u32str(q) || D_PBLC` (one-time public key) -/
  | pblc (q : Nat)
  /-- `u32str(r) || D_LEAF` (leaf) -/
  | leaf (r : Nat)
  /-- `u32str(r) || D_INTR` (interior node) -/
  | intr (r : Nat)
  /-- a GXMSS tree address `(z, t)` naming no RFC node (never hashed by TzEL) -/
  | node (z t : Nat)
  deriving DecidableEq

/-- Payloads: felts in one of the shapes of `In F` (`inl`), or a leaf's
one-time public key `K` (`inr`). -/
abbrev BIn (F : Type) := In F ⊕ F

/-- Whether the GXMSS tree tweak `(z + 1, t)` names an RFC interior node. -/
def InRange (z t : Nat) : Prop := z + 1 ≤ gH ∧ t < 2 ^ (gH - (z + 1))

instance (z t : Nat) : Decidable (InRange z t) := inferInstanceAs (Decidable (_ ∧ _))

/-- The hash prefix a GXMSS tweak is evaluated under. -/
def outerTw : Tw → BTw
  | .chain q i j => .chain q i j
  | .tree 0 e => .leaf (leafNode e)
  | .tree (z + 1) t => if InRange z t then .intr (2 ^ (gH - (z + 1)) + t) else .node (z + 1) t

/-- The LMS hash sites as one domain-separated hash `B`. -/
def lmsOf [Inhabited F] (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat)
    (idCanonical : F → Bool) : LmsHashes F where
  chain I q i j x := B.eval I (.chain q i j) (.inl (.digest x))
  mesg I q C msg := B.eval I (.mesg q) (.inl (.pair C msg))
  pblc I q ys := B.eval I (.pblc q) (.inl (.vec fun i => ys.getD i default))
  leaf I r k := B.eval I (.leaf r) (.inr k)
  intr I r l r' := B.eval I (.intr r) (.inl (.pair l r'))
  coef := coef
  idCanonical := idCanonical

/-- `junk` as the same hash: the input under its tweak's prefix. -/
def junkOf (B : TweakableHash F BTw (BIn F) F) : F → Tw → In F → F :=
  fun I t x => B.eval I (outerTw t) (.inl x)

/-- The payload of the outer hash evaluation. -/
def outerMsg (B : TweakableHash F BTw (BIn F) F) (I : F) : Tw → In F → BIn F
  | .tree 0 e, .vec ys => if e < 2 ^ gH then .inr (B.eval I (.pblc e) (.inl (.vec ys))) else .inl (.vec ys)
  | _, x => .inl x

theorem thf_eq [Inhabited F] (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat)
    (idc : F → Bool) (I : F) (t : Tw) (x : In F) :
    thfEval (lmsOf B coef idc) (junkOf B) I t x = B.eval I (outerTw t) (outerMsg B I t x) := by
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> rcases x with y | ⟨l, r⟩ | ys
  case chain.digest =>
    show (if _ then _ else _) = _
    split <;> rfl
  case tree.zero.vec =>
    show (if _ then _ else _) = B.eval I _ (if _ then _ else _)
    by_cases he : t < 2 ^ gH
    · rw [if_pos he, if_pos he]
      show B.eval I (.leaf (leafNode t)) (.inr (B.eval I (.pblc t)
        (.inl (.vec fun i => (List.ofFn ys).getD i default)))) = _
      congr
      funext i
      rw [List.getD_eq_getElem _ _ (by rw [List.length_ofFn]; exact i.2), List.getElem_ofFn]
    · rw [if_neg he, if_neg he]; rfl
  all_goals try rfl
  · show (if z + 1 ≤ gH ∧ t < 2 ^ (gH - (z + 1)) then _ else _) =
      B.eval I (if InRange z t then _ else _) _
    by_cases h : InRange z t
    · rw [if_pos h]; exact (if_pos (show z + 1 ≤ gH ∧ t < 2 ^ (gH - (z + 1)) from h)).trans rfl
    · rw [if_neg h]; exact (if_neg (show ¬(z + 1 ≤ gH ∧ t < 2 ^ (gH - (z + 1))) from h)).trans
        (by simp only [junkOf, outerTw, if_neg h]; rfl)

/-! ## The prefix map is injective -/

theorem heap_inj {a b t t' : Nat} (ht : t < 2 ^ a) (ht' : t' < 2 ^ b) (h : 2 ^ a + t = 2 ^ b + t') :
    a = b ∧ t = t' := by
  have key : ∀ {a b t t' : Nat}, t < 2 ^ a → 2 ^ a + t = 2 ^ b + t' → a < b → False := by
    intro a b t t' ht h hab
    have : 2 ^ (a + 1) ≤ 2 ^ b := Nat.pow_le_pow_right (by norm_num) hab
    rw [pow_succ] at this
    omega
  rcases lt_trichotomy a b with hab | rfl | hab
  · exact (key ht h hab).elim
  · exact ⟨rfl, by omega⟩
  · exact (key ht' h.symm hab).elim

theorem outerTw_injective : Function.Injective outerTw := by
  intro t t' h
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> rcases t' with ⟨q', i', j'⟩ | ⟨_ | z', t'⟩ <;>
    simp only [outerTw, leafNode] at h
  all_goals try (cases h; rfl)
  all_goals try (simp only [BTw.leaf.injEq] at h; congr 1; omega)
  all_goals (try split at h) <;> (try split at h) <;> simp_all [InRange]
  rename_i h1 h2
  obtain ⟨e1, e2⟩ := heap_inj h1.2 h2.2 h
  simp only [gH] at e1 h1 h2
  omega

theorem outerTw_ne_pblc (t : Tw) (e : Nat) : outerTw t ≠ .pblc e := by
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> simp only [outerTw, ne_eq, reduceCtorEq, not_false_eq_true]
  split <;> simp

/-! ## Target-collision resistance

A target of the instance's tweakable hash is one or two targets of `B`: the
leaf `H(I‖r‖D_LEAF‖H(I‖q‖D_PBLC‖ys))` registers the inner `D_PBLC` hash and
the outer `D_LEAF` hash; every other target registers its one hash.  The
reduction answers the GXMSS adversary's target queries by registering those
targets with `B`'s challenge oracle (so it needs at most twice as many), and
turns a collision with the `j`-th target into a collision with the inner or
the outer hash of it.  The loss is nothing in probability, and a factor 2 in
the number of targets. -/

section TCR

variable [Inhabited F] [DecidableEq F]

/-- A leaf target: the tweak `(0, e)` on a vector of chain ends. -/
def isLeafVec : Tw → In F → Option (Nat × (Fin gV → F))
  | .tree 0 e, .vec ys => if e < 2 ^ gH then some (e, ys) else none
  | _, _ => none

theorem isLeafVec_some {t : Tw} {x : In F} {e : Nat} {ys : Fin gV → F}
    (h : isLeafVec t x = some (e, ys)) : t = .tree 0 e ∧ x = .vec ys := by
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> rcases x with y | ⟨l, r⟩ | ys' <;>
    simp [isLeafVec] at h
  obtain ⟨-, rfl, rfl⟩ := h
  exact ⟨rfl, rfl⟩

theorem outerMsg_eq (B : TweakableHash F BTw (BIn F) F) (I : F) (t : Tw) (x : In F) :
    outerMsg B I t x = match isLeafVec t x with
      | some (e, ys) => .inr (B.eval I (.pblc e) (.inl (.vec ys)))
      | none => .inl x := by
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> rcases x with y | ⟨l, r⟩ | ys <;> try rfl
  simp only [outerMsg, isLeafVec]
  split <;> rfl

/-- The `B` targets one instance target registers. -/
def regs (B : TweakableHash F BTw (BIn F) F) (pk : F) (p : Tw × In F) : List (BTw × BIn F) :=
  match isLeafVec p.1 p.2 with
  | some (e, ys) => [(.pblc e, .inl (.vec ys)), (.leaf (leafNode e), .inr (B.eval pk (.pblc e) (.inl (.vec ys))))]
  | none => [(outerTw p.1, .inl p.2)]

theorem regs_length_le (B : TweakableHash F BTw (BIn F) F) (pk : F) (p : Tw × In F) :
    (regs B pk p).length ≤ 2 := by
  unfold regs; split <;> simp

theorem expand_length_le (B : TweakableHash F BTw (BIn F) F) (pk : F) (h : List (Tw × In F)) :
    (h.flatMap (regs B pk)).length ≤ 2 * h.length := by
  induction h with
  | nil => simp
  | cons p h ih => simp only [List.flatMap_cons, List.length_append, List.length_cons]; have := regs_length_le B pk p; omega

/-- Every tweak a registered target uses is the outer prefix of its instance
tweak, or (for a leaf) the inner `D_PBLC` prefix of the same index. -/
theorem regs_tweak (B : TweakableHash F BTw (BIn F) F) (pk : F) (p : Tw × In F) (b : BTw × BIn F)
    (hb : b ∈ regs B pk p) : b.1 = outerTw p.1 ∨ ∃ e, p.1 = .tree 0 e ∧ b.1 = .pblc e := by
  unfold regs at hb
  split at hb
  · rename_i e ys hl
    obtain ⟨ht, -⟩ := isLeafVec_some hl
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hb
    rcases hb with rfl | rfl
    · exact Or.inr ⟨e, ht, rfl⟩
    · left; rw [ht]; rfl
  · simp only [List.mem_singleton] at hb; subst hb; exact Or.inl rfl

/-- The tweaks of a fresh instance tweak's targets are fresh for the targets of
a history. -/
theorem regs_fresh (B : TweakableHash F BTw (BIn F) F) (pk : F) (h : List (Tw × In F))
    (p : Tw × In F) (hp : ∀ q ∈ h, q.1 ≠ p.1) :
    ∀ b ∈ regs B pk p, ∀ c ∈ h.flatMap (regs B pk), c.1 ≠ b.1 := by
  intro b hb c hc
  obtain ⟨q, hq, hc⟩ := List.mem_flatMap.mp hc
  have hqp := hp q hq
  rcases regs_tweak B pk p b hb with hb' | ⟨e, he, hb'⟩ <;>
    rcases regs_tweak B pk q c hc with hc' | ⟨e', he', hc'⟩ <;> rw [hb', hc']
  · exact fun h => hqp (outerTw_injective h)
  · exact fun h => outerTw_ne_pblc _ _ h.symm
  · exact outerTw_ne_pblc _ _
  · intro h; cases h; exact hqp (he'.trans he.symm)

/-- Register the `B` targets of the instance target `(t, x)`, returning the
answer to the instance query. -/
def regProg (probB : SM_DT_TCR_Problem Empty F BTw (BIn F) F) (t : Tw) (x : In F) :
    OracleComp (unifSpec + (SM_DT_TCR_challengeSpec BTw (BIn F) F + collectionSpec probB.thColl))
      (Option F) :=
  let chal := fun q : BTw × BIn F => (liftM ((unifSpec + (SM_DT_TCR_challengeSpec BTw (BIn F) F +
    collectionSpec probB.thColl)).query (.inr (.inl q))) : OracleComp _ (Option F))
  match isLeafVec t x with
  | some (e, ys) => do
      let a ← chal (.pblc e, .inl (.vec ys))
      match a with
      | none => pure none
      | some k => chal (.leaf (leafNode e), .inr k)
  | none => chal (outerTw t, .inl x)

/-- The reduction's handler: forward uniform draws, register each fresh target's
`B` targets (refusing exactly when the instance game would), and record the
instance target. -/
def simTCR {probA : SM_DT_TCR_Problem Empty F Tw (In F) F}
    {probB : SM_DT_TCR_Problem Empty F BTw (BIn F) F} (N : ℕ) :
    QueryImpl (unifSpec + (SM_DT_TCR_challengeSpec Tw (In F) F + collectionSpec probA.thColl))
      (StateT (List (Tw × In F))
        (OracleComp (unifSpec + (SM_DT_TCR_challengeSpec BTw (BIn F) F +
          collectionSpec probB.thColl)))) where
  toFun
    | .inl n => StateT.lift (liftM ((unifSpec + (SM_DT_TCR_challengeSpec BTw (BIn F) F +
          collectionSpec probB.thColl)).query (.inl n)))
    | .inr (.inl (t, x)) => do
        let hist ← get
        if N ≤ hist.length ∨ ¬ TweakFresh Prod.fst hist [] t then
          return none
        else
          let ans ← StateT.lift (regProg probB t x)
          set (hist ++ [(t, x)])
          return ans
    | .inr (.inr q) => q.1.elim

/-- The `B` collision the reduction outputs for an instance collision `(j, m)`. -/
def extractTCR (B : TweakableHash F BTw (BIn F) F) (pk : F) (hist : List (Tw × In F))
    (jm : ℕ × In F) : ℕ × BIn F :=
  match hist[jm.1]? with
  | none => (0, .inl jm.2)
  | some (t, mj) =>
    let off := ((hist.take jm.1).flatMap (regs B pk)).length
    match isLeafVec t mj, jm.2 with
    | some (e, ys), .vec ys' =>
        if B.eval pk (.pblc e) (.inl (.vec ys')) = B.eval pk (.pblc e) (.inl (.vec ys)) then
          (off, .inl (.vec ys'))
        else (off + 1, outerMsg B pk t jm.2)
    | some _, _ => (off + 1, outerMsg B pk t jm.2)
    | none, _ => (off, outerMsg B pk t jm.2)

/-- **The TCR reduction**: an SM-TCR adversary against `B` with twice the
target budget, from one against the instance's tweakable hash. -/
def tcrReduction (B : TweakableHash F BTw (BIn F) F) (th : TweakableHash F Tw (In F) F) (N : ℕ)
    (A : SM_DT_TCR_Adversary (.standalone th N)) :
    SM_DT_TCR_Adversary (.standalone B (2 * N)) where
  State := A.State × List (Tw × In F)
  choose := (simulateQ (simTCR N) A.choose).run []
  forge st pk := (fun jm => extractTCR B pk st.2 jm) <$> A.forge st.1 pk

theorem getElem?_flatMap_offset {α β : Type} (f : α → List β) (l : List α) (j : ℕ) (hj : j < l.length)
    (i : ℕ) (hi : i < (f l[j]).length) :
    (l.flatMap f)[((l.take j).flatMap f).length + i]? = (f l[j])[i]? := by
  have hl : l.flatMap f = (l.take j).flatMap f ++ (f l[j] ++ (l.drop (j + 1)).flatMap f) := by
    rw [← List.flatMap_cons, ← List.flatMap_append, ← List.drop_eq_getElem_cons hj,
      List.take_append_drop]
  rw [hl, List.getElem?_append_right (by omega), Nat.add_sub_cancel_left,
    List.getElem?_append_left hi]

/-- The instance with every hash site evaluated by `B`. -/
abbrev instB (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat) (idc : F → Bool) :=
  inst (lmsOf B coef idc) (junkOf B) B.seedGen

/-- An instance collision with the `j`-th target is a `B` collision with one of
that target's registered targets. -/
theorem extractTCR_collision (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat)
    (idc : F → Bool) (N : ℕ) (pk : F) (hist : List (Tw × In F)) (jm : ℕ × In F)
    (h : SM_DT_TCR_IsCollision (.standalone (instB B coef idc).thf N) pk hist jm = true) :
    SM_DT_TCR_IsCollision (.standalone B (2 * N)) pk (hist.flatMap (regs B pk))
      (extractTCR B pk hist jm) = true := by
  obtain ⟨j, m⟩ := jm
  obtain ⟨t, mj, hj, hne, heq⟩ := SM_DT_TCR_isCollision_eq_true_iff.mp h
  change thfEval _ _ pk t m = thfEval _ _ pk t mj at heq
  rw [thf_eq, thf_eq] at heq
  have hjl : j < hist.length := by
    by_contra hc; rw [List.getElem?_eq_none (by omega)] at hj; cases hj
  have hjv : hist[j] = (t, mj) := by rw [List.getElem?_eq_getElem hjl] at hj; exact Option.some.inj hj
  have hoff := getElem?_flatMap_offset (regs B pk) hist j hjl
  rw [hjv] at hoff
  rw [outerMsg_eq B pk t mj] at heq
  unfold extractTCR
  simp only [hj]
  cases hl : isLeafVec t mj with
  | none =>
    simp only [hl] at heq ⊢
    have h0 := hoff 0 (by simp [regs, hl])
    simp only [regs, hl, Nat.add_zero, List.getElem?_cons_zero] at h0
    refine SM_DT_TCR_isCollision_of_collision h0 ?_ heq
    rw [outerMsg_eq]
    cases isLeafVec t m with
    | none => simpa using hne
    | some _ => simp
  | some p =>
    obtain ⟨e, ys⟩ := p
    obtain ⟨rfl, rfl⟩ := isLeafVec_some hl
    have he : e < 2 ^ gH := by
      simp only [isLeafVec] at hl; split at hl
      · assumption
      · cases hl
    simp only [hl] at heq
    have h0 := hoff 0 (by simp [regs, hl])
    have h1 := hoff 1 (by simp [regs, hl])
    simp only [regs, hl, Nat.add_zero, List.getElem?_cons_zero, List.getElem?_cons_succ] at h0 h1
    rcases m with y | ⟨l, r⟩ | ys'
    · exact SM_DT_TCR_isCollision_of_collision h1 (by simp [outerMsg]) heq
    · exact SM_DT_TCR_isCollision_of_collision h1 (by simp [outerMsg]) heq
    · simp only
      split
      · rename_i hk
        exact SM_DT_TCR_isCollision_of_collision h0 (by simpa using hne) hk
      · rename_i hk
        refine SM_DT_TCR_isCollision_of_collision h1 ?_ heq
        simp only [outerMsg, if_pos he, ne_eq, Sum.inr.injEq]
        exact hk

/-- Registering a fresh instance target's `B` targets, from a `B` history that
expands an instance history. -/
theorem regProg_run (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat) (idc : F → Bool)
    (N : ℕ) (pk : F) (h : List (Tw × In F)) (t : Tw) (x : In F) (hf : ∀ q ∈ h, q.1 ≠ t)
    (hcap : (h.flatMap (regs B pk)).length + 2 ≤ 2 * N) :
    (simulateQ (SM_DT_TCR_oracles (.standalone B (2 * N)) pk)
        (regProg (.standalone B (2 * N)) t x)).run (h.flatMap (regs B pk), []) =
      pure (some ((instB B coef idc).thf.eval pk t x),
        (h.flatMap (regs B pk) ++ regs B pk (t, x), [])) := by
  have hfr := regs_fresh B pk h (t, x) hf
  change _ = pure (some (thfEval _ _ pk t x), _)
  rw [thf_eq, outerMsg_eq]
  have hlen : (h.flatMap (regs B pk)).length < (SM_DT_TCR_Problem.standalone B (2 * N)).numTargets := by
    show _ < 2 * N; omega
  cases hl : isLeafVec t x with
  | none =>
    have hr : regs B pk (t, x) = [(outerTw t, .inl x)] := by simp [regs, hl]
    have hfresh : TweakFresh Prod.fst (h.flatMap (regs B pk)) [] (outerTw t) :=
      ⟨by rw [not_tweakReserved_iff]; exact fun c hc => hfr (outerTw t, .inl x) (by rw [hr]; simp) c hc,
        List.not_mem_nil⟩
    simp only [regProg, hl]
    rw [SM_DT_TCR_oracles_run_challenge, SM_DT_TCR_challengeOracle_run_of_fresh hlen hfresh, hr]
    rfl
  | some p =>
    obtain ⟨e, ys⟩ := p
    have hr : regs B pk (t, x) = [(.pblc e, .inl (.vec ys)),
        (.leaf (leafNode e), .inr (B.eval pk (.pblc e) (.inl (.vec ys))))] := by simp [regs, hl]
    have hfresh : TweakFresh Prod.fst (h.flatMap (regs B pk)) [] (.pblc e) :=
      ⟨by rw [not_tweakReserved_iff]; exact fun c hc => hfr (.pblc e, .inl (.vec ys)) (by rw [hr]; simp) c hc,
        List.not_mem_nil⟩
    have hlen2 : (h.flatMap (regs B pk) ++ [((BTw.pblc e : BTw), (Sum.inl (In.vec ys) : BIn F))]).length <
        (SM_DT_TCR_Problem.standalone B (2 * N)).numTargets := by
      change _ < 2 * N; rw [List.length_append, List.length_singleton]; omega
    have hfresh2 : TweakFresh Prod.fst (h.flatMap (regs B pk) ++ [((BTw.pblc e : BTw),
        (Sum.inl (In.vec ys) : BIn F))]) [] (.leaf (leafNode e)) := by
      refine ⟨?_, List.not_mem_nil⟩
      rw [not_tweakReserved_iff]
      intro c hc
      rcases List.mem_append.mp hc with hc | hc
      · exact hfr (.leaf (leafNode e), .inr (B.eval pk (.pblc e) (.inl (.vec ys)))) (by rw [hr]; simp) c hc
      · simp only [List.mem_singleton] at hc; subst hc; simp
    simp only [regProg, hl, simulateQ_bind, StateT.run_bind]
    rw [SM_DT_TCR_oracles_run_challenge, SM_DT_TCR_challengeOracle_run_of_fresh hlen hfresh]
    simp only [pure_bind]
    rw [SM_DT_TCR_oracles_run_challenge, SM_DT_TCR_challengeOracle_run_of_fresh hlen2 hfresh2, hr]
    obtain ⟨rfl, rfl⟩ := isLeafVec_some hl
    simp
    exact ⟨rfl, rfl⟩

/-- The reachable states of the reduction's run: the `B` history expands the
instance history. -/
def TcrInv (B : TweakableHash F BTw (BIn F) F) (pk : F)
    (s : List (Tw × In F) × SM_DT_TCR_State BTw (BIn F)) : Prop :=
  s.2 = (s.1.flatMap (regs B pk), [])

section Coupling

variable (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat) (idc : F → Bool) (N : ℕ) (pk : F)

/-- The reduction's handler with its `B` queries answered by the `B` game. -/
noncomputable abbrev combImpl :=
  ((SM_DT_TCR_oracles (.standalone B (2 * N)) pk).mapStateTBase
    (simTCR (probA := .standalone (instB B coef idc).thf N) N)).flattenStateT

theorem comb_step (q) (s : List (Tw × In F) × SM_DT_TCR_State BTw (BIn F))
    (hs : TcrInv B pk s) :
    (combImpl B coef idc N pk q).run s =
      (fun r => (r.1, (r.2.1, r.2.1.flatMap (regs B pk), []))) <$>
        (SM_DT_TCR_oracles (.standalone (instB B coef idc).thf N) pk q).run (s.1, []) := by
  obtain ⟨h, sB⟩ := s
  simp only [TcrInv] at hs
  subst hs
  rcases q with n | ⟨t, x⟩ | q
  · simp [QueryImpl.flattenStateT_apply, simTCR, SM_DT_TCR_oracles]
  · rw [SM_DT_TCR_oracles, QueryImpl.add_apply_inr, QueryImpl.add_apply_inl]
    simp only [QueryImpl.flattenStateT_apply, QueryImpl.mapStateTBase_apply, StateT.run_mk]
    by_cases hr : N ≤ h.length ∨ ¬ TweakFresh Prod.fst h [] t
    · have h1 : (SM_DT_TCR_challengeOracle (.standalone (instB B coef idc).thf N) pk (t, x)).run
          (h, []) = pure (none, (h, [])) := by
        simp [SM_DT_TCR_challengeOracle_apply, SM_DT_TCR_Problem.standalone, hr]
      rw [h1]
      simp [simTCR, hr]
    · have hr' := hr
      simp only [not_or, not_le, not_not] at hr'
      rw [SM_DT_TCR_challengeOracle_run_of_fresh (by simpa [SM_DT_TCR_Problem.standalone] using hr'.1)
        hr'.2]
      have hf : ∀ q ∈ h, q.1 ≠ t := (not_tweakReserved_iff _ _ _).mp hr'.2.1
      have hcap : (h.flatMap (regs B pk)).length + 2 ≤ 2 * N := by
        have := expand_length_le B pk h; omega
      simp only [simTCR, QueryImpl.mk_apply]
      rw [StateT.run_bind, StateT.run_get, pure_bind]
      dsimp only
      rw [if_neg hr]
      simp only [StateT.run_bind, StateT.run_lift, bind_assoc, StateT.run_set, StateT.run_pure,
        pure_bind, simulateQ_bind, simulateQ_pure]
      rw [regProg_run B coef idc N pk h t x hf hcap]
      simp [List.flatMap_append]
      rfl
  · exact q.1.elim

theorem oracleA_snd_nil (q) (h : List (Tw × In F)) :
    (fun r => (r.1, (r.2.1, ([] : List Tw)))) <$>
        (SM_DT_TCR_oracles (.standalone (instB B coef idc).thf N) pk q).run (h, []) =
      (SM_DT_TCR_oracles (.standalone (instB B coef idc).thf N) pk q).run (h, []) := by
  rcases q with n | ⟨t, x⟩ | q
  · simp [SM_DT_TCR_oracles]
  · rw [SM_DT_TCR_oracles, QueryImpl.add_apply_inr, QueryImpl.add_apply_inl]
    by_cases hr : N ≤ h.length ∨ ¬ TweakFresh Prod.fst h [] t
    · have h1 : (SM_DT_TCR_challengeOracle (.standalone (instB B coef idc).thf N) pk (t, x)).run
          (h, []) = pure (none, (h, [])) := by
        simp [SM_DT_TCR_challengeOracle_apply, SM_DT_TCR_Problem.standalone, hr]
      rw [h1]; simp
    · simp only [not_or, not_le, not_not] at hr
      rw [SM_DT_TCR_challengeOracle_run_of_fresh (by simpa [SM_DT_TCR_Problem.standalone] using hr.1)
        hr.2]
      simp
  · exact q.1.elim

theorem comb_run (A : SM_DT_TCR_Adversary (.standalone (instB B coef idc).thf N)) :
    Prod.map id (fun s : List (Tw × In F) × SM_DT_TCR_State BTw (BIn F) => (s.1, ([] : List Tw))) <$>
        (simulateQ (combImpl B coef idc N pk) A.choose).run ([], ([], [])) =
      (simulateQ (SM_DT_TCR_oracles (.standalone (instB B coef idc).thf N) pk) A.choose).run ([], []) :=
  map_run_simulateQ_eq_of_query_map_eq_inv' _ _ (TcrInv B pk) _
    (fun q s hs y hy => by
      rw [comb_step B coef idc N pk q s hs, support_map] at hy
      obtain ⟨r, -, rfl⟩ := hy
      rfl)
    (fun q s hs => by
      rw [comb_step B coef idc N pk q s hs, Functor.map_map]
      exact oracleA_snd_nil B coef idc N pk q s.1)
    A.choose ([], ([], [])) rfl

theorem comb_inv (A : SM_DT_TCR_Adversary (.standalone (instB B coef idc).thf N)) :
    ∀ y ∈ support ((simulateQ (combImpl B coef idc N pk) A.choose).run ([], ([], []))),
      TcrInv B pk y.2 :=
  simulateQ_run_preserves_inv_of_query _ (TcrInv B pk)
    (fun q s hs y hy => by
      rw [comb_step B coef idc N pk q s hs, support_map] at hy
      obtain ⟨r, -, rfl⟩ := hy
      rfl)
    A.choose ([], ([], [])) rfl

end Coupling

theorem evalDist_map_true_le {α : Type} (big : ProbComp α) (f g : α → Bool)
    (h : ∀ a ∈ support big, f a = true → g a = true) :
    𝒟[f <$> big] {true} ≤ 𝒟[g <$> big] {true} := by
  rw [← prEvent_eq_evalDist_singleton, ← prEvent_eq_evalDist_singleton, prEvent_map, prEvent_map]
  exact prEvent_mono_of_support _ _ _ h

/-- **TCR of the instance from TCR of `B`.**  The reduction wins whenever the
adversary does: the SM-DT-TCR advantage against the instance's tweakable hash
with `N` targets is at most the SM-DT-TCR advantage of `tcrReduction` against
`B` with `2 N` targets. -/
theorem tcr_advantage_le (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat) (idc : F → Bool)
    (N : ℕ) (A : SM_DT_TCR_Adversary (.standalone (instB B coef idc).thf N)) :
    SM_DT_TCR_Advantage A ≤ SM_DT_TCR_Advantage (tcrReduction B (instB B coef idc).thf N A) := by
  let big : ProbComp (F × (A.State × (List (Tw × In F) × SM_DT_TCR_State BTw (BIn F))) × (ℕ × In F)) := do
    let pk ← B.seedGen
    let z ← (simulateQ (combImpl B coef idc N pk) A.choose).run ([], ([], []))
    let jm ← A.forge z.1 pk
    pure (pk, z, jm)
  have hA : SM_DT_TCR_Experiment A = (fun w => SM_DT_TCR_IsCollision
      (.standalone (instB B coef idc).thf N) w.1 w.2.1.2.1 w.2.2) <$> big := by
    unfold SM_DT_TCR_Experiment
    simp only [big, map_bind, map_pure]
    change B.seedGen >>= _ = B.seedGen >>= _
    refine bind_congr fun pk => ?_
    rw [← comb_run B coef idc N pk A, bind_map_left]
    rfl
  have hR : SM_DT_TCR_Experiment (tcrReduction B (instB B coef idc).thf N A) =
      (fun w => SM_DT_TCR_IsCollision (.standalone B (2 * N)) w.1 w.2.1.2.2.1
        (extractTCR B w.1 w.2.1.2.1 w.2.2)) <$> big := by
    unfold SM_DT_TCR_Experiment
    simp only [big, map_bind, map_pure, tcrReduction]
    change B.seedGen >>= _ = B.seedGen >>= _
    refine bind_congr fun pk => ?_
    rw [OracleComp.simulateQ_mapStateTBase_run_eq_map_flattenStateT, bind_map_left]
    simp only [bind_map_left]
  unfold SM_DT_TCR_Advantage
  rw [hA, hR]
  apply evalDist_map_true_le
  intro w hw hwin
  simp only [big, mem_support_bind_iff, support_pure, Set.mem_singleton_iff] at hw
  obtain ⟨pk, -, z, hz, jm, -, rfl⟩ := hw
  have hinv := comb_inv B coef idc N pk A z hz
  simp only [TcrInv] at hinv
  simp only [hinv]
  exact extractTCR_collision B coef idc N pk _ _ hwin

end TCR

/-! ## Encoding target-collision resistance

The encoding's message hash is `Q = H(I‖q‖D_MESG‖C‖msg)` followed by the RFC
digit extraction `coef` and the checksum.  Two encodings with the same word
have the same 128 message digits, hence (`coef` being the injective base-4
unpacking of the 256-bit digest) the same `Q`: a collision of `B` under the
`D_MESG` prefix.  The encoding game reveals the public parameter `I` before the
adversary chooses its messages, so the property used is plain collision
resistance of `B` (`crAdvantage`), not a target-collision property. -/

section Encoding

variable [Inhabited F] [DecidableEq F]

/-- A collision finder for `B`: given the public parameter, output a prefix and
two payloads. -/
structure CRAdversary (B : TweakableHash F BTw (BIn F) F) where
  find : F → ProbComp (BTw × BIn F × BIn F)

/-- The collision-resistance experiment of `B`. -/
def crExperiment (B : TweakableHash F BTw (BIn F) F) (A : CRAdversary B) : ProbComp Bool := do
  let pk ← B.seedGen
  let c ← A.find pk
  pure (decide (c.2.1 ≠ c.2.2 ∧ B.eval pk c.1 c.2.1 = B.eval pk c.1 c.2.2))

/-- The probability that the collision finder outputs a collision of `B`. -/
noncomputable def crAdvantage (B : TweakableHash F BTw (BIn F) F) (A : CRAdversary B) : ℝ≥0∞ :=
  𝒟[crExperiment B A] {true}

open IncomparableEncoding.TargetCollisionResistance in
/-- The `B` collision of an encoding collision against the transcript. -/
noncomputable def extractEnc (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat)
    (idc : F → Bool) (pk : F) (coll : F × F × Fin (2 ^ gH))
    (tr : Transcript F F (Fin (2 ^ gH)) gV (2 ^ gW)) : BTw × BIn F × BIn F :=
  match tr.find? (witnesses (enc (lmsOf B coef idc) B.seedGen) pk coll) with
  | some e => match e.result with
    | some (_, r) => (.mesg coll.2.2.val, .inl (.pair coll.2.1 coll.1), .inl (.pair r e.message))
    | none => (.mesg 0, .inr pk, .inr pk)
  | none => (.mesg 0, .inr pk, .inr pk)

open IncomparableEncoding.TargetCollisionResistance GXMSS.Reductions in
/-- **The encoding reduction**: run the encoding adversary, answering its
queries as the encoding game does (it needs no secret), and output the `B`
collision behind its encoding collision. -/
noncomputable def encReduction [SampleableType F] (B : TweakableHash F BTw (BIn F) F)
    (coef : F → List Nat) (idc : F → Bool) (qs K : ℕ)
    (A : Adversary (encodingTCRProblem (instB B coef idc) (enc (lmsOf B coef idc) B.seedGen) qs K)) :
    CRAdversary B :=
  ⟨fun pk => (fun r => extractEnc B coef idc pk r.1 r.2) <$>
    (simulateQ (oracles (encodingTCRProblem (instB B coef idc) (enc (lmsOf B coef idc) B.seedGen) qs K)
      pk) (A.find pk)).run []⟩

theorem toWord_inj (ds1 ds2 : List Nat) (h1 : ds1.length = gV) (h2 : ds2.length = gV)
    (hr1 : ∀ d ∈ ds1, d ≤ 3) (hr2 : ∀ d ∈ ds2, d ≤ 3) (h : toWord ds1 = toWord ds2) : ds1 = ds2 := by
  apply List.ext_getElem (h1.trans h2.symm)
  intro n hn1 hn2
  have := congrArg (fun w => (w ⟨n, h1 ▸ hn1⟩).val) h
  simp only [toWord_val ds1 hr1, toWord_val ds2 hr2] at this
  rwa [List.getD_eq_getElem _ _ hn1, List.getD_eq_getElem _ _ hn2] at this

/-- Equal encoding words have equal message digests. -/
theorem mesg_eq_of_toWord_eq (L : LmsHashes F)
    (hcl : ∀ Q, (L.coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ L.coef Q, d ≤ 3)
    (hcoef : Function.Injective L.coef) (I : F) (q : Nat) (C m C' m' : F)
    (h : toWord (lmotsDigits L I q C m) = toWord (lmotsDigits L I q C' m')) :
    L.mesg I q C m = L.mesg I q C' m' := by
  have hd := toWord_inj _ _ (lmotsDigits_length L hcl I q C m) (lmotsDigits_length L hcl I q C' m')
    (lmotsDigits_range L hcr I q C m) (lmotsDigits_range L hcr I q C' m') h
  simp only [lmotsDigits, lmotsDigitsOf] at hd
  exact hcoef (List.append_inj hd ((hcl _).trans (hcl _).symm)).1

open IncomparableEncoding.TargetCollisionResistance in
/-- Every successful record's randomizer encodes its message to its word. -/
def EncWF {PP M R E : Type} {n radix : ℕ} (e : IncomparableEncoding PP M R E n radix) (pp : PP)
    (tr : Transcript M R E n radix) : Prop :=
  ∀ x ∈ tr, ∀ w r, x.result = some (w, r) → e.encode pp x.message r x.epoch = some w

open IncomparableEncoding.TargetCollisionResistance in
theorem encWF_run {PP M R E : Type} {n radix : ℕ} [DecidableEq E]
    (prob : Problem PP M R E n radix) (pp : PP) {α : Type}
    (oa : OracleComp (unifSpec + challengeSpec M R E n radix) α) :
    ∀ y ∈ support ((simulateQ (oracles prob pp) oa).run []), EncWF prob.enc pp y.2 :=
  simulateQ_run_preserves_inv_of_query _ (EncWF prob.enc pp)
    (fun q s hs y hy => by
      rcases q with n | ⟨m, ep⟩
      · simp [oracles] at hy
        obtain ⟨_, rfl⟩ := hy
        exact hs
      · change y ∈ support ((challengeOracle prob pp (m, ep)).run s) at hy
        by_cases hr : rejected prob.numRecords s ep = true
        · simp [challengeOracle_apply, hr] at hy
          rw [hy]; exact hs
        · simp only [rejected, Bool.or_eq_true, decide_eq_true_eq, not_or, not_le] at hr
          rw [challengeOracle_run_of_fresh hr.1 hr.2, support_map] at hy
          obtain ⟨a, ha, rfl⟩ := hy
          intro x hx w r hxr
          rcases List.mem_append.mp hx with hx | hx
          · exact hs x hx w r hxr
          · simp only [List.mem_singleton] at hx
            subst hx
            simp only at hxr
            subst hxr
            exact IncomparableEncoding.Retry.encode_eq_some_of_mem_retry _ _ _ _ _ _ _ _ ha)
    oa [] (by simp [EncWF])

open IncomparableEncoding.TargetCollisionResistance GXMSS.Reductions in
/-- **Encoding TCR of the instance from collision resistance of `B`.**  With
`coef` the injective digit extraction (it is, for the RFC base-4 unpacking),
an encoding collision is a `B` collision under the `D_MESG` prefix; the loss
factor is 1. -/
theorem enc_advantage_le [SampleableType F] (B : TweakableHash F BTw (BIn F) F)
    (coef : F → List Nat) (idc : F → Bool)
    (hcl : ∀ Q, (coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ coef Q, d ≤ 3)
    (hcoef : Function.Injective coef) (qs K : ℕ)
    (A : Adversary (encodingTCRProblem (instB B coef idc) (enc (lmsOf B coef idc) B.seedGen) qs K)) :
    advantage A ≤ crAdvantage B (encReduction B coef idc qs K A) := by
  let prob := encodingTCRProblem (instB B coef idc) (enc (lmsOf B coef idc) B.seedGen) qs K
  let big : ProbComp (F × ((F × F × Fin (2 ^ gH)) × Transcript F F (Fin (2 ^ gH)) gV (2 ^ gW))) := do
    let pk ← B.seedGen
    let r ← (simulateQ (oracles prob pk) (A.find pk)).run []
    pure (pk, r)
  have hA : experiment A = (fun w => valid prob.enc w.1 w.2.2 w.2.1) <$> big := by
    simp only [experiment, big, map_bind, map_pure]
    rfl
  have hR : crExperiment B (encReduction B coef idc qs K A) = (fun w =>
      let c := extractEnc B coef idc w.1 w.2.1 w.2.2
      decide (c.2.1 ≠ c.2.2 ∧ B.eval w.1 c.1 c.2.1 = B.eval w.1 c.1 c.2.2)) <$> big := by
    simp only [crExperiment, encReduction, big, map_bind, map_pure, bind_map_left]
    rfl
  unfold advantage crAdvantage
  rw [hA, hR]
  apply evalDist_map_true_le
  rintro ⟨pk, coll, tr⟩ hw hwin
  simp only [big, mem_support_bind_iff, support_pure, Set.mem_singleton_iff] at hw
  obtain ⟨pk', -, r, hr, hrw⟩ := hw
  cases hrw
  have hwf := encWF_run prob pk (A.find pk) _ hr
  simp only at hwin hwf ⊢
  obtain ⟨m, C, ep⟩ := coll
  have hfind := List.find?_isSome.mpr (List.any_eq_true.mp hwin)
  obtain ⟨x, hx⟩ := Option.isSome_iff_exists.mp hfind
  have hxw := List.find?_some hx
  have hxm := List.mem_of_find?_eq_some hx
  unfold extractEnc
  have hx2 : tr.find? (witnesses (enc (lmsOf B coef idc) B.seedGen) pk (m, C, ep)) = some x := hx
  rw [hx2]
  unfold witnesses at hxw
  split at hxw
  · rename_i word target r' hcode hres
    simp only [decide_eq_true_eq] at hxw
    obtain ⟨hep, htw, hne⟩ := hxw
    simp only [hres]
    have hx' := hwf x hxm target r' hres
    rw [hep] at hx'
    replace hcode := (IncomparableEncoding.TargetSum.encode_eq_some_iff
      (encParams (lmsOf B coef idc) B.seedGen) pk m C ep word).mp hcode
    replace hx' := (IncomparableEncoding.TargetSum.encode_eq_some_iff
      (encParams (lmsOf B coef idc) B.seedGen) pk x.message r' ep target).mp hx'
    have hq := mesg_eq_of_toWord_eq (lmsOf B coef idc) hcl hcr hcoef pk ep.val C m r' x.message
      (hcode.1.trans (htw.symm.trans hx'.1.symm))
    simp only [decide_eq_true_eq]
    refine ⟨?_, hq⟩
    intro h
    simp only [Sum.inl.injEq, In.pair.injEq] at h
    exact hne (by rw [h.1, h.2])
  · cases hxw

end Encoding

/-! ## Undetectability and preimage resistance

A chain challenge `H(I‖q‖i‖j‖x)` is one evaluation of `B` at the chain
prefix, so the instance's one-target UD and PRE problems are `B`'s, with the
tweaks relabelled by the injective `outerTw`: the advantages are equal. -/

section UDPRE

variable [Inhabited F] [DecidableEq F]

theorem embB_injective : Function.Injective (fun x : F => (Sum.inl (In.digest x) : BIn F)) := by
  intro a b h; cases h; rfl

theorem heval_digest (B : TweakableHash F BTw (BIn F) F) (coef : F → List Nat) (idc : F → Bool)
    (pk : F) (t : Tw) (x : F) :
    (instB B coef idc).thf.eval pk t ((instB B coef idc).digestInput x) =
      B.eval pk (outerTw t) (.inl (.digest x)) := by
  change thfEval _ _ pk t (In.digest x) = _
  rw [thf_eq, outerMsg_eq]
  rcases t with ⟨q, i, j⟩ | ⟨_ | z, t⟩ <;> rfl

end UDPRE

/-! ## The composed bound -/

section Composed

variable [Inhabited F] [DecidableEq F] [SampleableType F]

open GXMSS GXMSS.Unforgeability GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle
  GXMSS.Reductions GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain SyncSignatureAlg
  Tzel.Spec.TweakTransfer in
/-- **B4 (2): strong unforgeability of TzEL's LMS with every hash site a
domain-separated `B`** (BLAKE2s in TzEL), bounded by advantages against `B`
itself: SM-TCR of `B` with twice DKKW's target counts (three explicit
reductions `tcrReduction`), collision resistance of `B` under `D_MESG`
(`encReduction`), and one-target SM-UD and SM-PRE of `B` (`udReduction`,
`preReduction`), with DKKW's Theorem 1 coefficients.  `coef` must be an
injective extraction of 128 base-4 digits (the RFC unpacking of a 256-bit
digest is). -/
theorem tzel_lms_strong_unforgeability_blake (B : TweakableHash F BTw (BIn F) F)
    (coef : F → List Nat) (idc : F → Bool)
    (hcl : ∀ Q, (coef Q).length = lmots_msg_digits) (hcr : ∀ Q, ∀ d ∈ coef Q, d ≤ 3)
    (hcoef : Function.Injective coef) (K qs : ℕ)
    (adv : UnforgeableAdversary unifSpec (GXMSS.PublicKey F F)
      (Fin (2 ^ gH)) F (GXMSS.Signature F F gH gV))
    (hqueries : SigningQueryBound qs adv) :
    let P := instB B coef idc
    let E := enc (lmsOf B coef idc) B.seedGen
    strongUnforgeableAdvantage (GXMSS.scheme P E K) ProbCompRuntime.probComp adv ≤
      powerOfTwoReductionBound gH gW gV
        (SM_DT_TCR_Advantage (tcrReduction B P.thf _
          (merkleTargetCollisionAdversary P E K (Interval.full gH) adv)))
        (crAdvantage B (encReduction B coef idc qs K
          (encodingTargetCollisionReduction P E qs K (Interval.full gH) adv)))
        (SM_DT_TCR_Advantage (tcrReduction B P.thf _
          (sameMessageRandomizerChainTargetCollisionReduction P E K (Interval.full gH) adv)))
        (SM_DT_TCR_Advantage (tcrReduction B P.thf _
          (chainCutTargetCollisionReduction P E K (Interval.full gH) adv)))
        (SM_DT_UD_Advantage (udReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _ _ _
          (chainUndetectabilityReduction P E K (Interval.full gH) (by decide) (by decide) adv)))
        (SM_DT_PRE_Advantage (preReduction P.thf B outerTw P.digestInput P.digestInput.injective
          _ embB_injective _
          (chainPreimageReduction P E K (Interval.full gH) (by decide) (by decide) adv))) := by
  intro P E
  refine (tzel_lms_strong_unforgeability (lmsOf B coef idc) (junkOf B) B.seedGen K qs adv
    hqueries).trans ?_
  have hseed : P.thf.seedGen = B.seedGen := rfl
  unfold powerOfTwoReductionBound
  gcongr
  · exact tcr_advantage_le B coef idc _ _
  · exact enc_advantage_le B coef idc hcl hcr hcoef qs K _
  · exact tcr_advantage_le B coef idc _ _
  · exact tcr_advantage_le B coef idc _ _
  · exact (ud_advantage_eq P.thf B outerTw outerTw_injective _ _ _ embB_injective hseed
      (heval_digest B coef idc) _ _ _ _).ge
  · exact (pre_advantage_eq P.thf B outerTw outerTw_injective _ _ _ embB_injective hseed
      (heval_digest B coef idc) _ _).ge

end Composed

end Tzel.Spec.GxmssBlake
