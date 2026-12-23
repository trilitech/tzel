import Tzel.Spec.NoteEncMulti

/-!
# Spec.OutgoingRecovery — sender-recovery ciphertexts are confidential (ROADMAP E2)

Source: spec.md §"Outgoing Viewing", §"On-Chain Note Data"; the code is `core/src/lib.rs`
`encrypt_outgoing_recovery`, `derive_outgoing_recovery_key`, `derive_outgoing_recovery_nonce`,
called by `apps/wallet/src/lib.rs` `build_output_note_inner` once per created output:

```
outgoing_key   = H_ovk(outgoing_seed, cm)              (BLAKE2s, personalization ovkKSP__)
outgoing_nonce = H_ovn(outgoing_key, cm)[0..12)        (BLAKE2s, personalization ovkNSP__)
outgoing_ct    = ChaCha20-Poly1305(outgoing_key, outgoing_nonce,
                   role || v || rseed || d_j || auth_root || pub_seed || nk_tag)
```

Only `outgoing_ct` is posted; the nonce is recomputed by the sender.

## The model

`ovk : F → F → Key` is `H_ovk` (keyed by `outgoing_seed`, input `cm`), `ovn : Key → F → Nonce`
is `H_ovn`, `aead` is ChaCha20-Poly1305 encryption. `outDem cm k pt = aead k (ovn k cm) pt` is the
encryption under one output key.

The adversary does not hold `outgoing_seed` (uniform; by `Spec/KeyHierarchy.lean`
`view_spend_pseudorandom` it is pseudorandom and independent of the other branches). It chooses a
list of outputs `(cm, pt₀, pt₁)` with pairwise distinct commitments, at most `q` of them, and gets
the `outgoing_ct` of every output for `pt₀` (`b = true`) or for `pt₁` (`b = false`). Distinct
commitments are what the protocol produces: every output has a fresh `rseed`, and two outputs
with one `cm` would be a commitment collision. A list that breaks the rule is answered with
`false` in both worlds.

## What is proved

`outgoing_ind_cpa_le`:

```
advantage ≤ prfAdv(H_ovk, R_true) + prfAdv(H_ovk, R_false) + Σ_{k<q} ovkAdvantage(B_k)
```

* `H_ovk` is a PRF in `outgoing_seed` (VCV-io's `PRFScheme.prfAdvantage`, reductions
  `prfRed true/false`). In the ideal world the keys of distinct commitments are independent and
  uniform (`ideal_mapM_fresh`, the lazy random oracle on fresh inputs).
* Then a hybrid over the outputs (`Spec/NoteEncMulti.lean` `encHyb`) reduces to `q` one-time
  terms `ovkAdvantage`: one ChaCha20-Poly1305 encryption under a fresh uniform key, with nonce
  `H_ovn(key, cm)`, for a commitment chosen by the adversary.

## The one-time term

`ovkAdvantage` is one-time IND-CPA of `k ↦ aead k (ovn k cm)`. As for the note ciphertext's
derived nonce (`Spec/NoteEnc.lean`), the nonce is computed from the AEAD key itself, so this is a
joint assumption on ChaCha20-Poly1305 and `H_ovn`. It is weaker than the note-ciphertext case: the
nonce is not published and does not depend on the plaintext, and each key encrypts one message.
It holds when ChaCha20 is a PRF in its key for any fixed nonce function of the key; it is not
implied by nonce-respecting AEAD security alone.

## Limitations

* IND-CPA only; no decryption oracle (the sender is the only decryptor).
* The adversary picks all outputs at once, before seeing any ciphertext.
* The ciphertext's length is fixed (185 bytes), so plaintexts of one length are compared, as the
  model's single type `OPt` expresses.
-/

namespace Tzel.Spec.Outgoing

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.NoteEncMulti

variable {F Key Nonce OPt OCT : Type}

/-- Encryption under one output key: `aead k (H_ovn(k, cm)) pt`. -/
def outDem (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT) (cm : F) (k : Key)
    (pt : OPt) : OCT :=
  aead k (ovn k cm) pt

/-- `encrypt_outgoing_recovery(outgoing_seed, cm, pt)`. -/
def outCt (ovk : F → F → Key) (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT)
    (seed cm : F) (pt : OPt) : OCT :=
  outDem ovn aead cm (ovk seed cm) pt

/-- An adversary without `outgoing_seed`: it picks outputs `(cm, pt₀, pt₁)` and guesses from the
sender-recovery ciphertexts. -/
structure OutAdversary (F OPt OCT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the outputs. -/
  choose : ProbComp (List (F × OPt × OPt) × State)
  /-- Guess from the ciphertexts. -/
  guess : State → List OCT → ProbComp Bool

/-- The outputs are admissible: pairwise distinct commitments, at most `q` outputs. -/
def Admissible (q : ℕ) (notes : List (F × OPt × OPt)) : Prop :=
  (notes.map Prod.fst).Nodup ∧ notes.length ≤ q

instance [DecidableEq F] (q : ℕ) (notes : List (F × OPt × OPt)) :
    Decidable (Admissible q notes) := by
  unfold Admissible; infer_instance

/-- The plaintext of an output in world `b`. -/
def sel (b : Bool) (n : F × OPt × OPt) : OPt := if b then n.2.1 else n.2.2

variable [DecidableEq F]

/-- The confidentiality experiment, world `b`. -/
def outExp [SampleableType F] (ovk : F → F → Key) (ovn : Key → F → Nonce)
    (aead : Key → Nonce → OPt → OCT) (q : ℕ) (A : OutAdversary F OPt OCT) (b : Bool) :
    ProbComp Bool := do
  let seed ← $ᵗ F
  let x ← A.choose
  if Admissible q x.1 then
    A.guess x.2 (x.1.map fun n => outCt ovk ovn aead seed n.1 (sel b n))
  else pure false

/-- The advantage of an adversary without `outgoing_seed`. -/
noncomputable def outAdvantage [SampleableType F] (ovk : F → F → Key) (ovn : Key → F → Nonce)
    (aead : Key → Nonce → OPt → OCT) (q : ℕ) (A : OutAdversary F OPt OCT) : ℝ≥0∞ :=
  𝒟[outExp ovk ovn aead q A true].boolDist 𝒟[outExp ovk ovn aead q A false]

/-! ## The PRF step -/

/-- `H_ovk` as a PRF keyed by `outgoing_seed`. -/
def ovkPrf [SampleableType F] (ovk : F → F → Key) : PRFScheme F F Key := ⟨$ᵗ F, ovk⟩

/-- The PRF distinguisher: run the experiment, asking the function oracle for each output key. -/
def prfRed (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT) (q : ℕ)
    (A : OutAdversary F OPt OCT) (b : Bool) : OracleComp (PRFScheme.PRFOracleSpec F Key) Bool := do
  let x ← (liftM A.choose : OracleComp (PRFScheme.PRFOracleSpec F Key) _)
  if Admissible q x.1 then do
    let cts ← x.1.mapM fun n =>
      (fun k => outDem ovn aead n.1 k (sel b n)) <$> PRFScheme.functionQuery (R := Key) n.1
    (liftM (A.guess x.2 cts) : OracleComp (PRFScheme.PRFOracleSpec F Key) Bool)
  else pure false

/-- **The lazy random oracle on distinct fresh inputs.** Querying distinct commitments that are
not cached yields independent uniform keys. -/
theorem ideal_mapM_fresh [SampleableType Key] {α C : Type} (f : α → Key → C) (cmOf : α → F) :
    ∀ (l : List α) (s : (F →ₒ Key).QueryCache) (g : List C → ProbComp Bool),
      (l.map cmOf).Nodup → (∀ a ∈ l, s (cmOf a) = none) →
      (simulateQ (PRFScheme.prfIdealQueryImpl (D := F) (R := Key))
          (l.mapM (fun a => f a <$> PRFScheme.functionQuery (R := Key) (cmOf a)) >>= fun cs =>
            (liftM (g cs) : OracleComp (PRFScheme.PRFOracleSpec F Key) Bool))).run' s =
        (l.mapM (fun a => f a <$> ($ᵗ Key))) >>= g
  | [], s, g, _, _ => by simp [Tzel.Spec.NoteEnc.simulateQ_prfIdeal_liftM]
  | a :: l, s, g, hnd, hfresh => by
      simp only [List.map_cons, List.nodup_cons, List.mem_map] at hnd
      have ha : s (cmOf a) = none := hfresh a (by simp)
      have ih := ideal_mapM_fresh f cmOf l
      have hprog : ((a :: l).mapM (fun a => f a <$> PRFScheme.functionQuery (R := Key) (cmOf a)) >>=
          fun cs => (liftM (g cs) : OracleComp (PRFScheme.PRFOracleSpec F Key) Bool)) =
          PRFScheme.functionQuery (R := Key) (cmOf a) >>= fun k =>
            (l.mapM (fun a => f a <$> PRFScheme.functionQuery (R := Key) (cmOf a)) >>=
              fun cs => (liftM (g (f a k :: cs)) : OracleComp (PRFScheme.PRFOracleSpec F Key) Bool)) := by
        simp [List.mapM_cons, bind_assoc, map_eq_bind_pure_comp]
      rw [hprog, simulateQ_bind, StateT.run'_eq, StateT.run_bind,
        PRFScheme.simulateQ_prfIdealQueryImpl_functionQuery, randomOracle.run_eq]
      simp only [ha, bind_assoc, pure_bind, map_bind]
      simp only [List.mapM_cons, bind_assoc, map_eq_bind_pure_comp, Function.comp_def, pure_bind]
      refine bind_congr fun u => ?_
      have := ih (s.cacheQuery (cmOf a) u) (fun cs => g (f a u :: cs)) hnd.2 (fun b hb => by
        simp only [OracleSpec.QueryCache.cacheQuery, OracleSpec.QueryCache.toFn_ofFn]
        rw [Function.update_of_ne (fun h => hnd.1 ⟨b, hb, h⟩)]
        exact hfresh b (by simp [hb]))
      rw [StateT.run'_eq] at this
      simpa [map_eq_bind_pure_comp, bind_assoc] using this

/-! ## The hybrid over outputs -/

variable [SampleableType Key]

/-- Encryption of one output under a fresh uniform key. -/
def encI (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT) (cm : F) (pt : OPt) :
    ProbComp OCT :=
  (fun k => outDem ovn aead cm k pt) <$> ($ᵗ Key)

/-- Hybrid `j`: independent uniform keys, outputs `< j` with `pt₀`. -/
def outHybrid (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT) (q : ℕ)
    (A : OutAdversary F OPt OCT) (j : ℕ) : ProbComp Bool := do
  let x ← A.choose
  if Admissible q x.1 then do
    let cts ← encHyb (encI ovn aead) j x.1
    A.guess x.2 cts
  else pure false

omit [DecidableEq F] [SampleableType Key] in
theorem encHyb_left {α M C : Type} (enc : α → M → ProbComp C) :
    ∀ (l : List (α × M × M)) (j : ℕ), l.length ≤ j →
      encHyb enc j l = l.mapM fun n => enc n.1 n.2.1
  | [], _, _ => by simp [encHyb]
  | (a, m₀, m₁) :: l, j, h => by
      simp only [List.length_cons] at h
      simp only [encHyb, List.mapM_cons]
      rw [ite_eq_left (by omega), encHyb_left enc l (j - 1) (by omega)]

omit [DecidableEq F] [SampleableType Key] in
theorem encHyb_zero {α M C : Type} (enc : α → M → ProbComp C) :
    ∀ l : List (α × M × M), encHyb enc 0 l = l.mapM fun n => enc n.1 n.2.2
  | [] => by simp [encHyb]
  | (a, m₀, m₁) :: l => by simp [encHyb, List.mapM_cons, encHyb_zero enc l]

omit [DecidableEq F] [SampleableType Key] in
theorem liftM_run_cache {β : Type} (mx : ProbComp β) (s : (F →ₒ Key).QueryCache) :
    (liftM mx : StateT ((F →ₒ Key).QueryCache) ProbComp β).run s =
      mx >>= fun a => (pure (a, s) : ProbComp (β × (F →ₒ Key).QueryCache)) := by
  simp

/-- The ideal PRF experiment of `prfRed b` is the hybrid `q` (`b = true`) or `0`. -/
theorem prfIdeal_eq [SampleableType F] (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT)
    (q : ℕ) (A : OutAdversary F OPt OCT) (b : Bool) :
    PRFScheme.prfIdealExperiment (prfRed ovn aead q A b) =
      outHybrid ovn aead q A (if b then q else 0) := by
  simp only [PRFScheme.prfIdealExperiment, prfRed, outHybrid, simulateQ_bind,
    Tzel.Spec.NoteEnc.simulateQ_prfIdeal_liftM, StateT.run'_eq, StateT.run_bind]
  rw [liftM_run_cache]
  simp only [bind_assoc, pure_bind, map_bind]
  refine bind_congr fun x => ?_
  rw [← StateT.run'_eq]
  by_cases hx : Admissible q x.1
  · simp only [hx, ite_true]
    rw [ideal_mapM_fresh (fun n k => outDem ovn aead n.1 k (sel b n)) Prod.fst x.1 ∅
      (A.guess x.2) hx.1 (fun _ _ => rfl)]
    cases b
    · simp [encHyb_zero, encI, sel]
    · simp [encHyb_left _ _ _ hx.2, encI, sel]
  · simp [hx]

omit [SampleableType Key] in
/-- The real PRF experiment of `prfRed b` is the experiment in world `b`. -/
theorem prfReal_eq [SampleableType F] (ovk : F → F → Key) (ovn : Key → F → Nonce)
    (aead : Key → Nonce → OPt → OCT) (q : ℕ) (A : OutAdversary F OPt OCT) (b : Bool) :
    (ovkPrf ovk).prfRealExperiment (prfRed ovn aead q A b) = outExp ovk ovn aead q A b := by
  simp only [PRFScheme.prfRealExperiment, prfRed, outExp, simulateQ_bind,
    Tzel.Spec.NoteEnc.simulateQ_prfReal_liftM]
  refine bind_congr fun seed => bind_congr fun x => ?_
  by_cases hx : Admissible q x.1
  · simp [hx, Tzel.Spec.NoteEnc.simulateQ_prfReal_liftM, outCt, ovkPrf]
  · simp [hx]

/-- One-time adversary against one output: it picks a commitment and two plaintexts. -/
structure OneTimeAdversary (F OPt OCT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the commitment and the two plaintexts. -/
  choose : ProbComp (F × OPt × OPt × State)
  /-- Guess from the ciphertext. -/
  guess : State → OCT → ProbComp Bool

/-- One-time experiment: one encryption under a fresh uniform key, nonce `H_ovn(key, cm)`. -/
def oneTimeExp (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT)
    (B : OneTimeAdversary F OPt OCT) (b : Bool) : ProbComp Bool := do
  let y ← B.choose
  let k ← $ᵗ Key
  B.guess y.2.2.2 (outDem ovn aead y.1 k (if b then y.2.1 else y.2.2.1))

/-- One-time advantage against `k ↦ aead k (H_ovn(k, cm))` (see the module docstring). -/
noncomputable def ovkAdvantage (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT)
    (B : OneTimeAdversary F OPt OCT) : ℝ≥0∞ :=
  𝒟[oneTimeExp ovn aead B true].boolDist 𝒟[oneTimeExp ovn aead B false]

/-- The one-time adversary for hybrid step `k`. -/
def stepAdv [Inhabited F] [Inhabited OPt] (ovn : Key → F → Nonce)
    (aead : Key → Nonce → OPt → OCT) (q : ℕ) (A : OutAdversary F OPt OCT) (k : ℕ) :
    OneTimeAdversary F OPt OCT where
  State := Option (List OCT × A.State × Option (List (F × OPt × OPt)))
  choose := do
    let x ← A.choose
    if Admissible q x.1 then do
      let pre ← encHyb (encI ovn aead) k (x.1.take k)
      match x.1[k]? with
      | some y => pure (y.1, y.2.1, y.2.2, some (pre, x.2, some (x.1.drop (k + 1))))
      | none => pure (default, default, default, some (pre, x.2, none))
    else pure (default, default, default, none)
  guess st c :=
    match st with
    | none => pure false
    | some (pre, s, none) => A.guess s pre
    | some (pre, s, some rest) => do
        let suf ← encHyb (encI ovn aead) 0 rest
        A.guess s (pre ++ c :: suf)

/-- The one-time experiment of the step adversary at `k` is hybrid `k + 1` or `k`. -/
theorem stepAdv_exp [Inhabited F] [Inhabited OPt] (ovn : Key → F → Nonce)
    (aead : Key → Nonce → OPt → OCT) (q : ℕ) (A : OutAdversary F OPt OCT) (k : ℕ) (bit : Bool) :
    oneTimeExp ovn aead (stepAdv ovn aead q A k) bit =ᵈ
      outHybrid ovn aead q A (if bit then k + 1 else k) := by
  simp only [oneTimeExp, stepAdv, outHybrid, bind_assoc]
  refine EvalDistEq.bind_right _ fun x => ?_
  by_cases hx : Admissible q x.1
  · simp only [hx, ite_true]
    cases hk : x.1[k]? with
    | none =>
        have hlen : x.1.length ≤ k := List.getElem?_eq_none_iff.mp hk
        rw [List.take_of_length_le hlen, encHyb_of_length_le _ x.1 k hlen,
          encHyb_of_length_le _ x.1 (if bit then k + 1 else k)
            (by cases bit <;> simp only [Bool.false_eq_true, ite_true, ite_false] <;> omega)]
        simp only [bind_assoc, pure_bind]
        exact EvalDistEq.bind_right _ fun pre => OracleComp.EvalDistEq.bind_const _ _
    | some y =>
        rw [encHyb_split _ bit k _ y hk]
        simp only [bind_assoc, pure_bind, encI, map_eq_bind_pure_comp, Function.comp_def]
        exact EvalDistEq.rfl
  · simp only [hx, ite_false, pure_bind]
    exact OracleComp.EvalDistEq.bind_const _ _

/-- **Sender-recovery ciphertexts are confidential without `outgoing_seed`.** For an adversary
choosing at most `q` outputs with distinct commitments, the advantage is at most two PRF
advantages of `H_ovk` (one per world) plus `q` one-time terms, one per output. -/
theorem outgoing_ind_cpa_le [SampleableType F] [Inhabited F] [Inhabited OPt]
    (ovk : F → F → Key) (ovn : Key → F → Nonce) (aead : Key → Nonce → OPt → OCT) (q : ℕ)
    (A : OutAdversary F OPt OCT) :
    outAdvantage ovk ovn aead q A ≤
      (ovkPrf ovk).prfAdvantage (prfRed ovn aead q A true) +
        ∑ k ∈ Finset.range q, ovkAdvantage ovn aead (stepAdv ovn aead q A k) +
        (ovkPrf ovk).prfAdvantage (prfRed ovn aead q A false) := by
  have hT := prfIdeal_eq ovn aead q A true
  have hF := prfIdeal_eq ovn aead q A false
  simp only [ite_true, Bool.false_eq_true, ite_false] at hT hF
  have hmid : 𝒟[outHybrid ovn aead q A q].boolDist 𝒟[outHybrid ovn aead q A 0] ≤
      ∑ k ∈ Finset.range q, ovkAdvantage ovn aead (stepAdv ovn aead q A k) := by
    rw [Measure.boolDist_comm]
    refine (Measure.boolDist_le_sum_range (fun i => 𝒟[outHybrid ovn aead q A i]) q).trans_eq
      (Finset.sum_congr rfl fun k _ => ?_)
    rw [ovkAdvantage, (stepAdv_exp ovn aead q A k true).evalDist_eq,
      (stepAdv_exp ovn aead q A k false).evalDist_eq, Measure.boolDist_comm]
    simp
  rw [outAdvantage, ← prfReal_eq ovk ovn aead q A true, ← prfReal_eq ovk ovn aead q A false]
  calc _ ≤ 𝒟[(ovkPrf ovk).prfRealExperiment (prfRed ovn aead q A true)].boolDist
          𝒟[outHybrid ovn aead q A q] +
        𝒟[outHybrid ovn aead q A q].boolDist 𝒟[outHybrid ovn aead q A 0] +
        𝒟[outHybrid ovn aead q A 0].boolDist
          𝒟[(ovkPrf ovk).prfRealExperiment (prfRed ovn aead q A false)] :=
        (Measure.boolDist_triangle _ 𝒟[outHybrid ovn aead q A 0] _).trans
          (add_le_add (Measure.boolDist_triangle _ _ _) le_rfl)
    _ ≤ _ := by
        refine add_le_add (add_le_add (le_of_eq ?_) hmid) (le_of_eq ?_)
        · rw [PRFScheme.prfAdvantage, hT]
        · rw [PRFScheme.prfAdvantage, hF, Measure.boolDist_comm]

end Tzel.Spec.Outgoing
