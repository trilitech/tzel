import Tzel.Spec.NonceRO
import Tzel.Spec.NoteEncMulti

/-!
# Spec.NoteEncMultiRO — many notes in the random-oracle model (ROADMAP E1)

The many-note game of `Spec/NoteEncMulti.lean` with `H_mnon` a random oracle, shared by every
note's encryption and by the adversary, who may query it before and after seeing the
ciphertexts. Recipients `σ` are fixed, keys are independent per user, and the adversary picks a
plaintext pair per note from all public keys.

* `noteExp_roStepAdv`: hybrid step `k` is exactly the one-note random-oracle game
  (`Spec/NonceRO.lean` `noteExp`) of `roStepAdv k`, which embeds its challenge key as user
  `σ[k]` and encrypts the other notes itself, querying `H_mnon` through its own oracle;
* `roMulti_le`: the many-note advantage is at most the sum of those one-note advantages;
* `noteEnc_multi_ro_le`: each one bounded by `noteEnc_ro_le` (KEM IND-CPA, KDF PRG, AEAD IND$,
  `|Key| / |CT|`), so the many-note CPA bound has no derived-nonce assumption.
-/

namespace Tzel.Spec.NonceRO

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.NoteEncMulti

/-! ## Hybrid encryption in any monad -/

section HybM

variable {m : Type → Type} [Monad m] {α M C : Type}

/-- `encHyb` of `Spec/NoteEncMulti.lean` in any monad. -/
def encHybM (enc : α → M → m C) : ℕ → List (α × M × M) → m (List C)
  | _, [] => pure []
  | j, (a, m₀, m₁) :: rest => do
      let c ← enc a (if 0 < j then m₀ else m₁)
      let cs ← encHybM enc (j - 1) rest
      pure (c :: cs)

theorem encHybM_of_length_le (enc : α → M → m C) :
    ∀ (notes : List (α × M × M)) (j : ℕ), notes.length ≤ j →
      encHybM enc j notes = encHybM enc notes.length notes
  | [], _, _ => by simp [encHybM]
  | (a, m₀, m₁) :: rest, j, h => by
      simp only [List.length_cons] at h
      simp only [encHybM, List.length_cons, Nat.add_sub_cancel]
      rw [ite_eq_left (by omega), ite_eq_left (by omega),
        encHybM_of_length_le enc rest (j - 1) (by omega)]

theorem encHybM_split [LawfulMonad m] (enc : α → M → m C) (bit : Bool) :
    ∀ (k : ℕ) (notes : List (α × M × M)) (x : α × M × M), notes[k]? = some x →
      encHybM enc (if bit then k + 1 else k) notes = do
        let pre ← encHybM enc k (notes.take k)
        let c ← enc x.1 (if bit then x.2.1 else x.2.2)
        let suf ← encHybM enc 0 (notes.drop (k + 1))
        pure (pre ++ c :: suf)
  | 0, [], _, h => by simp at h
  | 0, (a, m₀, m₁) :: rest, x, h => by
      simp only [List.getElem?_cons_zero, Option.some.injEq] at h
      subst h
      cases bit <;> simp [encHybM]
  | k + 1, [], _, h => by simp at h
  | k + 1, (a, m₀, m₁) :: rest, x, h => by
      simp only [List.getElem?_cons_succ] at h
      have ih := encHybM_split enc bit k rest x h
      cases bit <;> simp only [Bool.false_eq_true, ite_true, ite_false] at ih ⊢ <;>
        simp [encHybM, List.take_succ_cons, ih, bind_assoc]

theorem encHybM_left [LawfulMonad m] (enc : α → M → m C) :
    ∀ (l : List (α × M × M)) (j : ℕ), l.length ≤ j →
      encHybM enc j l = l.mapM fun n => enc n.1 n.2.1
  | [], _, _ => by simp [encHybM]
  | (a, m₀, m₁) :: l, j, h => by
      simp only [List.length_cons] at h
      simp only [encHybM, List.mapM_cons]
      rw [ite_eq_left (by omega), encHybM_left enc l (j - 1) (by omega)]

theorem encHybM_zero [LawfulMonad m] (enc : α → M → m C) :
    ∀ l : List (α × M × M), encHybM enc 0 l = l.mapM fun n => enc n.1 n.2.2
  | [] => by simp [encHybM]
  | (a, m₀, m₁) :: l => by simp [encHybM, List.mapM_cons, encHybM_zero enc l]

end HybM

/-! ## Encryption as a program querying `H_mnon` -/

variable {Key Pt Nonce CT PK SK CK : Type} [DecidableEq Key] [DecidableEq Pt]
  [SampleableType Nonce]

/-- A query to `H_mnon` from a program with both oracles. -/
def hq (x : Key × Pt) : OracleComp (RSpec Key Pt Nonce) Nonce :=
  liftM ((HSpec Key Pt Nonce).query x)

theorem hq_run (x : Key × Pt) (c : Cache Key Pt Nonce) :
    (simulateQ roImpl (hq x)).run c = ((HSpec Key Pt Nonce).randomOracle x).run c := by
  simp [hq, roImpl]

/-- One note encryption, querying `H_mnon` for the nonce. -/
def encO (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT) (pk : PK)
    (m : Pt) : OracleComp (RSpec Key Pt Nonce) (CK × (Nonce × CT)) := do
  let ck ← (liftM (kem.encaps pk) : OracleComp (RSpec Key Pt Nonce) _)
  let n ← hq (ck.2, m)
  pure (ck.1, (n, aead ck.2 n m))

theorem run_liftM_bind {α β : Type} (oa : ProbComp α)
    (k : α → OracleComp (RSpec Key Pt Nonce) β) (c : Cache Key Pt Nonce) :
    (simulateQ roImpl ((liftM oa : OracleComp (RSpec Key Pt Nonce) α) >>= k)).run c =
      oa >>= fun a => (simulateQ roImpl (k a)).run c := by
  rw [simulateQ_bind, StateT.run_bind, roImpl, roSim.run_liftM]
  simp [map_eq_bind_pure_comp, bind_assoc]

/-- The one-note random-oracle game as one program. -/
theorem noteExp_prog (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (A : RONoteAdversary PK Key Pt Nonce CT CK) (b : Bool) :
    noteExp kem aead A b = (simulateQ roImpl (do
      let ks ← (liftM kem.keygen : OracleComp (RSpec Key Pt Nonce) _)
      let z ← A.choose ks.1
      let c ← encO kem aead ks.1 (if b then z.1 else z.2.1)
      A.guess z.2.2 c)).run' ∅ := by
  rw [StateT.run'_eq, run_liftM_bind, map_bind]
  simp only [noteExp]
  refine bind_congr fun ks => ?_
  rw [simulateQ_bind, StateT.run_bind, map_bind]
  refine bind_congr fun z => ?_
  simp only [encO, bind_assoc, pure_bind]
  rw [run_liftM_bind, map_bind]
  refine bind_congr fun ck => ?_
  rw [simulateQ_bind, StateT.run_bind, hq_run, map_bind]
  refine bind_congr fun w => ?_
  simp [StateT.run'_eq]

theorem prog_eqD {α : Type} {p q : OracleComp (RSpec Key Pt Nonce) α} (c : Cache Key Pt Nonce)
    (h : p = q) : (simulateQ roImpl p).run' c =ᵈ (simulateQ roImpl q).run' c := by
  rw [h]

/-! ## Many notes, many recipients -/

section Multi

variable {U : Type} [FinEnum U] [DecidableEq U] [Inhabited Pt]

/-- An independent key pair per user. -/
def kemKeys (kem : KEMScheme ProbComp Key PK SK CK) : ProbComp (U → PK × SK) :=
  FinEnum.mPi fun _ : U => kem.keygen

omit [DecidableEq Key] [DecidableEq Pt] [SampleableType Nonce] [Inhabited Pt] in
/-- Embedding a fresh key pair as user `σ[k]` does not change the law of the users' keys. -/
theorem embed_kemKeys (kem : KEMScheme ProbComp Key PK SK CK) (σ : List U) (k : ℕ) {β : Type}
    (G : (U → PK) → ProbComp β) :
    (kem.keygen >>= fun kp => kemKeys (U := U) kem >>= fun T => G (stepKeys σ k kp.1 T)) =ᵈ
      (kemKeys (U := U) kem >>= fun T => G (fun u => (T u).1)) := by
  cases hσ : σ[k]? with
  | none =>
      have h : ∀ (pk : PK) (T : U → PK × SK), stepKeys σ k pk T = fun u => (T u).1 := by
        intro pk T; funext u; simp [stepKeys, hσ]
      simp only [h]
      exact OracleComp.EvalDistEq.bind_const _ _
  | some i =>
      have h : ∀ (kp : PK × SK) (T : U → PK × SK),
          stepKeys σ k kp.1 T = fun u => (Function.update T i kp u).1 := by
        intro kp T; funext u
        by_cases hu : u = i
        · subst hu; simp [stepKeys, hσ]
        · simp [stepKeys, hσ, Function.update_of_ne hu, Ne.symm hu]
      simp only [h]
      refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
      have hres := (finEnum_mPi_resample (fun _ : U => kem.keygen) i).bind_left
        (fun T => G (fun u => (T u).1))
      simp only [bind_assoc, pure_bind] at hres
      exact hres

/-- The notes: recipients `σ` with the adversary's plaintext pairs, padded with `default`. -/
def padNotes (σ : List U) (l : List (Pt × Pt)) : List (U × Pt × Pt) :=
  σ.zip (l ++ List.replicate σ.length (default, default))

omit [FinEnum U] [DecidableEq U] [DecidableEq Pt] in
theorem padNotes_get (σ : List U) (l : List (Pt × Pt)) (k : ℕ) (hk : k < σ.length) :
    ∃ y, (padNotes σ l)[k]? = some y ∧ σ[k]? = some y.1 := by
  have hlen : k < (padNotes σ l).length := by
    simp [padNotes]; omega
  refine ⟨(padNotes σ l)[k], List.getElem?_eq_getElem hlen, ?_⟩
  simp [padNotes, List.getElem_zip, List.getElem?_eq_getElem hk]

/-- A many-note adversary with access to `H_mnon`. -/
structure ROMultiAdversary (U PK Key Pt Nonce CN : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose a plaintext pair per note, from every user's public key. -/
  choose : (U → PK) → OracleComp (RSpec Key Pt Nonce) (List (Pt × Pt) × State)
  /-- Guess from the ciphertexts. -/
  guess : State → List CN → OracleComp (RSpec Key Pt Nonce) Bool

/-- Hybrid `j` as a program on given public keys: notes `< j` carry their left plaintext. -/
def roMultiProg (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (σ : List U) (A : ROMultiAdversary U PK Key Pt Nonce (CK × (Nonce × CT))) (j : ℕ)
    (pks : U → PK) : OracleComp (RSpec Key Pt Nonce) Bool := do
  let x ← A.choose pks
  let cs ← encHybM (fun u m => encO kem aead (pks u) m) j (padNotes σ x.1)
  A.guess x.2 cs

/-- Hybrid `j` of the many-note game in the random-oracle model. Hybrid `σ.length` is the left
world, hybrid `0` the right world. -/
def roMultiHybrid (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (σ : List U) (A : ROMultiAdversary U PK Key Pt Nonce (CK × (Nonce × CT))) (j : ℕ) :
    ProbComp Bool := do
  let T ← kemKeys (U := U) kem
  (simulateQ roImpl (roMultiProg kem aead σ A j fun u => (T u).1)).run' ∅

/-- The many-note advantage in the random-oracle model. -/
noncomputable def roMultiAdvantage (kem : KEMScheme ProbComp Key PK SK CK)
    (aead : Key → Nonce → Pt → CT) (σ : List U)
    (A : ROMultiAdversary U PK Key Pt Nonce (CK × (Nonce × CT))) : ℝ≥0∞ :=
  𝒟[roMultiHybrid kem aead σ A σ.length].boolDist 𝒟[roMultiHybrid kem aead σ A 0]

/-- The one-note adversary for hybrid step `k`: it embeds its challenge key as user `σ[k]` and
encrypts the other notes itself, querying `H_mnon` for their nonces. -/
def roStepAdv (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (σ : List U) (A : ROMultiAdversary U PK Key Pt Nonce (CK × (Nonce × CT))) (k : ℕ) :
    RONoteAdversary PK Key Pt Nonce CT CK where
  State := List (CK × (Nonce × CT)) × (U → PK) × A.State × Option (List (U × Pt × Pt))
  choose pk := do
    let T ← (liftM (kemKeys (U := U) kem) : OracleComp (RSpec Key Pt Nonce) _)
    let pks := stepKeys σ k pk T
    let x ← A.choose pks
    let notes := padNotes σ x.1
    let pre ← encHybM (fun u m => encO kem aead (pks u) m) k (notes.take k)
    match notes[k]? with
    | some y => pure (y.2.1, y.2.2, (pre, pks, x.2, some (notes.drop (k + 1))))
    | none => pure (default, default, (pre, pks, x.2, none))
  guess st c :=
    match st.2.2.2 with
    | some rest => do
        let suf ← encHybM (fun u m => encO kem aead (st.2.1 u) m) 0 rest
        A.guess st.2.2.1 (st.1 ++ c :: suf)
    | none => A.guess st.2.2.1 st.1

/-- **Hybrid step.** For `k < σ.length`, the one-note random-oracle game of the step adversary
is hybrid `k + 1` (`bit = true`) or `k` of the many-note game. -/
theorem noteExp_roStepAdv (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (σ : List U) (A : ROMultiAdversary U PK Key Pt Nonce (CK × (Nonce × CT))) (k : ℕ)
    (hk : k < σ.length) (bit : Bool) :
    noteExp kem aead (roStepAdv kem aead σ A k) bit =ᵈ
      roMultiHybrid kem aead σ A (if bit then k + 1 else k) := by
  rw [noteExp_prog, StateT.run'_eq, run_liftM_bind, map_bind, roMultiHybrid]
  refine EvalDistEq.trans ?_ (embed_kemKeys kem σ k fun pks =>
    (simulateQ roImpl (roMultiProg kem aead σ A (if bit then k + 1 else k) pks)).run' ∅)
  refine EvalDistEq.bind_right _ fun kp => ?_
  simp only [roStepAdv, bind_assoc]
  rw [run_liftM_bind, map_bind]
  refine EvalDistEq.bind_right _ fun T => ?_
  rw [← StateT.run'_eq]
  refine prog_eqD (Key := Key) (Pt := Pt) (Nonce := Nonce) ∅ ?_
  simp only [roMultiProg]
  refine bind_congr fun x => ?_
  obtain ⟨y, hy, hσ⟩ := padNotes_get σ x.1 k hk
  have hpk : stepKeys σ k kp.1 T y.1 = kp.1 := by simp [stepKeys, hσ]
  rw [encHybM_split _ bit k _ y hy]
  simp only [hy, bind_assoc, pure_bind, hpk]

/-- **Many notes in the random-oracle model.** The many-note advantage is at most the sum over
the notes of the one-note random-oracle advantages of the step adversaries. -/
theorem roMulti_le (kem : KEMScheme ProbComp Key PK SK CK) (aead : Key → Nonce → Pt → CT)
    (σ : List U) (A : ROMultiAdversary U PK Key Pt Nonce (CK × (Nonce × CT))) :
    roMultiAdvantage kem aead σ A ≤
      ∑ k ∈ Finset.range σ.length, noteAdvantage kem aead (roStepAdv kem aead σ A k) := by
  rw [roMultiAdvantage, Measure.boolDist_comm]
  refine (Measure.boolDist_le_sum_range (fun i => 𝒟[roMultiHybrid kem aead σ A i])
    σ.length).trans_eq (Finset.sum_congr rfl fun k hk => ?_)
  have hk' := Finset.mem_range.mp hk
  rw [noteAdvantage, (noteExp_roStepAdv kem aead σ A k hk' true).evalDist_eq,
    (noteExp_roStepAdv kem aead σ A k hk' false).evalDist_eq, Measure.boolDist_comm]
  simp

variable [SampleableType Key] [SampleableType CT] [Fintype Key] [DecidableEq CT]

/-- The one-note random-oracle bound of `noteEnc_ro_le`. -/
noncomputable def noteRoBound {SS : Type} [SampleableType SS] (kem : KEMScheme ProbComp SS PK SK CK)
    (kdf : SS → Key) (aead : Key → Nonce → Pt → CT) (A : RONoteAdversary PK Key Pt Nonce CT CK) :
    ℝ≥0∞ :=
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
      (Tzel.Spec.NoteEnc.kdfReduction kem kdf (kemRedRO _ aead A false)))

/-- **TzEL note encryption, many notes, random-oracle model.** With `H_mnon` a random oracle that
the adversary may query, the many-note advantage is at most the sum over the notes of the
one-note random-oracle bound (KEM IND-CPA, KDF PRG, AEAD IND$, `|Key| / |CT|`); no derived-nonce
assumption. -/
theorem noteEnc_multi_ro_le {SS : Type} [SampleableType SS] [Countable SS] [Countable Key]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (aead : Key → Nonce → Pt → CT)
    (σ : List U) (A : ROMultiAdversary U PK Key Pt Nonce (CK × (Nonce × CT))) :
    roMultiAdvantage (Tzel.Spec.NoteEnc.tzKem kem kdf) aead σ A ≤
      ∑ k ∈ Finset.range σ.length,
        noteRoBound kem kdf aead (roStepAdv (Tzel.Spec.NoteEnc.tzKem kem kdf) aead σ A k) :=
  (roMulti_le _ aead σ A).trans <| Finset.sum_le_sum fun _ _ => noteEnc_ro_le kem kdf aead _

end Multi

end Tzel.Spec.NonceRO
