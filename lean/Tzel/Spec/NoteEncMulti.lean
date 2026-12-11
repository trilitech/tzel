import Tzel.Spec.NoteEnc
import VCVio.OracleComp.EvalDist.Measure
import ToMathlib.Control.Monad.Fold

/-!
# Spec.NoteEncMulti — many notes, many recipients (ROADMAP E1)

`Spec/NoteEnc.lean` bounds the one-time IND-CPA advantage of TzEL note encryption for one note.
A chain shows many notes, to many recipients, some of them to the same address. This file lifts
the one-note bound by hybrid arguments.

## The multi-recipient game

There are users indexed by a finite type `U` (`FinEnum U`), each with an independent key pair
`(ek_v, dk_v)` from the scheme's key generation. The adversary sees every public key. The `q`
notes go to the recipients listed in `σ : List U` (`q = σ.length`), fixed in advance; a user may
appear many times in `σ` (several notes to one address) or not at all. The adversary chooses, as
a function of all public keys, a pair of plaintexts for each note. It gets back the encryptions
of the left plaintexts (`b = true`) or of the right ones (`b = false`), one fresh encryption per
note, each under the public key of that note's recipient, and guesses `b`.

`multiAdvantage` is the distance between the two branches. It equals the bias of the hidden-bit
game, as for VCV-io's `IND_CPA_OneTime_Advantage_eq_boolDist`.

## What is proved

* `multi_le_sum_oneTime`: for any public-key scheme, the multi-recipient advantage is at most
  the sum over notes `k < q` of the one-time IND-CPA advantages of named step adversaries
  `stepAdversary A σ k`. The step adversary at `k` embeds its challenge key as user `σ[k]`,
  generates every other user's key pair itself, encrypts notes `< k` with their left plaintexts
  and notes `> k` with their right ones (it can: encryption is public-key), and submits note `k`
  as its challenge. The keys it hands the adversary have exactly the law of the game's keys
  (VCV-io's `FinEnum.mPi_resample`).
* `noteEnc_multi_ind_cpa_le`: for TzEL note encryption, each one-time term is the one-note bound
  of `noteEnc_ind_cpa_le`, so
  `multiAdvantage ≤ Σ_{k<q} (KEM + 2·KDF-PRG)·2 + AEAD + 2·nonce`, i.e. `q ×` the one-note terms.
* `noteEnc_multi_ind_cpa_le_mul`: the uniform form, `≤ q * ε` when every step adversary's
  one-note bound is at most `ε`.

## Limitations

* The recipient list `σ` is fixed before the keys are drawn. An adversary that picks the
  recipient of each note adaptively is not covered; the standard way to cover it guesses the
  recipient and loses a factor `|U|`.
* The adversary chooses all plaintexts at once (as a function of the public keys), not
  adaptively after seeing earlier ciphertexts. VCV-io's adaptive one-recipient lift
  (`AsymmEncAlg.IND_CPA_Advantage_le_sum_oneTime_stepAdversary`) is not in the prebuilt
  dependency set, so it is not instantiated here.
* IND-CPA only (no decryption oracle).
-/

namespace Tzel.Spec.NoteEncMulti

open OracleSpec OracleComp ENNReal MeasureTheory

/-! ## Resampling one coordinate of a family of independent draws

`Fin.mOfFn_resample` and `FinEnum.mPi_resample` are VCV-io's (`OracleComp/EvalDist/PiSampling`,
same statements and proofs), copied here because that module is not part of the prebuilt
dependency set. -/

/-- Drawing a sequence of independent computations and then overwriting coordinate `k` with a fresh
draw of `g k` has the law of the sequence. -/
theorem fin_mOfFn_resample {α : Type} :
    ∀ {n : ℕ} (g : Fin n → ProbComp α) (k : Fin n),
      (do let v ← Fin.mOfFn n g; let x ← g k; pure (Function.update v k x)) =ᵈ Fin.mOfFn n g
  | 0, _, k => k.elim0
  | n + 1, g, k => by
      cases k using Fin.cases with
      | zero =>
          simp only [Fin.mOfFn, bind_assoc, pure_bind, Fin.update_cons_zero]
          refine (OracleComp.EvalDistEq.bind_const _ _).trans ?_
          exact OracleComp.EvalDistEq.bind_bind_swap _ _ _
      | succ k =>
          simp only [Fin.mOfFn, bind_assoc, pure_bind, ← Fin.cons_update]
          refine EvalDistEq.bind_right _ fun a => ?_
          have ih := EvalDistEq.map_congr (fun v : Fin n → α => (Fin.cons a v : Fin (n + 1) → α))
            (fin_mOfFn_resample (fun i => g i.succ) k)
          simpa only [map_eq_bind_pure_comp, bind_assoc, pure_bind, Function.comp_def] using ih

/-- Drawing a finite family of independent computations and then overwriting coordinate `a` with a
fresh draw of `f a` has the law of the family. -/
theorem finEnum_mPi_resample {α : Type} {ι : Type} [FinEnum ι] [DecidableEq ι]
    (f : ι → ProbComp α) (a : ι) :
    (do let T ← FinEnum.mPi f; let x ← f a; pure (Function.update T a x)) =ᵈ FinEnum.mPi f := by
  unfold FinEnum.mPi
  set e := FinEnum.equiv (α := ι)
  have hres := EvalDistEq.map_congr ⇑(e.symm.arrowCongr (Equiv.refl α))
    (fin_mOfFn_resample (fun k => f (e.symm k)) (e a))
  refine EvalDistEq.trans ?_ hres
  simp only [map_bind, bind_map_left, map_pure, Equiv.symm_apply_apply]
  refine EvalDistEq.bind_right (m := ProbComp) _ fun v => ?_
  refine EvalDistEq.bind_right (m := ProbComp) _ fun x => ?_
  have hupd : Function.update ((e.symm.arrowCongr (Equiv.refl α)) v) a x =
      (e.symm.arrowCongr (Equiv.refl α)) (Function.update v (e a) x) := by
    funext i
    simp only [Equiv.arrowCongr_apply, Equiv.refl_apply, Function.comp_apply, Equiv.symm_symm]
    by_cases h : i = a
    · subst h
      simp
    · rw [Function.update_of_ne h, Function.update_of_ne (fun h' => h (e.injective h'))]
      simp [Equiv.arrowCongr_apply]
  rw [hupd]

/-! ## Hybrid encryption of a list of notes -/

section Hybrid

variable {α M C : Type}

/-- Encrypt a list of notes `(recipient, left, right)`: the first `j` notes with their left
plaintext, the others with their right plaintext, one call of `enc` per note in list order. -/
def encHyb (enc : α → M → ProbComp C) : ℕ → List (α × M × M) → ProbComp (List C)
  | _, [] => pure []
  | j, (a, m₀, m₁) :: rest => do
      let c ← enc a (if 0 < j then m₀ else m₁)
      let cs ← encHyb enc (j - 1) rest
      pure (c :: cs)

/-- Once `j` covers the whole list, every note is encrypted with its left plaintext. -/
theorem encHyb_of_length_le (enc : α → M → ProbComp C) :
    ∀ (notes : List (α × M × M)) (j : ℕ), notes.length ≤ j →
      encHyb enc j notes = encHyb enc notes.length notes
  | [], _, _ => by simp [encHyb]
  | (a, m₀, m₁) :: rest, j, h => by
      simp only [List.length_cons] at h
      simp only [encHyb, List.length_cons, Nat.add_sub_cancel]
      rw [ite_eq_left (by omega), ite_eq_left (by omega),
        encHyb_of_length_le enc rest (j - 1) (by omega)]

/-- Hybrids `k + 1` (`bit = true`) and `k` (`bit = false`) differ only in note `k`: both encrypt
the prefix with left plaintexts and the suffix with right plaintexts. -/
theorem encHyb_split (enc : α → M → ProbComp C) (bit : Bool) :
    ∀ (k : ℕ) (notes : List (α × M × M)) (x : α × M × M), notes[k]? = some x →
      encHyb enc (if bit then k + 1 else k) notes = do
        let pre ← encHyb enc k (notes.take k)
        let c ← enc x.1 (if bit then x.2.1 else x.2.2)
        let suf ← encHyb enc 0 (notes.drop (k + 1))
        pure (pre ++ c :: suf)
  | 0, [], _, h => by simp at h
  | 0, (a, m₀, m₁) :: rest, x, h => by
      simp only [List.getElem?_cons_zero, Option.some.injEq] at h
      subst h
      cases bit <;> simp [encHyb]
  | k + 1, [], _, h => by simp at h
  | k + 1, (a, m₀, m₁) :: rest, x, h => by
      simp only [List.getElem?_cons_succ] at h
      have ih := encHyb_split enc bit k rest x h
      cases bit <;> simp only [Bool.false_eq_true, ite_true, ite_false] at ih ⊢ <;>
        simp [encHyb, List.take_succ_cons, ih, bind_assoc]

end Hybrid

/-! ## The multi-recipient game -/

section Multi

variable {M PK SK C U : Type} [FinEnum U] [DecidableEq U]

/-- An adversary against many notes to many recipients: it sees every user's public key and
chooses a pair of plaintexts per note, then guesses from the list of ciphertexts. -/
structure MultiAdversary (U PK M C : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the plaintext pairs of the notes, in the order of the recipient list. -/
  choose : (U → PK) → ProbComp (List (M × M) × State)
  /-- Guess from the ciphertexts. -/
  guess : State → List C → ProbComp Bool

/-- The keys of all users: an independent key pair per user. -/
def userKeys (encAlg : AsymmEncAlg ProbComp M PK SK C) : ProbComp (U → PK × SK) :=
  FinEnum.mPi fun _ : U => encAlg.keygen

/-- Hybrid `j` of the multi-recipient game: notes `< j` carry their left plaintext. Hybrid
`σ.length` is the left world, hybrid `0` the right world. -/
def multiHybrid (encAlg : AsymmEncAlg ProbComp M PK SK C) (σ : List U)
    (A : MultiAdversary U PK M C) (j : ℕ) : ProbComp Bool := do
  let T ← userKeys (U := U) encAlg
  let pks : U → PK := fun u => (T u).1
  let x ← A.choose pks
  let cs ← encHyb (fun u m => encAlg.encrypt (pks u) m) j (σ.zip x.1)
  A.guess x.2 cs

/-- The multi-recipient advantage: the distance between the left and right worlds. -/
noncomputable def multiAdvantage (encAlg : AsymmEncAlg ProbComp M PK SK C) (σ : List U)
    (A : MultiAdversary U PK M C) : ℝ≥0∞ :=
  𝒟[multiHybrid encAlg σ A σ.length].boolDist 𝒟[multiHybrid encAlg σ A 0]

/-- The public keys the step adversary hands out: its challenge key `pk` as user `σ[k]`, its own
keys `T` elsewhere. -/
def stepKeys (σ : List U) (k : ℕ) (pk : PK) (T : U → PK × SK) : U → PK :=
  fun u => if σ[k]? = some u then pk else (T u).1

/-- The one-time adversary for hybrid step `k`. -/
def stepAdversary [Inhabited M] (encAlg : AsymmEncAlg ProbComp M PK SK C)
    (A : MultiAdversary U PK M C) (σ : List U) (k : ℕ) :
    AsymmEncAlg.IND_CPA_OneTime_Adversary encAlg where
  State := List C × (U → PK) × A.State × Option (List (U × M × M))
  chooseMessages pk := do
    let T ← userKeys (U := U) encAlg
    let pks := stepKeys σ k pk T
    let x ← A.choose pks
    let notes := σ.zip x.1
    let pre ← encHyb (fun u m => encAlg.encrypt (pks u) m) k (notes.take k)
    match notes[k]? with
    | some y => pure (y.2.1, y.2.2, (pre, pks, x.2, some (notes.drop (k + 1))))
    | none => pure (default, default, (pre, pks, x.2, none))
  distinguish st c :=
    match st.2.2.2 with
    | some rest => do
        let suf ← encHyb (fun u m => encAlg.encrypt (st.2.1 u) m) 0 rest
        A.guess st.2.2.1 (st.1 ++ c :: suf)
    | none => A.guess st.2.2.1 st.1

/-- The game run on given public keys, from the adversary's choice on. -/
def runOn (encAlg : AsymmEncAlg ProbComp M PK SK C) (σ : List U)
    (A : MultiAdversary U PK M C) (j : ℕ) (pks : U → PK) : ProbComp Bool := do
  let x ← A.choose pks
  let cs ← encHyb (fun u m => encAlg.encrypt (pks u) m) j (σ.zip x.1)
  A.guess x.2 cs

omit [DecidableEq U] in
theorem multiHybrid_eq (encAlg : AsymmEncAlg ProbComp M PK SK C) (σ : List U)
    (A : MultiAdversary U PK M C) (j : ℕ) :
    multiHybrid encAlg σ A j =
      userKeys (U := U) encAlg >>= fun T => runOn encAlg σ A j (fun u => (T u).1) := rfl

/-- Embedding a fresh key pair as user `σ[k]` does not change the law of the users' keys. -/
theorem embed_keys (encAlg : AsymmEncAlg ProbComp M PK SK C) (σ : List U) (k : ℕ) {β : Type}
    (G : (U → PK) → ProbComp β) :
    (encAlg.keygen >>= fun kp => userKeys (U := U) encAlg >>= fun T => G (stepKeys σ k kp.1 T)) =ᵈ
      (userKeys (U := U) encAlg >>= fun T => G (fun u => (T u).1)) := by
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
      have hres := (finEnum_mPi_resample (fun _ : U => encAlg.keygen) i).bind_left
        (fun T => G (fun u => (T u).1))
      simp only [bind_assoc, pure_bind] at hres
      exact hres

/-- **Hybrid step.** The fixed-bit one-time experiment of the step adversary at `k` is hybrid
`k + 1` (`bit = true`) or hybrid `k` (`bit = false`) of the multi-recipient game. -/
theorem stepAdversary_experiment [Inhabited M] (encAlg : AsymmEncAlg ProbComp M PK SK C)
    (A : MultiAdversary U PK M C) (σ : List U) (k : ℕ) (bit : Bool) :
    AsymmEncAlg.IND_CPA_OneTime_Experiment (stepAdversary encAlg A σ k) bit =ᵈ
      multiHybrid encAlg σ A (if bit then k + 1 else k) := by
  rw [multiHybrid_eq]
  refine EvalDistEq.trans ?_ (embed_keys encAlg σ k _)
  simp only [AsymmEncAlg.IND_CPA_OneTime_Experiment, stepAdversary, bind_assoc]
  refine EvalDistEq.bind_right _ fun kp => EvalDistEq.bind_right _ fun T => ?_
  simp only [runOn]
  refine EvalDistEq.bind_right _ fun x => ?_
  cases hk : (σ.zip x.1)[k]? with
  | none =>
      have hlen : (σ.zip x.1).length ≤ k := List.getElem?_eq_none_iff.mp hk
      rw [List.take_of_length_le hlen, encHyb_of_length_le _ (σ.zip x.1) k hlen,
        encHyb_of_length_le _ (σ.zip x.1) (if bit then k + 1 else k)
          (by cases bit <;> simp only [Bool.false_eq_true, ite_true, ite_false] <;> omega)]
      simp only [pure_bind]
      exact EvalDistEq.bind_right _ fun pre => OracleComp.EvalDistEq.bind_const _ _
  | some y =>
      have hy : σ[k]? = some y.1 := by
        obtain ⟨a, b⟩ := y
        have := List.getElem?_zip_eq_some.mp hk
        simpa using this.1
      have hpk : stepKeys σ k kp.1 T y.1 = kp.1 := by simp [stepKeys, hy]
      rw [encHyb_split _ bit k _ y hk]
      simp only [bind_assoc, pure_bind, hpk]
      exact EvalDistEq.rfl

/-- **Many notes, many recipients.** The multi-recipient advantage is at most the sum, over the
`q = σ.length` notes, of the one-time IND-CPA advantages of the step adversaries. -/
theorem multi_le_sum_oneTime [Inhabited M] (encAlg : AsymmEncAlg ProbComp M PK SK C)
    (σ : List U) (A : MultiAdversary U PK M C) :
    multiAdvantage encAlg σ A ≤
      ∑ k ∈ Finset.range σ.length, AsymmEncAlg.IND_CPA_OneTime_Advantage encAlg
        ProbCompRuntime.probComp (stepAdversary encAlg A σ k) := by
  rw [multiAdvantage, Measure.boolDist_comm]
  refine (Measure.boolDist_le_sum_range (fun i => 𝒟[multiHybrid encAlg σ A i]) σ.length).trans_eq
    (Finset.sum_congr rfl fun k _ => ?_)
  rw [AsymmEncAlg.IND_CPA_OneTime_Advantage_eq_boolDist,
    (stepAdversary_experiment encAlg A σ k true).evalDist_eq,
    (stepAdversary_experiment encAlg A σ k false).evalDist_eq, Measure.boolDist_comm]
  simp

end Multi

/-! ## TzEL note encryption -/

section NoteEnc

open Tzel.Spec.NoteEnc

variable {SS PK SK CK Key Nonce Pt CT U : Type}

/-- The one-note bound of `noteEnc_ind_cpa_le` for a one-time adversary `A₁`: for each of the two
KEM reductions, KEM IND-CPA + 2 · KDF PRG advantage; plus AEAD one-time IND-CPA + 2 · the
derived-nonce advantage. -/
noncomputable def oneNoteBound [SampleableType SS] [SampleableType Key] [SampleableType Nonce]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Pt)
    (A₁ : AsymmEncAlg.IND_CPA_OneTime_Adversary (noteEnc kem kdf mnon aead aeadDec)) : ℝ≥0∞ :=
  let Aₗ := (tzKem kem kdf).composeWithDEM_toKEMLeftReduction (tzDem mnon aead aeadDec) A₁
  let Aᵣ := (tzKem kem kdf).composeWithDEM_toKEMRightReduction (tzDem mnon aead aeadDec) A₁
  let A_dem := (tzKem kem kdf).composeWithDEM_toDEMReduction (tzDem mnon aead aeadDec) A₁
  (kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemReduction kem kdf Aₗ) +
      2 * PRGScheme.prgAdvantage ⟨kdf⟩ (kdfReduction kem kdf Aₗ)) +
    (kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemReduction kem kdf Aᵣ) +
      2 * PRGScheme.prgAdvantage ⟨kdf⟩ (kdfReduction kem kdf Aᵣ)) +
    (aeadAdvantage (Key := Key) aead (aeadReduction mnon aead aeadDec A_dem) +
      2 * nonceAdvantage mnon aead (nonceReduction mnon aead aeadDec A_dem))

/-- **TzEL note encryption, many notes to many recipients.** For `q = σ.length` notes to the
recipients `σ` (repeats allowed), the advantage is at most the sum over the notes of the one-note
bound of `noteEnc_ind_cpa_le`, each for the named step adversary: `q ×` (KEM IND-CPA, KDF PRG,
AEAD one-time IND-CPA and derived-nonce terms). -/
theorem noteEnc_multi_ind_cpa_le [SampleableType SS] [Countable SS] [SampleableType Key]
    [Countable Key] [SampleableType Nonce] [Inhabited Pt] [FinEnum U] [DecidableEq U]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Pt) (σ : List U)
    (A : MultiAdversary U PK Pt (CK × (Nonce × CT))) :
    multiAdvantage (noteEnc kem kdf mnon aead aeadDec) σ A ≤
      ∑ k ∈ Finset.range σ.length, oneNoteBound kem kdf mnon aead aeadDec
        (stepAdversary (noteEnc kem kdf mnon aead aeadDec) A σ k) :=
  (multi_le_sum_oneTime _ σ A).trans <|
    Finset.sum_le_sum fun _ _ => noteEnc_ind_cpa_le kem kdf mnon aead aeadDec _

/-- **Uniform form.** If every step adversary's one-note bound is at most `ε`, the advantage
against `q` notes is at most `q * ε`. -/
theorem noteEnc_multi_ind_cpa_le_mul [SampleableType SS] [Countable SS] [SampleableType Key]
    [Countable Key] [SampleableType Nonce] [Inhabited Pt] [FinEnum U] [DecidableEq U]
    (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Pt) (σ : List U)
    (A : MultiAdversary U PK Pt (CK × (Nonce × CT))) (ε : ℝ≥0∞)
    (hε : ∀ k < σ.length, oneNoteBound kem kdf mnon aead aeadDec
      (stepAdversary (noteEnc kem kdf mnon aead aeadDec) A σ k) ≤ ε) :
    multiAdvantage (noteEnc kem kdf mnon aead aeadDec) σ A ≤ σ.length * ε :=
  (noteEnc_multi_ind_cpa_le kem kdf mnon aead aeadDec σ A).trans <|
    (Finset.sum_le_card_nsmul _ _ ε fun k hk => hε k (Finset.mem_range.mp hk)).trans_eq
      (by simp [nsmul_eq_mul])

end NoteEnc

end Tzel.Spec.NoteEncMulti
