import VCVio.Schemes.KEMDEM
import VCVio.CryptoFoundations.PRG
import VCVio.CryptoFoundations.PRF

/-!
# Spec.NoteEnc — confidentiality of the note ciphertext (ROADMAP E1)

TzEL encrypts a note's plaintext `pt = v || rseed || memo` to the recipient
(spec.md §"Detection", §"On-Chain Note Data"; `core/src/lib.rs`
`encrypt_note_deterministic`, `derive_note_aead_nonce`):

```
(ss_v, ct_v)   = FrodoKEM.Encaps(ek_v)
key            = H(ss_v)
nonce          = H_mnon(key || pt)[0..12)
encrypted_data = ChaCha20-Poly1305(key, nonce, pt)
ciphertext     = (ct_v, nonce, encrypted_data)
```

## The model

Every primitive is abstract.

* `kem : KEMScheme ProbComp SS PK SK CK`, standing for FrodoKEM-976. The
  ephemeral that the code passes to `encapsulate_deterministic` is modelled as
  the KEM's own fresh randomness.
* `kdf : SS → Key`, standing for `H` (BLAKE2s) on the shared secret.
* `mnon : Key → Pt → Nonce`, standing for `H_mnon(key || pt)[0..12)`
  (BLAKE2s, personalization `mnonSP__`).
* `aead : Key → Nonce → Pt → CT`, standing for ChaCha20-Poly1305 encryption,
  deterministic given key and nonce. `aeadDec` is decryption; rejection is not
  modelled, since only IND-CPA is studied.

`tzKem kem kdf` is the KEM `(c, ss) ↦ (c, kdf ss)`, `tzDem mnon aead` is the
DEM `k, pt ↦ (mnon k pt, aead k (mnon k pt) pt)`, and `noteEnc` is their
composition by VCV-io's `KEMScheme.composeWithDEM`. A ciphertext is
`(ct_v, (nonce, encrypted_data))`, exactly the on-chain fields.

## What is proved

All advantages are VCV-io advantages of *named* reductions, under the
canonical `ProbComp` runtime.

1. **Composition** (`noteEnc_le_kem_dem`, VCV-io's
   `ind_cpa_one_time_bias_advantage_compose_with_dem_le`): one-time IND-CPA of
   `noteEnc` ≤ two IND-CPA advantages of `tzKem` + the one-time IND-CPA advantage
   of `tzDem`.
2. **KDF step** (`tzKem_ind_cpa_le`): IND-CPA of `tzKem` ≤ IND-CPA of `kem` +
   2 · the PRG advantage of `kdf` (`kdf` of a uniform `ss` against a uniform key,
   VCV-io's `PRGScheme.prgAdvantage`).
3. **DEM step** (`tzDem_ind_cpa_le`): one-time IND-CPA of `tzDem` ≤ the one-time
   IND-CPA advantage of the AEAD with an adversary-chosen nonce (`aeadAdvantage`)
   + 2 · the derived-nonce advantage (`nonceAdvantage`).
4. **End to end** (`noteEnc_ind_cpa_le`): steps 1–3 combined.

## The derived nonce and the shared key

`nonceAdvantage` measures whether `(mnon k pt, aead k (mnon k pt) pt)` can be
told apart from `(n, aead k n pt)` with `n` uniform, for a uniform key `k` and a
plaintext chosen by the distinguisher. It is a *joint* assumption on BLAKE2s and
ChaCha20-Poly1305, because TzEL uses the **same** `key` for the AEAD and for the
nonce hash. It is not implied by "`mnon` is a PRF" plus "the AEAD is one-time
IND-CPA": a PRF reduction cannot simulate `aead k` without `k`. There are
counterexamples. Take `Pt = Nonce = Bool` and the key `k = (k₁, h)` with
`k₁ : Bool` and `h : Bool → Bool`. Let `mnon k pt = h pt ⊕ k₁`, a perfect PRF,
and let `aead k n pt = (pt ⊕ k₁, h false)`, which is perfectly one-time hiding.
The DEM adversary submits `false` and `true`, computes `k₁ = nonce ⊕ h false`,
and decrypts. It guesses correctly with probability 3/4, a bias of 1/2. So
the gap in the argument is real, but no attack on the real primitives follows
from it. The assumption holds when `H_mnon` is modelled as a random oracle and
ChaCha20-Poly1305 keys cannot be recovered. That random-oracle argument is not
formalized here.

**With domain-separated keys** the gap disappears. If the KDF derives two keys,
`kdf ss = (H_nonce ss, H_aead ss)`, with `mnon` reading only the first and the
AEAD only the second, then `nonceAdvantage` *equals* the plain PRF advantage of
the nonce function (`nonceAdvantage_split`, VCV-io's `PRFScheme.prfAdvantage`).
The whole note encryption then reduces to standard assumptions only: KEM
IND-CPA, `kdf` a PRG, AEAD one-time IND-CPA, and the nonce hash a PRF
(`noteEnc_split_ind_cpa_le`).

## Trusted, not proved

FrodoKEM (IND-CPA here; it is IND-CCA2), ChaCha20-Poly1305 (one-time IND-CPA
with any nonce), and BLAKE2s as a PRG (`H`) and a PRF (`H_mnon`), or for the
shared-key design the joint `nonceAdvantage` assumption.

## Limitations

* IND-CPA only, not IND-CCA. Decryption oracles, and the use of the Poly1305
  tag, are out of scope.
* One note at a time. Many notes to the same or different recipients follow by
  a standard hybrid over notes, which is not done.
* Not covered: the detection ciphertext `ct_d` and `tag` (ROADMAP E4), the
  sender-recovery `outgoing_ct` (E2), and the commitment `cm`, which is a
  deterministic function of `v` and `rseed` (its hiding is E5). This file is
  about the ciphertext `(ct_v, nonce, encrypted_data)` alone.
* Plaintexts are fixed length (the memo is padded to 1024 bytes), so the
  AEAD's two challenge plaintexts may be any two elements of `Pt`.
* The key, shared-secret and nonce types are assumed countable (they are byte
  strings) and uniformly sampleable.
-/

namespace Tzel.Spec.NoteEnc

open OracleSpec OracleComp ENNReal MeasureTheory

variable {SS PK SK CK Key Nonce Pt CT : Type}

/-- TzEL's view-key KEM: the KEM `kem` (FrodoKEM) with the shared secret hashed by `kdf`
(`key = H(ss_v)`). -/
def tzKem (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) :
    KEMScheme ProbComp Key PK SK CK where
  keygen := kem.keygen
  encaps pk := do
    let (c, ss) ← kem.encaps pk
    pure (c, kdf ss)
  decaps sk c := do
    let ss? ← kem.decaps sk c
    pure (ss?.map kdf)

/-- TzEL's DEM: the nonce is derived from the key and the plaintext, `mnon k pt`, and published
next to the AEAD ciphertext. -/
def tzDem (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Pt) : DEMScheme ProbComp Key Pt (Nonce × CT) where
  encrypt k pt := pure (mnon k pt, aead k (mnon k pt) pt)
  decrypt k c := pure (aeadDec k c.1 c.2)

/-- TzEL note encryption: `tzKem` composed with `tzDem` (VCV-io's `composeWithDEM`). A ciphertext
is `(ct_v, (nonce, encrypted_data))`. -/
def noteEnc (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Pt) : AsymmEncAlg ProbComp Pt PK SK (CK × (Nonce × CT)) :=
  (tzKem kem kdf).composeWithDEM (tzDem mnon aead aeadDec)

/-- **Composition step.** One-time IND-CPA of TzEL note encryption is at most two IND-CPA
advantages of `tzKem` and one one-time IND-CPA advantage of `tzDem`, for VCV-io's canonical
reductions. -/
theorem noteEnc_le_kem_dem [SampleableType Key] (kem : KEMScheme ProbComp SS PK SK CK)
    (kdf : SS → Key) (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Pt)
    (A : AsymmEncAlg.IND_CPA_OneTime_Adversary (noteEnc kem kdf mnon aead aeadDec)) :
    AsymmEncAlg.IND_CPA_OneTime_Advantage (noteEnc kem kdf mnon aead aeadDec)
        ProbCompRuntime.probComp A ≤
      (tzKem kem kdf).IND_CPA_Advantage ProbCompRuntime.probComp
          ((tzKem kem kdf).composeWithDEM_toKEMLeftReduction (tzDem mnon aead aeadDec) A) +
      (tzKem kem kdf).IND_CPA_Advantage ProbCompRuntime.probComp
          ((tzKem kem kdf).composeWithDEM_toKEMRightReduction (tzDem mnon aead aeadDec) A) +
      (tzDem mnon aead aeadDec).IND_CPA_OneTime_Advantage ProbCompRuntime.probComp
          ((tzKem kem kdf).composeWithDEM_toDEMReduction (tzDem mnon aead aeadDec) A) :=
  KEMScheme.ind_cpa_one_time_bias_advantage_compose_with_dem_le _ _ _ A
    (fun a => evalDist_pure a)
    (fun mx f hf => evalDist_bind mx f hf)
    (fun _ => rfl)
    (fun mx => by
      rw [ProbCompRuntime.probComp_evalDist, Measure.apply_true_add_apply_false_eq_one])

/-! ## Generic lemmas -/

/-- A draw from a countable type commutes with any computation that does not read it. -/
theorem evalDist_bind_comm_countable {β X γ : Type} [Countable X] [MeasurableSpace γ]
    (mx : ProbComp β) (my : ProbComp X) (f : β → X → ProbComp γ) :
    𝒟[mx >>= fun x => my >>= fun r => f x r] = 𝒟[my >>= fun r => mx >>= fun x => f x r] := by
  let _ : MeasurableSpace β := ⊤
  let _ : MeasurableSpace X := ⊤
  have : DiscreteMeasurableSpace X := ⟨fun _ => trivial⟩
  exact evalDist_bind_bind_swap mx my f
    (measurable_from_prod_countable_left fun _ => measurable_from_top)

/-! ## KDF step -/

section KDF

/-- First part of the KDF reduction: everything up to the challenge key. -/
def kdfPrefix (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (A : (tzKem kem kdf).IND_CPA_Adversary) : ProbComp (A.State × Bool × CK × SS) := do
  let (pk, _) ← kem.keygen
  let st ← A.preChallenge pk
  let b ← $ᵗ Bool
  let (c, ss) ← kem.encaps pk
  pure (st, b, c, ss)

/-- The PRG distinguisher against `kdf`: run the KEM game of `A` with challenge key
`kdf ss` (real branch) or the PRG challenge `r` (random branch). -/
def kdfReduction (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (A : (tzKem kem kdf).IND_CPA_Adversary) : PRGScheme.PRGAdversary Key := fun r =>
  kdfPrefix kem kdf A >>= fun x => do
    let b' ← A.postChallenge x.1 x.2.2.1 (if x.2.1 then kdf x.2.2.2 else r)
    pure (x.2.1 == b')

/-- The KEM distinguisher: run `A`, hashing the challenge shared secret with `kdf`. -/
def kemReduction (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key)
    (A : (tzKem kem kdf).IND_CPA_Adversary) : kem.IND_CPA_Adversary where
  State := A.State
  preChallenge := A.preChallenge
  postChallenge st c ss := A.postChallenge st c (kdf ss)

/-- The IND-CPA game of `tzKem` is the PRG ideal experiment of `kdfReduction`. -/
theorem tzKem_game_eq_ideal [SampleableType Key] [Countable Key] (kem : KEMScheme ProbComp SS PK SK CK)
    (kdf : SS → Key) (A : (tzKem kem kdf).IND_CPA_Adversary) :
    𝒟[(tzKem kem kdf).IND_CPA_Game ProbCompRuntime.probComp A] =
      𝒟[PRGScheme.prgIdealExperiment (kdfReduction kem kdf A)] := by
  rw [PRGScheme.prgIdealExperiment]
  simp only [kdfReduction]
  rw [← evalDist_bind_comm_countable]
  congr 1
  simp [KEMScheme.IND_CPA_Game, tzKem, kdfPrefix, bind_assoc]

/-- The IND-CPA game of `kem` against `kemReduction` is the PRG real experiment of
`kdfReduction`. -/
theorem kem_game_eq_real [SampleableType SS] [Countable SS] (kem : KEMScheme ProbComp SS PK SK CK)
    (kdf : SS → Key) (A : (tzKem kem kdf).IND_CPA_Adversary) :
    𝒟[kem.IND_CPA_Game ProbCompRuntime.probComp (kemReduction kem kdf A)] =
      𝒟[PRGScheme.prgRealExperiment ⟨kdf⟩ (kdfReduction kem kdf A)] := by
  rw [PRGScheme.prgRealExperiment]
  simp only [kdfReduction]
  rw [← evalDist_bind_comm_countable]
  congr 1
  simp [KEMScheme.IND_CPA_Game, kemReduction, kdfPrefix, bind_assoc, apply_ite kdf]

/-- **KDF step.** IND-CPA of the KEM with the KDF is at most IND-CPA of the KEM plus twice the PRG
advantage of the KDF. -/
theorem tzKem_ind_cpa_le [SampleableType SS] [Countable SS] [SampleableType Key]
    [Countable Key] (kem : KEMScheme ProbComp SS PK SK CK)
    (kdf : SS → Key) (A : (tzKem kem kdf).IND_CPA_Adversary) :
    (tzKem kem kdf).IND_CPA_Advantage ProbCompRuntime.probComp A ≤
      kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemReduction kem kdf A) +
        2 * PRGScheme.prgAdvantage ⟨kdf⟩ (kdfReduction kem kdf A) := by
  rw [KEMScheme.IND_CPA_Advantage, KEMScheme.IND_CPA_Advantage, PRGScheme.prgAdvantage,
    ProbCompRuntime.probComp_evalDist, ProbCompRuntime.probComp_evalDist,
    Measure.boolDist_comm, ← tzKem_game_eq_ideal, ← kem_game_eq_real]
  exact Measure.boolBias_le_add_two_mul_boolDist _ _

end KDF

/-! ## DEM step -/

section DEM

/-- One-time IND-CPA adversary against nonce-based encryption: it chooses the nonce and two
plaintexts, then guesses which plaintext was encrypted. -/
structure AeadAdversary (Nonce Pt CT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the nonce and the two challenge plaintexts. -/
  choose : ProbComp (Nonce × Pt × Pt × State)
  /-- Guess which plaintext the challenge ciphertext encrypts. -/
  guess : State → CT → ProbComp Bool

/-- One-time IND-CPA game of nonce-based encryption `aead` under a uniform key, with an
adversary-chosen nonce. -/
def aeadGame [SampleableType Key] (aead : Key → Nonce → Pt → CT) (B : AeadAdversary Nonce Pt CT) :
    ProbComp Bool := do
  let b ← $ᵗ Bool
  let k ← $ᵗ Key
  let (n, m₀, m₁, st) ← B.choose
  let b' ← B.guess st (aead k n (if b then m₁ else m₀))
  pure (b == b')

/-- One-time IND-CPA advantage of `aead`: the Boolean bias of `aeadGame`. -/
noncomputable def aeadAdvantage [SampleableType Key] (aead : Key → Nonce → Pt → CT)
    (B : AeadAdversary Nonce Pt CT) : ℝ≥0∞ :=
  𝒟[aeadGame (Key := Key) aead B].boolBias

/-- Distinguisher for the derived nonce: it chooses a plaintext and receives a nonce and the
encryption of the plaintext under that nonce. -/
structure NonceAdversary (Nonce Pt CT : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the plaintext. -/
  choose : ProbComp (Pt × State)
  /-- Given the nonce and the AEAD ciphertext, guess whether the nonce is derived. -/
  guess : State → Nonce → CT → ProbComp Bool

/-- Real world: the nonce is derived, `mnon k pt`. -/
def nonceReal [SampleableType Key] (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (D : NonceAdversary Nonce Pt CT) : ProbComp Bool := do
  let k ← $ᵗ Key
  let (pt, st) ← D.choose
  D.guess st (mnon k pt) (aead k (mnon k pt) pt)

/-- Ideal world: the nonce is uniform and independent of the key. -/
def nonceIdeal [SampleableType Key] [SampleableType Nonce] (aead : Key → Nonce → Pt → CT)
    (D : NonceAdversary Nonce Pt CT) : ProbComp Bool := do
  let k ← $ᵗ Key
  let (pt, st) ← D.choose
  let n ← $ᵗ Nonce
  D.guess st n (aead k n pt)

/-- Advantage against the derived nonce: how well `D` tells the derived nonce `mnon k pt`
(published together with `aead k (mnon k pt) pt`) from a uniform nonce. With a key shared by
`mnon` and `aead` this is a joint assumption on the two primitives; see the module docstring. -/
noncomputable def nonceAdvantage [SampleableType Key] [SampleableType Nonce]
    (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (D : NonceAdversary Nonce Pt CT) : ℝ≥0∞ :=
  𝒟[nonceReal mnon aead D].boolDist 𝒟[nonceIdeal (Key := Key) aead D]

variable [SampleableType Nonce]

/-- The derived-nonce distinguisher built from a DEM adversary. -/
def nonceReduction (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Pt)
    (A : (tzDem mnon aead aeadDec).IND_CPA_OneTime_Adversary) : NonceAdversary Nonce Pt CT where
  State := Bool × A.State
  choose := do
    let b ← $ᵗ Bool
    let (m₀, m₁, st) ← A.chooseMessages
    pure (if b then m₁ else m₀, (b, st))
  guess st n c := do
    let b' ← A.distinguish st.2 (n, c)
    pure (st.1 == b')

/-- The AEAD adversary built from a DEM adversary: it picks a uniform nonce. -/
def aeadReduction (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Pt)
    (A : (tzDem mnon aead aeadDec).IND_CPA_OneTime_Adversary) : AeadAdversary Nonce Pt CT where
  State := Nonce × A.State
  choose := do
    let (m₀, m₁, st) ← A.chooseMessages
    let n ← $ᵗ Nonce
    pure (n, m₀, m₁, (n, st))
  guess st c := A.distinguish st.2 (st.1, c)

omit [SampleableType Nonce] in
/-- The one-time IND-CPA game of `tzDem` is the real derived-nonce experiment of
`nonceReduction`. -/
theorem dem_game_eq_real [SampleableType Key] [Countable Key] (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Pt)
    (A : (tzDem mnon aead aeadDec).IND_CPA_OneTime_Adversary) :
    𝒟[(tzDem mnon aead aeadDec).IND_CPA_OneTime_Game ProbCompRuntime.probComp A] =
      𝒟[nonceReal mnon aead (nonceReduction mnon aead aeadDec A)] := by
  simp only [DEMScheme.IND_CPA_OneTime_Game, ProbCompRuntime.probComp_liftProbComp]
  rw [evalDist_bind_comm_countable]
  congr 1
  simp [nonceReal, nonceReduction, tzDem, bind_assoc]

/-- The AEAD game of `aeadReduction` is the ideal derived-nonce experiment of `nonceReduction`. -/
theorem aead_game_eq_ideal [SampleableType Key] [Countable Key] (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Pt)
    (A : (tzDem mnon aead aeadDec).IND_CPA_OneTime_Adversary) :
    𝒟[aeadGame (Key := Key) aead (aeadReduction mnon aead aeadDec A)] =
      𝒟[nonceIdeal (Key := Key) aead (nonceReduction mnon aead aeadDec A)] := by
  simp only [aeadGame]
  rw [evalDist_bind_comm_countable]
  congr 1
  simp [nonceIdeal, nonceReduction, aeadReduction, bind_assoc]

/-- **DEM step.** One-time IND-CPA of the derived-nonce DEM is at most the AEAD's one-time IND-CPA
advantage plus twice the derived-nonce advantage. -/
theorem tzDem_ind_cpa_le [SampleableType Key] [Countable Key] (mnon : Key → Pt → Nonce)
    (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Pt)
    (A : (tzDem mnon aead aeadDec).IND_CPA_OneTime_Adversary) :
    (tzDem mnon aead aeadDec).IND_CPA_OneTime_Advantage ProbCompRuntime.probComp A ≤
      aeadAdvantage (Key := Key) aead (aeadReduction mnon aead aeadDec A) +
        2 * nonceAdvantage mnon aead (nonceReduction mnon aead aeadDec A) := by
  rw [DEMScheme.IND_CPA_OneTime_Advantage, ProbCompRuntime.probComp_evalDist, aeadAdvantage,
    nonceAdvantage, dem_game_eq_real, aead_game_eq_ideal]
  exact Measure.boolBias_le_add_two_mul_boolDist _ _

/-! ### Split keys: the nonce assumption from a plain PRF -/

section Split

variable {K₁ K₂ : Type} [SampleableType K₁] [SampleableType K₂] [DecidableEq Pt]

/-- The nonce function as a PRF keyed by `K₁`. -/
def prfOf (f : K₁ → Pt → Nonce) : PRFScheme K₁ Pt Nonce := ⟨$ᵗ K₁, f⟩

/-- PRF distinguisher from a derived-nonce distinguisher, when the AEAD key `k₂` is independent
of the nonce key: sample `k₂`, ask the function oracle for the nonce. -/
def splitPrfReduction (g : K₂ → Nonce → Pt → CT) (D : NonceAdversary Nonce Pt CT) :
    OracleComp (PRFScheme.PRFOracleSpec Pt Nonce) Bool := do
  let k₂ ← liftComp ($ᵗ K₂) (PRFScheme.PRFOracleSpec Pt Nonce)
  let x ← liftComp D.choose (PRFScheme.PRFOracleSpec Pt Nonce)
  let n ← PRFScheme.functionQuery (R := Nonce) x.1
  liftComp (D.guess x.2 n (g k₂ n x.1)) (PRFScheme.PRFOracleSpec Pt Nonce)

omit [SampleableType Nonce] [SampleableType K₁] [DecidableEq Pt] in
/-- The real PRF handler runs a lifted `ProbComp` unchanged. -/
theorem simulateQ_prfReal_liftM {β : Type} (prf : PRFScheme K₁ Pt Nonce) (k : K₁)
    (ob : ProbComp β) :
    simulateQ (prf.prfRealQueryImpl k) (liftM ob : OracleComp (PRFScheme.PRFOracleSpec Pt Nonce) β)
      = ob := by
  simpa using prf.simulateQ_prfRealQueryImpl_liftComp k ob

/-- The ideal PRF handler runs a lifted `ProbComp` without touching the cache. -/
theorem simulateQ_prfIdeal_liftM {β : Type} (ob : ProbComp β) :
    simulateQ (PRFScheme.prfIdealQueryImpl (D := Pt) (R := Nonce))
        (liftM ob : OracleComp (PRFScheme.PRFOracleSpec Pt Nonce) β) =
      (liftM ob : StateT ((Pt →ₒ Nonce).QueryCache) ProbComp β) := by
  simpa using PRFScheme.simulateQ_prfIdealQueryImpl_liftComp (D := Pt) (R := Nonce) ob

omit [SampleableType Nonce] [DecidableEq Pt] in
/-- With split keys, the real derived-nonce experiment is the real PRF experiment. -/
theorem nonceReal_split (f : K₁ → Pt → Nonce) (g : K₂ → Nonce → Pt → CT)
    (D : NonceAdversary Nonce Pt CT) :
    nonceReal (Key := K₁ × K₂) (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) D =
      (prfOf f).prfRealExperiment (splitPrfReduction g D) := by
  simp [nonceReal, PRFScheme.prfRealExperiment, prfOf, splitPrfReduction,
    SampleableType.uniformSample_prod_eq_bind, simulateQ_prfReal_liftM]

/-- With split keys, the ideal derived-nonce experiment is the ideal PRF experiment. -/
theorem nonceIdeal_split (g : K₂ → Nonce → Pt → CT) (D : NonceAdversary Nonce Pt CT) :
    𝒟[nonceIdeal (Key := K₁ × K₂) (fun k n pt => g k.2 n pt) D] =
      𝒟[PRFScheme.prfIdealExperiment (splitPrfReduction g D)] := by
  simp [nonceIdeal, PRFScheme.prfIdealExperiment, splitPrfReduction,
    SampleableType.uniformSample_prod_eq_bind, simulateQ_prfIdeal_liftM]

/-- With independent keys for the nonce function and the AEAD, the derived-nonce advantage is
exactly a plain PRF advantage of the nonce function. -/
theorem nonceAdvantage_split (f : K₁ → Pt → Nonce) (g : K₂ → Nonce → Pt → CT)
    (D : NonceAdversary Nonce Pt CT) :
    nonceAdvantage (Key := K₁ × K₂) (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) D =
      (prfOf f).prfAdvantage (splitPrfReduction g D) := by
  rw [nonceAdvantage, PRFScheme.prfAdvantage, nonceReal_split, nonceIdeal_split]

omit [SampleableType Nonce] [DecidableEq Pt] in
/-- An AEAD that reads only the second key component has the advantage of the AEAD keyed by that
component. -/
theorem aeadAdvantage_snd (g : K₂ → Nonce → Pt → CT) (B : AeadAdversary Nonce Pt CT) :
    aeadAdvantage (Key := K₁ × K₂) (fun k n pt => g k.2 n pt) B = aeadAdvantage (Key := K₂) g B := by
  rw [aeadAdvantage, aeadAdvantage]
  congr 1
  simp only [aeadGame, SampleableType.uniformSample_prod_eq_bind K₁ K₂, bind_assoc, pure_bind]
  exact evalDist_bind_congr _ _ _ fun _ => OracleComp.evalDist_bind_const _ _

/-- The derived-nonce DEM with independent keys for the nonce function and the AEAD: its
one-time IND-CPA advantage is at most the AEAD advantage plus twice a plain PRF advantage of the
nonce function. -/
theorem tzDem_split_ind_cpa_le [Countable K₁] [Countable K₂] (f : K₁ → Pt → Nonce)
    (g : K₂ → Nonce → Pt → CT) (aeadDec : K₁ × K₂ → Nonce → CT → Pt)
    (A : (tzDem (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec).IND_CPA_OneTime_Adversary) :
    (tzDem (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec).IND_CPA_OneTime_Advantage
        ProbCompRuntime.probComp A ≤
      aeadAdvantage (Key := K₂) g
          (aeadReduction (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec A) +
        2 * (prfOf f).prfAdvantage (splitPrfReduction g
          (nonceReduction (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec A)) := by
  rw [← nonceAdvantage_split, ← aeadAdvantage_snd (K₁ := K₁)]
  exact tzDem_ind_cpa_le _ _ _ A

end Split

end DEM

/-! ## End to end -/

/-- **TzEL note encryption, end to end.** One-time IND-CPA advantage ≤ for each of the two KEM
reductions, KEM IND-CPA + 2 · PRG advantage of the KDF; plus the AEAD one-time IND-CPA advantage
+ 2 · the derived-nonce advantage. -/
theorem noteEnc_ind_cpa_le [SampleableType SS] [Countable SS] [SampleableType Key]
    [Countable Key] [SampleableType Nonce] (kem : KEMScheme ProbComp SS PK SK CK)
    (kdf : SS → Key) (mnon : Key → Pt → Nonce) (aead : Key → Nonce → Pt → CT)
    (aeadDec : Key → Nonce → CT → Pt)
    (A : AsymmEncAlg.IND_CPA_OneTime_Adversary (noteEnc kem kdf mnon aead aeadDec)) :
    let Aₗ := (tzKem kem kdf).composeWithDEM_toKEMLeftReduction (tzDem mnon aead aeadDec) A
    let Aᵣ := (tzKem kem kdf).composeWithDEM_toKEMRightReduction (tzDem mnon aead aeadDec) A
    let A_dem := (tzKem kem kdf).composeWithDEM_toDEMReduction (tzDem mnon aead aeadDec) A
    AsymmEncAlg.IND_CPA_OneTime_Advantage (noteEnc kem kdf mnon aead aeadDec)
        ProbCompRuntime.probComp A ≤
      (kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemReduction kem kdf Aₗ) +
        2 * PRGScheme.prgAdvantage ⟨kdf⟩ (kdfReduction kem kdf Aₗ)) +
      (kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemReduction kem kdf Aᵣ) +
        2 * PRGScheme.prgAdvantage ⟨kdf⟩ (kdfReduction kem kdf Aᵣ)) +
      (aeadAdvantage (Key := Key) aead (aeadReduction mnon aead aeadDec A_dem) +
        2 * nonceAdvantage mnon aead (nonceReduction mnon aead aeadDec A_dem)) :=
  (noteEnc_le_kem_dem kem kdf mnon aead aeadDec A).trans <|
    add_le_add (add_le_add (tzKem_ind_cpa_le kem kdf _) (tzKem_ind_cpa_le kem kdf _))
      (tzDem_ind_cpa_le mnon aead aeadDec _)

/-- **Variant with domain-separated keys.**  If the KDF derives two independent keys, one for
the nonce function `f` and one for the AEAD `g` (`kdf ss = (H_nonce ss, H_aead ss)`), the bound
needs only standard assumptions: KEM IND-CPA, `kdf` a PRG onto key pairs, AEAD one-time IND-CPA
and `f` a PRF. -/
theorem noteEnc_split_ind_cpa_le {K₁ K₂ : Type} [SampleableType SS] [Countable SS]
    [SampleableType K₁] [Countable K₁] [SampleableType K₂] [Countable K₂]
    [SampleableType Nonce] [DecidableEq Pt] (kem : KEMScheme ProbComp SS PK SK CK)
    (kdf : SS → K₁ × K₂) (f : K₁ → Pt → Nonce) (g : K₂ → Nonce → Pt → CT)
    (aeadDec : K₁ × K₂ → Nonce → CT → Pt)
    (A : AsymmEncAlg.IND_CPA_OneTime_Adversary
      (noteEnc kem kdf (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec)) :
    let Aₗ := (tzKem kem kdf).composeWithDEM_toKEMLeftReduction
      (tzDem (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec) A
    let Aᵣ := (tzKem kem kdf).composeWithDEM_toKEMRightReduction
      (tzDem (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec) A
    let A_dem := (tzKem kem kdf).composeWithDEM_toDEMReduction
      (tzDem (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec) A
    AsymmEncAlg.IND_CPA_OneTime_Advantage
        (noteEnc kem kdf (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec)
        ProbCompRuntime.probComp A ≤
      (kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemReduction kem kdf Aₗ) +
        2 * PRGScheme.prgAdvantage ⟨kdf⟩ (kdfReduction kem kdf Aₗ)) +
      (kem.IND_CPA_Advantage ProbCompRuntime.probComp (kemReduction kem kdf Aᵣ) +
        2 * PRGScheme.prgAdvantage ⟨kdf⟩ (kdfReduction kem kdf Aᵣ)) +
      (aeadAdvantage (Key := K₂) g
          (aeadReduction (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec A_dem) +
        2 * (prfOf f).prfAdvantage (splitPrfReduction g
          (nonceReduction (fun k pt => f k.1 pt) (fun k n pt => g k.2 n pt) aeadDec A_dem))) :=
  (noteEnc_le_kem_dem kem kdf _ _ aeadDec A).trans <|
    add_le_add (add_le_add (tzKem_ind_cpa_le kem kdf _) (tzKem_ind_cpa_le kem kdf _))
      (tzDem_split_ind_cpa_le f g aeadDec _)

end Tzel.Spec.NoteEnc
