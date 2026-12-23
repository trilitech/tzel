import Tzel.Spec.Hashes
import Tzel.Spec.NoteEnc
import VCVio.EvalDist.ProbabilityBounds
import VCVio.OracleComp.Constructions.SampleableType.Measure

/-!
# Spec.KeyHierarchy — capability separation (ROADMAP E3)

Source: `specs/spec.md` §"Key Hierarchy", §"Capability Levels"; the code is `core/src/lib.rs`
`derive_account`, `derive_address`, `derive_ask`, `derive_view_root`, `derive_detect_root`,
`derive_kem_view_seed_from_root`, `derive_kem_detect_seed_from_root`, `derive_nk_spend`,
`derive_nk_tag`.

```
master_sk ── spend_seed = H(TAG_SPEND, msk) ── nk       = H(TAG_NK,  spend_seed)
          │                                 └─ ask_base = H(TAG_ASK, spend_seed) ── ask_j = H(ask_base, j)
          ├─ incoming_seed = H(TAG_INCOMING, msk) ── dsk = H(TAG_DSK, inc) ── d_j = H(dsk, j)
          │                                       └─ view_root = H(TAG_VIEW, inc)
          │                                            ├─ H(TAG_FRODO_V, view_root) ── per-address (ek_v_j, dk_v_j)
          │                                            └─ detect_root = H(TAG_DETECT, view_root)
          │                                                 └─ H(TAG_FRODO_D, detect_root) ── per-address (ek_d_j, dk_d_j)
          └─ outgoing_seed = H(TAG_OUTGOING, msk)
nk_spend_j = H_nksp(nk, d_j),  nk_tag_j = H_nktg(nk_spend_j)
```

`H` is `hash_two` (BLAKE2s, unpersonalized, truncated to 251 bits). Every derivation step that
feeds a secret seed into `H` puts the seed in the **second** argument and a fixed tag in the first.

## The model

`KeyHashes F` has the hash sites and the tag constants; the derivations are its definitions,
transcribed from the Rust above. `AddrKem` is the per-address FrodoKEM key generation from a base
felt (`Expand` followed by `kem_keygen_from_seed`), abstract.

The capabilities of spec.md §"Capability Levels" are structures holding exactly the keys the
table lists: `DetectRootKey` (`detect_root`), `IncomingViewKey` (`incoming_seed`),
`OutgoingViewKey` (`outgoing_seed`), `FullViewKey` (`nk, incoming_seed`) and `SpendKey`
(`nk, ask_base, incoming_seed`).

## What is proved

**Inclusions (deterministic).** `capabilities_derive`: from the spend key of a master secret,
going down the chain spend → full view → incoming view → detection, each capability computes
exactly the keys of the master derivation that the spec grants it: `ask_j`, `nk_spend_j`,
`nk_tag_j` and nullifiers, `d_j` and `dk_v_j`, `dk_d_j`.

**Separations (computational).** Each derivation level is a PRG in the hashed seed: `masterPrg`
(`msk ↦ (spend_seed, incoming_seed, outgoing_seed)`), `spendPrg` (`spend_seed ↦ (nk, ask_base)`),
`incomingPrg` (`inc ↦ (dsk, view_root)`) and `viewPrg`
(`view_root ↦ (detect_root, H(TAG_FRODO_V, view_root))`). Each PRG advantage *equals* a PRF
advantage of `H` keyed by its second argument (`hPrf`), for an explicit reduction, when the tags
are distinct (`prg2_eq_prf`, `prg3_eq_prf`; the spec's tags are distinct constants).

* `view_spend_pseudorandom`: the joint view `(incoming_seed, outgoing_seed, nk, ask_base)` is
  indistinguishable from four independent uniform felts, up to one `masterPrg` and one
  `spendPrg` advantage. So the viewing branches carry no information about the spending
  secrets, and the incoming and outgoing branches are independent.
* `full_view_ask_guess_le`: a full-view holder (`nk, incoming_seed`, and also
  `outgoing_seed`) outputs `ask_base` with probability at most those two advantages
  + `1/|F|`. It has no spend authority.
* `view_nk_guess_le`: an incoming- and outgoing-view holder outputs `nk` with probability at
  most the same two advantages + `1/|F|`.
* `detect_view_independent`: `(detect_root, H(TAG_FRODO_V, view_root))`, the detection root and
  the root of every viewing KEM seed, is indistinguishable from two independent uniform felts, up
  to one `masterPrg`, one `incomingPrg` and one `viewPrg` advantage. A detection key is
  independent of the viewing keys; ROADMAP E4 (`Spec/Detection.lean`) builds on this.

## Limitations

* The adversaries here do not see the public address data. `nk_tag_j` and `auth_root_j` are
  one-way images of `nk` and `ask_j`; given them, `nk` and `ask_base` are no longer
  pseudorandom, and the guessing bounds need one-wayness of `H_nktg ∘ H_nksp` and of LMS key
  generation, which is not formalized. The incoming viewer does see the addresses' `d_j`, which
  are derived from `incoming_seed` and so are covered.
* `H` is modelled as a PRF in its second argument on the fixed tag inputs. The per-address
  derivations `H(dsk, j)`, `H(ask_base, j)`, `H(H(TAG_FRODO_V, view_root), j)` key `H` by its
  *first* argument; their pseudorandomness is a separate PRF assumption, not used here.
* Felt truncation to 251 bits is part of `H`; `F` is any finite type with a uniform sampler.
-/

namespace Tzel.Spec.Keys

open OracleSpec OracleComp ENNReal MeasureTheory

/-- The hash sites and tag constants of the key hierarchy (spec.md §"Key Hierarchy"). -/
structure KeyHashes (F : Type) where
  /-- `hash_two(a, b)`: unpersonalized BLAKE2s, truncated. -/
  H : F → F → F
  /-- `H_nksp(nk, d_j)` (`nkspSP__`), `derive_nk_spend`. -/
  nksp : F → F → F
  /-- `H_nktg(nk_spend)` (`nktgSP__`), `derive_nk_tag`. -/
  nktg : F → F
  /-- `address_index_felt(j)`: `u32_le(j)` in the low bytes. -/
  idx : UInt32 → F
  /-- `TAG_SPEND`. -/
  tSpend : F
  /-- `TAG_NK`. -/
  tNk : F
  /-- `TAG_ASK`. -/
  tAsk : F
  /-- `TAG_INCOMING`. -/
  tIncoming : F
  /-- `TAG_OUTGOING`. -/
  tOutgoing : F
  /-- `TAG_DSK`. -/
  tDsk : F
  /-- `TAG_VIEW`. -/
  tView : F
  /-- `TAG_DETECT`. -/
  tDetect : F
  /-- `TAG_FRODO_V`. -/
  tFrodoV : F
  /-- `TAG_FRODO_D`. -/
  tFrodoD : F

/-- Per-address FrodoKEM key generation from a base felt: `Expand` then
`kem_keygen_from_seed` (spec.md steps 4, 7, 8). -/
structure AddrKem (F EK DK : Type) where
  /-- Viewing key pair from `view_base_j` (`Expand("frodo-v", ·, 88)`). -/
  ofView : F → EK × DK
  /-- Detection key pair from `detect_base_j` (`Expand("frodo-d", ·, 88)`). -/
  ofDetect : F → EK × DK

variable {F EK DK : Type}

namespace KeyHashes

variable (K : KeyHashes F)

/-- `spend_seed = H(TAG_SPEND, master_sk)`. -/
def spendSeed (msk : F) : F := K.H K.tSpend msk
/-- `nk = H(TAG_NK, spend_seed)`. -/
def nk (msk : F) : F := K.H K.tNk (K.spendSeed msk)
/-- `ask_base = H(TAG_ASK, spend_seed)`. -/
def askBase (msk : F) : F := K.H K.tAsk (K.spendSeed msk)
/-- `incoming_seed = H(TAG_INCOMING, master_sk)`. -/
def incomingSeed (msk : F) : F := K.H K.tIncoming msk
/-- `outgoing_seed = H(TAG_OUTGOING, master_sk)`. -/
def outgoingSeed (msk : F) : F := K.H K.tOutgoing msk
/-- `dsk = H(TAG_DSK, incoming_seed)`. -/
def dsk (inc : F) : F := K.H K.tDsk inc
/-- `d_j = H(dsk, j)` (`derive_address`). -/
def diversifier (inc : F) (j : UInt32) : F := K.H (K.dsk inc) (K.idx j)
/-- `view_root = H(TAG_VIEW, incoming_seed)` (`derive_view_root`). -/
def viewRoot (inc : F) : F := K.H K.tView inc
/-- `detect_root = H(TAG_DETECT, view_root)` (`derive_detect_root`). -/
def detectRoot (vr : F) : F := K.H K.tDetect vr
/-- `H(TAG_FRODO_V, view_root)`: the root of every viewing KEM seed. -/
def viewKey (vr : F) : F := K.H K.tFrodoV vr
/-- `view_base_j = H(H(TAG_FRODO_V, view_root), j)`. -/
def viewBase (vr : F) (j : UInt32) : F := K.H (K.viewKey vr) (K.idx j)
/-- `detect_base_j = H(H(TAG_FRODO_D, detect_root), j)`. -/
def detectBase (dr : F) (j : UInt32) : F := K.H (K.H K.tFrodoD dr) (K.idx j)
/-- `ask_j = H(ask_base, j)` (`derive_ask`). -/
def ask (askBase : F) (j : UInt32) : F := K.H askBase (K.idx j)

/-! ### The master derivation of each per-address key -/

/-- `d_j` from the master secret. -/
def dOf (msk : F) (j : UInt32) : F := K.diversifier (K.incomingSeed msk) j
/-- `dk_v_j` from the master secret (`derive_kem_keys`). -/
def dkVOf (kem : AddrKem F EK DK) (msk : F) (j : UInt32) : DK :=
  (kem.ofView (K.viewBase (K.viewRoot (K.incomingSeed msk)) j)).2
/-- `dk_d_j` from the master secret (`derive_kem_keys`). -/
def dkDOf (kem : AddrKem F EK DK) (msk : F) (j : UInt32) : DK :=
  (kem.ofDetect (K.detectBase (K.detectRoot (K.viewRoot (K.incomingSeed msk))) j)).2
/-- `nk_spend_j = H_nksp(nk, d_j)` from the master secret. -/
def nkSpendOf (msk : F) (j : UInt32) : F := K.nksp (K.nk msk) (K.dOf msk j)
/-- `nk_tag_j = H_nktg(nk_spend_j)` from the master secret. -/
def nkTagOf (msk : F) (j : UInt32) : F := K.nktg (K.nkSpendOf msk j)
/-- `ask_j` from the master secret. -/
def askOf (msk : F) (j : UInt32) : F := K.ask (K.askBase msk) j

end KeyHashes

/-! ## Capabilities (spec.md §"Capability Levels") -/

/-- Detection for all addresses: `detect_root`. -/
structure DetectRootKey (F : Type) where
  /-- `detect_root`. -/
  detectRoot : F

/-- Incoming view: `incoming_seed`. -/
structure IncomingViewKey (F : Type) where
  /-- `incoming_seed`. -/
  incoming : F

/-- Outgoing view: `outgoing_seed`. -/
structure OutgoingViewKey (F : Type) where
  /-- `outgoing_seed`. -/
  outgoing : F

/-- Full view: `(nk, incoming_seed)`. -/
structure FullViewKey (F : Type) where
  /-- `nk`. -/
  nk : F
  /-- `incoming_seed`. -/
  incoming : F

/-- Spend: `(nk, ask_base, incoming_seed)`. -/
structure SpendKey (F : Type) where
  /-- `nk`. -/
  nk : F
  /-- `ask_base`. -/
  askBase : F
  /-- `incoming_seed`. -/
  incoming : F

variable (K : KeyHashes F)

/-- The spend key of a master secret. -/
def SpendKey.ofMaster (msk : F) : SpendKey F := ⟨K.nk msk, K.askBase msk, K.incomingSeed msk⟩
/-- The outgoing view key of a master secret. -/
def OutgoingViewKey.ofMaster (msk : F) : OutgoingViewKey F := ⟨K.outgoingSeed msk⟩

/-- Spend ⇒ full view. -/
def SpendKey.toFull (sk : SpendKey F) : FullViewKey F := ⟨sk.nk, sk.incoming⟩
/-- Full view ⇒ incoming view. -/
def FullViewKey.toIncoming (fvk : FullViewKey F) : IncomingViewKey F := ⟨fvk.incoming⟩
/-- Incoming view ⇒ detection (`derive_detect_root`). -/
def IncomingViewKey.toDetect (ivk : IncomingViewKey F) : DetectRootKey F :=
  ⟨K.detectRoot (K.viewRoot ivk.incoming)⟩

/-- What detection computes: `dk_d_j` (`derive_kem_detect_keys_from_root`). -/
def DetectRootKey.dkD (kem : AddrKem F EK DK) (dk : DetectRootKey F) (j : UInt32) : DK :=
  (kem.ofDetect (K.detectBase dk.detectRoot j)).2
/-- What incoming view computes: `d_j`. -/
def IncomingViewKey.d (ivk : IncomingViewKey F) (j : UInt32) : F := K.diversifier ivk.incoming j
/-- What incoming view computes: `dk_v_j`. -/
def IncomingViewKey.dkV (kem : AddrKem F EK DK) (ivk : IncomingViewKey F) (j : UInt32) : DK :=
  (kem.ofView (K.viewBase (K.viewRoot ivk.incoming) j)).2
/-- What full view computes: `nk_spend_j`. -/
def FullViewKey.nkSpend (fvk : FullViewKey F) (j : UInt32) : F :=
  K.nksp fvk.nk (fvk.toIncoming.d K j)
/-- What full view computes: `nk_tag_j`. -/
def FullViewKey.nkTag (fvk : FullViewKey F) (j : UInt32) : F := K.nktg (fvk.nkSpend K j)
/-- What full view computes: the nullifier of a note of address `j` at position `pos`. -/
def FullViewKey.nullifier (P : NoteHashes F) (fvk : FullViewKey F) (j : UInt32) (cm : F)
    (pos : UInt64) : F :=
  P.nullifier (fvk.nkSpend K j) cm pos
/-- What spend computes: `ask_j`, the LMS secret of address `j`. -/
def SpendKey.ask (sk : SpendKey F) (j : UInt32) : F := K.ask sk.askBase j

/-- **Inclusions.** Going down from the spend key of a master secret, each capability computes the
keys of the master derivation that spec.md grants it: spend computes `ask_j`; full view computes
`nk_spend_j`, `nk_tag_j` and every nullifier of the address; incoming view computes `d_j` and
`dk_v_j`; detection, obtained from incoming view, computes `dk_d_j`. -/
theorem capabilities_derive (kem : AddrKem F EK DK) (P : NoteHashes F) (msk : F) (j : UInt32)
    (cm : F) (pos : UInt64) :
    let sk := SpendKey.ofMaster K msk
    let fvk := sk.toFull
    let ivk := fvk.toIncoming
    let dk := ivk.toDetect K
    sk.ask K j = K.askOf msk j ∧
    fvk.nkSpend K j = K.nkSpendOf msk j ∧
    fvk.nkTag K j = K.nkTagOf msk j ∧
    fvk.nullifier K P j cm pos = P.nullifier (K.nkSpendOf msk j) cm pos ∧
    ivk.d K j = K.dOf msk j ∧
    ivk.dkV K kem j = K.dkVOf kem msk j ∧
    dk.dkD K kem j = K.dkDOf kem msk j :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- A `detect_root` alone computes the detection key of every address of the wallet, the same key
the incoming viewer computes. -/
theorem detectRoot_derives_dkD (kem : AddrKem F EK DK) (msk : F) (j : UInt32) :
    DetectRootKey.dkD K kem ⟨K.detectRoot (K.viewRoot (K.incomingSeed msk))⟩ j =
      K.dkDOf kem msk j := rfl

/-! ## Each derivation level as a PRG, and PRG from PRF -/

/-- `msk ↦ (spend_seed, incoming_seed, outgoing_seed)`. -/
def masterPrg : PRGScheme F (F × F × F) :=
  ⟨fun msk => (K.H K.tSpend msk, K.H K.tIncoming msk, K.H K.tOutgoing msk)⟩
/-- `spend_seed ↦ (nk, ask_base)`. -/
def spendPrg : PRGScheme F (F × F) := ⟨fun s => (K.H K.tNk s, K.H K.tAsk s)⟩
/-- `incoming_seed ↦ (dsk, view_root)`. -/
def incomingPrg : PRGScheme F (F × F) := ⟨fun i => (K.H K.tDsk i, K.H K.tView i)⟩
/-- `view_root ↦ (detect_root, H(TAG_FRODO_V, view_root))`. -/
def viewPrg : PRGScheme F (F × F) := ⟨fun v => (K.H K.tDetect v, K.H K.tFrodoV v)⟩

section PrfToPrg

variable [SampleableType F] [DecidableEq F]

/-- `H` as a PRF keyed by its second argument, on tag inputs. -/
def hPrf (H : F → F → F) : PRFScheme F F F := ⟨$ᵗ F, fun k t => H t k⟩

/-- PRF distinguisher from a two-output PRG distinguisher: query the tags. -/
def red2 (t₁ t₂ : F) (D : PRGScheme.PRGAdversary (F × F)) :
    OracleComp (PRFScheme.PRFOracleSpec F F) Bool := do
  let y₁ ← PRFScheme.functionQuery (R := F) t₁
  let y₂ ← PRFScheme.functionQuery (R := F) t₂
  liftComp (D (y₁, y₂)) (PRFScheme.PRFOracleSpec F F)

/-- PRF distinguisher from a three-output PRG distinguisher: query the tags. -/
def red3 (t₁ t₂ t₃ : F) (D : PRGScheme.PRGAdversary (F × F × F)) :
    OracleComp (PRFScheme.PRFOracleSpec F F) Bool := do
  let y₁ ← PRFScheme.functionQuery (R := F) t₁
  let y₂ ← PRFScheme.functionQuery (R := F) t₂
  let y₃ ← PRFScheme.functionQuery (R := F) t₃
  liftComp (D (y₁, y₂, y₃)) (PRFScheme.PRFOracleSpec F F)

/-- **PRF ⇒ PRG, two tags.** Hashing a uniform seed under two distinct tags is a PRG whose
advantage is the PRF advantage of `H` (keyed by the seed) against `red2`. -/
theorem prg2_eq_prf (H : F → F → F) (t₁ t₂ : F) (h : t₁ ≠ t₂)
    (D : PRGScheme.PRGAdversary (F × F)) :
    PRGScheme.prgAdvantage ⟨fun k => (H t₁ k, H t₂ k)⟩ D = (hPrf H).prfAdvantage (red2 t₁ t₂ D) := by
  rw [PRGScheme.prgAdvantage, PRFScheme.prfAdvantage]
  congr 1
  · simp [PRGScheme.prgRealExperiment, PRFScheme.prfRealExperiment, hPrf, red2,
      Tzel.Spec.NoteEnc.simulateQ_prfReal_liftM]
  · simp [PRGScheme.prgIdealExperiment, PRFScheme.prfIdealExperiment, red2,
      SampleableType.uniformSample_prod_eq_bind, Tzel.Spec.NoteEnc.simulateQ_prfIdeal_liftM,
      Ne.symm h, OracleSpec.QueryCache.cacheQuery_of_ne]

/-- **PRF ⇒ PRG, three tags.** -/
theorem prg3_eq_prf (H : F → F → F) (t₁ t₂ t₃ : F) (h₁₂ : t₁ ≠ t₂) (h₁₃ : t₁ ≠ t₃)
    (h₂₃ : t₂ ≠ t₃) (D : PRGScheme.PRGAdversary (F × F × F)) :
    PRGScheme.prgAdvantage ⟨fun k => (H t₁ k, H t₂ k, H t₃ k)⟩ D =
      (hPrf H).prfAdvantage (red3 t₁ t₂ t₃ D) := by
  rw [PRGScheme.prgAdvantage, PRFScheme.prfAdvantage]
  congr 1
  · simp [PRGScheme.prgRealExperiment, PRFScheme.prfRealExperiment, hPrf, red3,
      Tzel.Spec.NoteEnc.simulateQ_prfReal_liftM]
  · simp [PRGScheme.prgIdealExperiment, PRFScheme.prfIdealExperiment, red3,
      SampleableType.uniformSample_prod_eq_bind, Tzel.Spec.NoteEnc.simulateQ_prfIdeal_liftM,
      Ne.symm h₁₂, Ne.symm h₁₃, Ne.symm h₂₃, OracleSpec.QueryCache.cacheQuery_of_ne]

end PrfToPrg

/-! ## Separations -/

section Separation

variable [SampleableType F]

/-- Real world: the viewing seeds and the spending secrets of a uniform master secret. -/
def viewSpendReal (D : F × F × F × F → ProbComp Bool) : ProbComp Bool := do
  let msk ← $ᵗ F
  D (K.incomingSeed msk, K.outgoingSeed msk, K.nk msk, K.askBase msk)

/-- Ideal world: four independent uniform felts (`nk, ask_base` drawn first). -/
def viewSpendIdeal (D : F × F × F × F → ProbComp Bool) : ProbComp Bool := do
  let na ← $ᵗ (F × F)
  let io ← $ᵗ (F × F)
  D (io.1, io.2, na.1, na.2)

/-- The `masterPrg` distinguisher of `view_spend_pseudorandom`. -/
def vsMasterRed (D : F × F × F × F → ProbComp Bool) : PRGScheme.PRGAdversary (F × F × F) :=
  fun x => D (x.2.1, x.2.2, K.H K.tNk x.1, K.H K.tAsk x.1)

/-- The `spendPrg` distinguisher of `view_spend_pseudorandom`. -/
def vsSpendRed (D : F × F × F × F → ProbComp Bool) : PRGScheme.PRGAdversary (F × F) :=
  fun na => do
    let io ← $ᵗ (F × F)
    D (io.1, io.2, na.1, na.2)

/-- **The viewing branches reveal nothing about the spending secrets.**
`(incoming_seed, outgoing_seed, nk, ask_base)` is indistinguishable from four independent uniform
felts, up to a `masterPrg` and a `spendPrg` advantage. -/
theorem view_spend_pseudorandom (D : F × F × F × F → ProbComp Bool) :
    𝒟[viewSpendReal K D].boolDist 𝒟[viewSpendIdeal D] ≤
      PRGScheme.prgAdvantage (masterPrg K) (vsMasterRed K D) +
        PRGScheme.prgAdvantage (spendPrg K) (vsSpendRed D) := by
  have h₀ : viewSpendReal K D = PRGScheme.prgRealExperiment (masterPrg K) (vsMasterRed K D) := rfl
  have h₁ : PRGScheme.prgIdealExperiment (vsMasterRed K D) =
      PRGScheme.prgRealExperiment (spendPrg K) (vsSpendRed D) := by
    simp [PRGScheme.prgIdealExperiment, PRGScheme.prgRealExperiment, vsMasterRed, vsSpendRed,
      spendPrg, SampleableType.uniformSample_prod_eq_bind F (F × F)]
  have h₂ : viewSpendIdeal D = PRGScheme.prgIdealExperiment (vsSpendRed D) := rfl
  rw [h₀, h₂]
  refine (Measure.boolDist_triangle _ _ _).trans (add_le_add le_rfl (le_of_eq ?_))
  rw [h₁]
  rfl

/-- The probability that a game returns `true` is at most that of another plus their distance. -/
theorem pr_true_le (mx my : ProbComp Bool) :
    Pr{let b ← mx}[b = true] ≤ Pr{let b ← my}[b = true] + 𝒟[mx].boolDist 𝒟[my] := by
  let : MeasurableSpace Bool := ⊤
  rw [prEvent_eq_evalDist_singleton, prEvent_eq_evalDist_singleton]
  exact Measure.apply_true_le_add_boolDist _ _

/-- Guessing a uniform felt drawn after the guess succeeds with probability `1/|F|`. -/
theorem guess_uniform_le [Fintype F] [DecidableEq F] {β : Type} (mx : ProbComp β)
    (g : β → F) :
    Pr{let b ← (do let x ← mx; let a ← $ᵗ F; pure (decide (g x = a)))}[b = true] ≤
      (Fintype.card F : ℝ≥0∞)⁻¹ := by
  rw [show (do let x ← mx; let a ← $ᵗ F; pure (decide (g x = a))) =
      mx >>= fun x => ($ᵗ F >>= fun a => pure (decide (g x = a))) from rfl]
  refine prEvent_bind_le_of_forall_le _ _ _ fun x => ?_
  rw [← SampleableType.prEvent_uniformSample_eq_singleton' (g x)]
  simp

/-- The ask-guessing game of a full-view holder. -/
def askGuessGame [DecidableEq F] (A : F × F × F → ProbComp F) : ProbComp Bool := do
  let msk ← $ᵗ F
  let g ← A (K.incomingSeed msk, K.outgoingSeed msk, K.nk msk)
  pure (decide (g = K.askBase msk))

/-- The nk-guessing game of an incoming- and outgoing-view holder. -/
def nkGuessGame [DecidableEq F] (A : F × F → ProbComp F) : ProbComp Bool := do
  let msk ← $ᵗ F
  let g ← A (K.incomingSeed msk, K.outgoingSeed msk)
  pure (decide (g = K.nk msk))

/-- The distinguisher that runs a guesser of `ask_base`. -/
def askDist [DecidableEq F] (A : F × F × F → ProbComp F) : F × F × F × F → ProbComp Bool :=
  fun x => do
    let g ← A (x.1, x.2.1, x.2.2.1)
    pure (decide (g = x.2.2.2))

/-- The distinguisher that runs a guesser of `nk`. -/
def nkDist [DecidableEq F] (A : F × F → ProbComp F) : F × F × F × F → ProbComp Bool :=
  fun x => do
    let g ← A (x.1, x.2.1)
    pure (decide (g = x.2.2.1))

/-- **No spend authority from viewing keys.** A holder of the full view key, and of the
outgoing view key too, outputs `ask_base` with probability at most a `masterPrg` and a
`spendPrg` advantage plus `1/|F|`. -/
theorem full_view_ask_guess_le [Fintype F] [DecidableEq F] (A : F × F × F → ProbComp F) :
    Pr{let b ← askGuessGame K A}[b = true] ≤
      PRGScheme.prgAdvantage (masterPrg K) (vsMasterRed K (askDist A)) +
        PRGScheme.prgAdvantage (spendPrg K) (vsSpendRed (askDist A)) +
        (Fintype.card F : ℝ≥0∞)⁻¹ := by
  have hreal : askGuessGame K A = viewSpendReal K (askDist A) := rfl
  have hideal : viewSpendIdeal (askDist A) =ᵈ
      (do let x ← (do let n ← $ᵗ F; let io ← $ᵗ (F × F); let g ← A (io.1, io.2, n); pure g)
          let a ← $ᵗ F
          pure (decide (x = a))) := by
    simp only [viewSpendIdeal, askDist, SampleableType.uniformSample_prod_eq_bind F F, bind_assoc,
      pure_bind]
    refine EvalDistEq.bind_right _ fun n => ?_
    refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
    refine EvalDistEq.bind_right _ fun i => ?_
    refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
    refine EvalDistEq.bind_right _ fun o => ?_
    exact OracleComp.EvalDistEq.bind_bind_swap _ _ _
  rw [hreal]
  refine (pr_true_le _ (viewSpendIdeal (askDist A))).trans ?_
  rw [add_comm (PRGScheme.prgAdvantage _ _ + _)]
  refine add_le_add ?_ (view_spend_pseudorandom K _)
  rw [hideal.prEvent_eq]
  exact guess_uniform_le _ id

/-- **No `nk` from the viewing keys.** A holder of the incoming and outgoing view keys outputs
`nk` with probability at most a `masterPrg` and a `spendPrg` advantage plus `1/|F|`. -/
theorem view_nk_guess_le [Fintype F] [DecidableEq F] (A : F × F → ProbComp F) :
    Pr{let b ← nkGuessGame K A}[b = true] ≤
      PRGScheme.prgAdvantage (masterPrg K) (vsMasterRed K (nkDist A)) +
        PRGScheme.prgAdvantage (spendPrg K) (vsSpendRed (nkDist A)) +
        (Fintype.card F : ℝ≥0∞)⁻¹ := by
  have hreal : nkGuessGame K A = viewSpendReal K (nkDist A) := rfl
  have hideal : viewSpendIdeal (nkDist A) =ᵈ
      (do let x ← (do let _a ← $ᵗ F; let io ← $ᵗ (F × F); let g ← A (io.1, io.2); pure g)
          let n ← $ᵗ F
          pure (decide (x = n))) := by
    simp only [viewSpendIdeal, nkDist, SampleableType.uniformSample_prod_eq_bind F F, bind_assoc,
      pure_bind]
    refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
    refine EvalDistEq.bind_right _ fun a => ?_
    refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
    refine EvalDistEq.bind_right _ fun i => ?_
    refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
    refine EvalDistEq.bind_right _ fun o => ?_
    exact OracleComp.EvalDistEq.bind_bind_swap _ _ _
  rw [hreal]
  refine (pr_true_le _ (viewSpendIdeal (nkDist A))).trans ?_
  rw [add_comm (PRGScheme.prgAdvantage _ _ + _)]
  refine add_le_add ?_ (view_spend_pseudorandom K _)
  rw [hideal.prEvent_eq]
  exact guess_uniform_le _ id

/-- Real world: the detection root and the viewing-key root of a uniform master secret. -/
def detectViewReal (D : F × F → ProbComp Bool) : ProbComp Bool := do
  let msk ← $ᵗ F
  let vr := K.viewRoot (K.incomingSeed msk)
  D (K.detectRoot vr, K.viewKey vr)

/-- The `masterPrg` distinguisher of `detect_view_independent`. -/
def dvMasterRed (D : F × F → ProbComp Bool) : PRGScheme.PRGAdversary (F × F × F) :=
  fun x => D (K.H K.tDetect (K.H K.tView x.2.1), K.H K.tFrodoV (K.H K.tView x.2.1))

/-- The `incomingPrg` distinguisher of `detect_view_independent`. -/
def dvIncomingRed (D : F × F → ProbComp Bool) : PRGScheme.PRGAdversary (F × F) :=
  fun x => D (K.H K.tDetect x.2, K.H K.tFrodoV x.2)

/-- **Detection keys are independent of viewing keys.** The detection root and
`H(TAG_FRODO_V, view_root)` (from which every viewing KEM key pair is derived) are
indistinguishable from two independent uniform felts, up to a `masterPrg`, an `incomingPrg` and a
`viewPrg` advantage. -/
theorem detect_view_independent (D : F × F → ProbComp Bool) :
    𝒟[detectViewReal K D].boolDist 𝒟[PRGScheme.prgIdealExperiment D] ≤
      PRGScheme.prgAdvantage (masterPrg K) (dvMasterRed K D) +
        PRGScheme.prgAdvantage (incomingPrg K) (dvIncomingRed K D) +
        PRGScheme.prgAdvantage (viewPrg K) D := by
  have h₀ : detectViewReal K D = PRGScheme.prgRealExperiment (masterPrg K) (dvMasterRed K D) := rfl
  have h₁ : PRGScheme.prgIdealExperiment (dvMasterRed K D) =ᵈ
      PRGScheme.prgRealExperiment (incomingPrg K) (dvIncomingRed K D) := by
    simp only [PRGScheme.prgIdealExperiment, PRGScheme.prgRealExperiment, dvMasterRed,
      dvIncomingRed, incomingPrg, SampleableType.uniformSample_prod_eq_bind F (F × F),
      SampleableType.uniformSample_prod_eq_bind F F, bind_assoc, pure_bind]
    refine (OracleComp.EvalDistEq.bind_const _ _).trans ?_
    refine EvalDistEq.bind_right _ fun i => ?_
    exact OracleComp.EvalDistEq.bind_const _ _
  have h₂ : PRGScheme.prgIdealExperiment (dvIncomingRed K D) =ᵈ
      PRGScheme.prgRealExperiment (viewPrg K) D := by
    simp only [PRGScheme.prgIdealExperiment, PRGScheme.prgRealExperiment, dvIncomingRed, viewPrg,
      SampleableType.uniformSample_prod_eq_bind F F, bind_assoc, pure_bind]
    exact OracleComp.EvalDistEq.bind_const _ _
  rw [h₀, add_assoc]
  refine (Measure.boolDist_triangle _ 𝒟[PRGScheme.prgIdealExperiment (dvMasterRed K D)] _).trans
    (add_le_add le_rfl ?_)
  refine (Measure.boolDist_triangle _ 𝒟[PRGScheme.prgIdealExperiment (dvIncomingRed K D)] _).trans
    (add_le_add (le_of_eq ?_) (le_of_eq ?_))
  · rw [PRGScheme.prgAdvantage, h₁.evalDist_eq]
  · rw [PRGScheme.prgAdvantage, h₂.evalDist_eq]

end Separation

end Tzel.Spec.Keys
