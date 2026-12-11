import Tzel.Spec.KeyHierarchy
import Tzel.Spec.NoteEncMulti

/-!
# Spec.Detection — the detection server learns only the tags (ROADMAP E4)

Source: spec.md §"Detection (Fuzzy Message Detection)", §"Capability Levels"; the code is
`core/src/lib.rs` `encrypt_note_deterministic`, `detect`, `derive_detect_root`,
`derive_kem_detect_keys_from_root`.

A detection server holds `detect_root` (all addresses of a wallet) or one `dk_d_j`. Per note it
sees the detection ciphertext and tag `(ct_d, tag)`, and the memo ciphertext
`(ct_v, nonce, encrypted_data)`. It can decapsulate `ct_d` and recompute the tag; that is its job.
The claim is that it learns nothing more.

## The model

The server's world starts from a uniform master secret. `detect_root` and the viewing-key root
`H(TAG_FRODO_V, view_root)` are derived as in `Spec/KeyHierarchy.lean`. The address's viewing key
pair is `kg` of the viewing-key root (`Expand` of `H(·, j)` and FrodoKEM key generation). The
server is given `detect_root` and the address's public viewing key `ek_v`, and chooses the note
plaintext itself (the worst case: it may know the plaintext distribution). It then sees the
detection data `det detect_root` and the note ciphertext. `det` is any computation from
`detect_root` and fresh randomness; in TzEL it encapsulates under `ek_d_j` (derived from
`detect_root`) and hashes the shared secret to the tag. So everything the server sees about
detection it could compute itself.

In the **simulated** world the note ciphertext encrypts a fixed dummy plaintext instead. The
simulated view depends on the note only through the detection data: the server's view is
simulatable from the tags alone.

## What is proved

`detection_server_simulatable`: the distance between the real and the simulated view is at most

* twice the `detect_view_independent` terms (`masterPrg`, `incomingPrg`, `viewPrg` advantages),
  once per world: they make `detect_root` independent of the viewing key, and
* the one-note bound `oneNoteBound` of `noteEnc_ind_cpa_le` (KEM IND-CPA, KDF PRG, AEAD
  one-time IND-CPA, derived-nonce terms) for an explicit one-time adversary, which samples
  `detect_root` itself and computes the detection data itself.

The KEM assumption is about the KEM whose key generation is `kg` applied to a uniform felt
(hypothesis `hkg`); this folds the per-address `H(·, j)` and `Expand` steps into FrodoKEM key
generation.

Since the simulated view does not depend on the plaintext, a server that recovered any
information about `(v, rseed, memo)` would tell the two worlds apart; in particular it cannot
decrypt memos.

## Limitations

* One note. Many notes follow by the hybrid of `Spec/NoteEncMulti.lean`.
* The server's view here omits `cm` (hiding: ROADMAP E5) and `outgoing_ct`
  (`Spec/OutgoingRecovery.lean`, E2). Both are independent of the detection key.
* Detection precision (false positives `2^-k`) is a functional property, not modelled.
-/

namespace Tzel.Spec.Detection

open OracleSpec OracleComp ENNReal MeasureTheory Tzel.Spec.Keys Tzel.Spec.NoteEnc
  Tzel.Spec.NoteEncMulti

variable {F SS PK SK CK Key Nonce Pt CT Det : Type}

/-- A detection server: given `detect_root` and the address's public viewing key, it picks the
note plaintext, then sees the detection data and the note ciphertext. -/
structure ServerAdversary (F PK Pt Det CN : Type) where
  /-- State carried from the choice to the guess. -/
  State : Type
  /-- Choose the note plaintext from `(detect_root, ek_v)`. -/
  choose : F × PK → ProbComp (Pt × State)
  /-- Guess from the detection data and the note ciphertext. -/
  guess : State → Det × CN → ProbComp Bool

section

variable (kem : KEMScheme ProbComp SS PK SK CK) (kdf : SS → Key) (mnon : Key → Pt → Nonce)
  (aead : Key → Nonce → Pt → CT) (aeadDec : Key → Nonce → CT → Pt)
  (kg : F → PK × SK) (det : F → ProbComp Det) (dummy : Pt)

/-- The server's view from a detection root and a viewing-key root: real (`b = true`, the
chosen plaintext) or simulated (`b = false`, the dummy). -/
def serverOn (S : ServerAdversary F PK Pt Det (CK × (Nonce × CT))) (b : Bool) (x : F × F) :
    ProbComp Bool := do
  let pk := (kg x.2).1
  let y ← S.choose (x.1, pk)
  let d ← det x.1
  let ct ← (noteEnc kem kdf mnon aead aeadDec).encrypt pk (if b then y.1 else dummy)
  S.guess y.2 (d, ct)

/-- The server's world from a uniform master secret. -/
def serverWorld [SampleableType F] (K : KeyHashes F)
    (S : ServerAdversary F PK Pt Det (CK × (Nonce × CT))) (b : Bool) : ProbComp Bool :=
  detectViewReal K (serverOn kem kdf mnon aead aeadDec kg det dummy S b)

/-- The one-time adversary against note encryption: it draws `detect_root` itself, computes the
detection data itself, and submits the server's plaintext against the dummy. -/
def detReduction [SampleableType F] (S : ServerAdversary F PK Pt Det (CK × (Nonce × CT))) :
    AsymmEncAlg.IND_CPA_OneTime_Adversary (noteEnc kem kdf mnon aead aeadDec) where
  State := F × S.State
  chooseMessages pk := do
    let dr ← $ᵗ F
    let y ← S.choose (dr, pk)
    pure (y.1, dummy, (dr, y.2))
  distinguish st ct := do
    let d ← det st.1
    S.guess st.2 (d, ct)

/-- With independent uniform roots, the server's view is the one-time experiment of
`detReduction`. -/
theorem serverOn_ideal_eq [SampleableType F] (hkg : kem.keygen = kg <$> ($ᵗ F))
    (S : ServerAdversary F PK Pt Det (CK × (Nonce × CT))) (b : Bool) :
    PRGScheme.prgIdealExperiment (serverOn kem kdf mnon aead aeadDec kg det dummy S b) =ᵈ
      AsymmEncAlg.IND_CPA_OneTime_Experiment
        (detReduction kem kdf mnon aead aeadDec det dummy S) b := by
  simp only [PRGScheme.prgIdealExperiment, AsymmEncAlg.IND_CPA_OneTime_Experiment, serverOn,
    detReduction, SampleableType.uniformSample_prod_eq_bind F F, bind_assoc, pure_bind]
  have hk : (noteEnc kem kdf mnon aead aeadDec).keygen = kg <$> ($ᵗ F) := hkg
  rw [hk, bind_map_left]
  refine (OracleComp.EvalDistEq.bind_bind_swap _ _ _).trans ?_
  refine EvalDistEq.bind_right _ fun fv => EvalDistEq.bind_right _ fun dr =>
    EvalDistEq.bind_right _ fun y => ?_
  exact OracleComp.EvalDistEq.bind_bind_swap _ _ _

/-- **The detection server learns only the tags.** The distance between the server's real view
(its chosen plaintext encrypted) and the simulated view (a dummy encrypted, so the view depends on
the note only through the detection data) is at most the key-independence terms of
`detect_view_independent` for each world, plus the one-note bound of note encryption for
`detReduction`. -/
theorem detection_server_simulatable [SampleableType F] [SampleableType SS] [Countable SS]
    [SampleableType Key] [Countable Key] [SampleableType Nonce] (K : KeyHashes F)
    (hkg : kem.keygen = kg <$> ($ᵗ F)) (S : ServerAdversary F PK Pt Det (CK × (Nonce × CT))) :
    𝒟[serverWorld kem kdf mnon aead aeadDec kg det dummy K S true].boolDist
        𝒟[serverWorld kem kdf mnon aead aeadDec kg det dummy K S false] ≤
      (PRGScheme.prgAdvantage (masterPrg K)
          (dvMasterRed K (serverOn kem kdf mnon aead aeadDec kg det dummy S true)) +
        PRGScheme.prgAdvantage (incomingPrg K)
          (dvIncomingRed K (serverOn kem kdf mnon aead aeadDec kg det dummy S true)) +
        PRGScheme.prgAdvantage (viewPrg K) (serverOn kem kdf mnon aead aeadDec kg det dummy S true)) +
      oneNoteBound kem kdf mnon aead aeadDec (detReduction kem kdf mnon aead aeadDec det dummy S) +
      (PRGScheme.prgAdvantage (masterPrg K)
          (dvMasterRed K (serverOn kem kdf mnon aead aeadDec kg det dummy S false)) +
        PRGScheme.prgAdvantage (incomingPrg K)
          (dvIncomingRed K (serverOn kem kdf mnon aead aeadDec kg det dummy S false)) +
        PRGScheme.prgAdvantage (viewPrg K)
          (serverOn kem kdf mnon aead aeadDec kg det dummy S false)) := by
  set B := detReduction kem kdf mnon aead aeadDec det dummy S
  have hmid : 𝒟[PRGScheme.prgIdealExperiment
        (serverOn kem kdf mnon aead aeadDec kg det dummy S true)].boolDist
      𝒟[PRGScheme.prgIdealExperiment
        (serverOn kem kdf mnon aead aeadDec kg det dummy S false)] ≤
      oneNoteBound kem kdf mnon aead aeadDec B := by
    rw [(serverOn_ideal_eq kem kdf mnon aead aeadDec kg det dummy hkg S true).evalDist_eq,
      (serverOn_ideal_eq kem kdf mnon aead aeadDec kg det dummy hkg S false).evalDist_eq,
      ← AsymmEncAlg.IND_CPA_OneTime_Advantage_eq_boolDist]
    exact noteEnc_ind_cpa_le kem kdf mnon aead aeadDec B
  rw [add_assoc]
  refine (Measure.boolDist_triangle _ 𝒟[PRGScheme.prgIdealExperiment
      (serverOn kem kdf mnon aead aeadDec kg det dummy S true)] _).trans
    (add_le_add (detect_view_independent K
      (serverOn kem kdf mnon aead aeadDec kg det dummy S true)) ?_)
  refine (Measure.boolDist_triangle _ 𝒟[PRGScheme.prgIdealExperiment
      (serverOn kem kdf mnon aead aeadDec kg det dummy S false)] _).trans (add_le_add hmid ?_)
  rw [Measure.boolDist_comm]
  exact detect_view_independent K (serverOn kem kdf mnon aead aeadDec kg det dummy S false)

end

end Tzel.Spec.Detection
