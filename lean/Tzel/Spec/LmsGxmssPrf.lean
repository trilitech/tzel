import Tzel.Spec.LmsGxmss
import HashSig.GXMSS.PRFDerivedScheme
import HashSig.GXMSS.Security.PRFDerivedUnforgeability

/-!
# Spec.LmsGxmssPrf — TzEL's LMS with RFC 8554 key derivation

ROADMAP B4, item (1).  `Spec.LmsGxmss` proves strong unforgeability of the
GXMSS instance of TzEL's LMS whose key generation samples every chain start
uniformly.  TzEL (spec.md §"Auth Key Tree") derives all secret material from
the per-address key `ask_j` instead:

1. `I = BLAKE2s(TAG_LMS_I || ask)[0..16]`, carried as `pub_seed = I || 0^16`;
2. `SEED = BLAKE2s(TAG_LMS_SEED || ask)`;
3. `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)` (RFC 8554
   Appendix A);
4. the signer's grinding randomizers
   `C = BLAKE2s_{"lmsCSP__"}(SEED || u32str(q) || message || u32str(attempt))`.

VCV-io's PRF-derived GXMSS (`GXMSS.PRFDerived.scheme`) is GXMSS with all
secret material read off one keyed function on `Query`:
the public parameter (`publicSeed`), the chain starts (`start pp q i`) and the
signing randomizers (`retry pp q msg attempt`).  TzEL's derivation is such a
function with key `ask` (`tzelEval`), so TzEL's key generation and signing are
that scheme over the existing instance (`Gxmss.inst`, `Gxmss.enc`).  The
verifier of the PRF-derived scheme is `GXMSS.verify` itself, so
`Gxmss.tzel_verify_gxmss` applies unchanged: every TzEL-accepted signature is
accepted by the PRF-derived scheme's verifier.

The bound (`tzel_lms_strong_unforgeability_prf`) is one PRF advantage of
`tzelEval` (the derivation of `I`, the `x_q[i]` and the `C`s from `ask`,
viewed as one keyed function) plus the six hash-property terms of the
uniform-start theorem.  As everywhere in the Spec layer, the hashes are
abstract over `F`; pseudorandomness of the concrete BLAKE2s derivation is the
assumption the PRF term carries.

`tzel_honest_ots_eq` checks the modelling on the one-time part: the
PRF-derived GXMSS signer's chain values are TzEL's `sign` from the RFC 8554
derived starts.
-/

namespace Tzel.Spec.GxmssPrf

open Tzel.Spec Tzel.Spec.Gxmss IncomparableEncoding GXMSS GXMSS.PRFDerived

variable {F : Type}

/-- TzEL's secret-key derivation from the per-address key `ask`
(spec.md §"Auth Key Tree").  Abstract over `F`, like `LmsHashes`. -/
structure LmsKeyDerivation (F : Type) where
  /-- `BLAKE2s(TAG_LMS_I || ask)`, before truncation -/
  ident : F → F
  /-- truncate to 16 bytes and zero-pad: `I || 0^16` (the `pub_seed` felt) -/
  idPad : F → F
  /-- `SEED = BLAKE2s(TAG_LMS_SEED || ask)` -/
  seed : F → F
  /-- RFC 8554 App. A: `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)`,
  arguments `(I, q, i, SEED)` -/
  otsKey : F → Nat → Nat → F → F
  /-- grinding randomizer `C = BLAKE2s_{"lmsCSP__"}(SEED || u32str(q) || msg || u32str(attempt))`,
  arguments `(SEED, q, msg, attempt)` -/
  rand : F → Nat → F → Nat → F

/-- The keyed function of the PRF-derived scheme: TzEL's derivation of `I`,
the chain starts `x_q[i]` and the randomizers `C` from `ask`.  The start
query carries the derived `I` (as RFC 8554 does); the retry query ignores
it (TzEL's `C` does not hash `I`). -/
def tzelEval (D : LmsKeyDerivation F) : Evaluator F F F F gH gV
  | ask, .publicSeed => D.ident ask
  | ask, .start I q i => D.otsKey I q.val i.val (D.seed ask)
  | ask, .retry _ q msg attempt => D.rand (D.seed ask) q.val msg attempt

/-- Responses are felts: the public parameter is the padded identifier, chain
starts and randomizers are the responses themselves. -/
def interp (D : LmsKeyDerivation F) : Interpretation F F F F :=
  ⟨D.idPad, id, id⟩

/-- TzEL's derivation as a PRF: the key `ask` is drawn by `askGen`. -/
def tzelPrf (D : LmsKeyDerivation F) (askGen : ProbComp F) : PRFScheme F (Query F F gH gV) F :=
  ⟨askGen, tzelEval D⟩

/-- The identifier distribution matching the PRF-derived parameter: a uniform
felt, truncated and padded. -/
def idGen [SampleableType F] (D : LmsKeyDerivation F) : ProbComp F := D.idPad <$> ($ᵗ F)

/-- **TzEL's LMS with RFC 8554 key derivation**, as a synchronized signature
scheme: key generation draws `ask` and derives `I` and every `x_q[i]` from it;
signing derives the `C` attempts and keeps the first that meets the target
sum; verification is `GXMSS.verify (inst …) (enc …)`, the verifier of
`Gxmss.tzel_verify_gxmss`. -/
noncomputable def tzelScheme [SampleableType F] [DecidableEq F] (L : LmsHashes F)
    (junk : F → Tw → In F → F) (D : LmsKeyDerivation F) (askGen : ProbComp F) (K : ℕ) :=
  GXMSS.PRFDerived.scheme (inst L junk (idGen D)) (enc L (idGen D)) (tzelPrf D askGen)
    (interp D) K

/-- The scheme's verifier is the plain GXMSS verifier, so `tzel_verify_gxmss`
applies to it verbatim. -/
theorem tzelScheme_verify [SampleableType F] [DecidableEq F] (L : LmsHashes F)
    (junk : F → Tw → In F → F) (D : LmsKeyDerivation F) (askGen : ProbComp F) (K : ℕ) :
    (tzelScheme L junk D askGen K).verify = GXMSS.verify (inst L junk (idGen D)) (enc L (idGen D)) :=
  by unfold tzelScheme GXMSS.PRFDerived.scheme; with_reducible rfl

/-! ## The derived material is TzEL's -/

/-- The derived public parameter is `pub_seed = I || 0^16`. -/
theorem publicSeed_eq (D : LmsKeyDerivation F) (ask : F) :
    publicSeed (tzelEval D) (interp D) ask = D.idPad (D.ident ask) := rfl

/-- The derived chain starts are RFC 8554's `x_q[i]`. -/
theorem starts_eq (D : LmsKeyDerivation F) (ask I : F) (q : Fin (2 ^ gH)) (i : Fin gV) :
    starts (tzelEval D) (interp D) ask I q i = D.otsKey I q.val i.val (D.seed ask) := rfl

/-- The derived randomizers are TzEL's `C` attempts `0 .. K-1`. -/
theorem retryRandomizers_eq (D : LmsKeyDerivation F) (K : ℕ) (ask I : F) (q : Fin (2 ^ gH))
    (msg : F) :
    retryRandomizers K (tzelEval D) (interp D) ask I q msg =
      List.ofFn fun a : Fin K => D.rand (D.seed ask) q.val msg a.val := rfl

/-- TzEL's `sign`, entry by entry. -/
theorem sign_getElem [Inhabited F] (Fh : F → Nat → Nat → Nat → F → F) (I : F) (q : Nat) :
    ∀ (ds : List Nat) (xs : List F) (s j : Nat) (h : j < (sign Fh I q s ds xs).length),
      (sign Fh I q s ds xs)[j] = iter Fh (ds.getD j 0) (xs.getD j default) I q (s + j) 0 := by
  intro ds
  induction ds with
  | nil => intro xs s j h; simp [sign] at h
  | cons d ds ih =>
    intro xs s j h
    cases xs with
    | nil => simp [sign] at h
    | cons x xs =>
      cases j with
      | zero => simp [sign]
      | succ j =>
        simp only [sign, List.getElem_cons_succ, List.getD_cons_succ]
        rw [ih xs (s + 1) j]
        congr 1; omega

theorem sign_length (Fh : F → Nat → Nat → Nat → F → F) (I : F) (q : Nat) :
    ∀ (s : Nat) (ds : List Nat) (xs : List F),
      ds.length = xs.length → (sign Fh I q s ds xs).length = ds.length := by
  intro s ds
  induction ds generalizing s with
  | nil => intro xs _; rfl
  | cons d ds ih =>
    intro xs h
    cases xs with
    | nil => simp at h
    | cons x xs => simp [sign, ih _ xs (by simpa using h)]

/-- **Honest signing, one-time part.**  For RFC digits `ds` (133 digits,
each `≤ 3`) and any randomizer `C`, the chain values of the PRF-derived
GXMSS signature under `ask` at epoch `q` are TzEL's `sign` applied to the
RFC 8554 derived private elements `x_q[0..132]` under `I = idPad (ident ask)`.
(`GXMSS.PRFDerived.run` signs with `signatureOfWord` under `transientCore`.) -/
theorem tzel_honest_ots_eq [Inhabited F] (L : LmsHashes F) (junk : F → Tw → In F → F)
    (sg : ProbComp F) (D : LmsKeyDerivation F) (ask : F) (q : Fin (2 ^ gH))
    (ds : List Nat) (hl : ds.length = gV) (hr : ∀ d ∈ ds, d ≤ 3) (C : F) :
    List.ofFn (signatureOfWord (inst L junk sg) (transientCore (inst L junk sg) (tzelEval D)
        (interp D) ask) q (toWord ds, C)).ots =
      sign L.chain (D.idPad (D.ident ask)) q.val 0 ds
        (List.ofFn fun i : Fin gV => D.otsKey (D.idPad (D.ident ask)) q.val i.val (D.seed ask)) := by
  have hxs : (List.ofFn fun i : Fin gV =>
      D.otsKey (D.idPad (D.ident ask)) q.val i.val (D.seed ask)).length = gV := List.length_ofFn
  have hsl := sign_length L.chain (D.idPad (D.ident ask)) q.val 0 ds _ (hl.trans hxs.symm)
  apply List.ext_getElem
  · rw [List.length_ofFn, hsl, hl]
  · intro j h1 h2
    have hj : j < gV := by rw [List.length_ofFn] at h1; exact h1
    rw [List.getElem_ofFn, sign_getElem, zero_add]
    have hv := toWord_val ds hr ⟨j, hj⟩
    have hd3 : ds.getD j 0 ≤ 3 := by
      rw [List.getD_eq_getElem _ _ (by rw [hl]; exact hj)]
      exact hr _ (List.getElem_mem _)
    have hx : (List.ofFn fun i : Fin gV =>
        D.otsKey (D.idPad (D.ident ask)) q.val i.val (D.seed ask)).getD j default =
        D.otsKey (D.idPad (D.ident ask)) q.val j (D.seed ask) := by
      rw [List.getD_eq_getElem _ _ (by rw [hxs]; exact hj), List.getElem_ofFn]
    rw [hx]
    show (inst L junk sg).chain (D.idPad (D.ident ask)) q ⟨j, hj⟩ 0 (toWord ds ⟨j, hj⟩)
      (D.otsKey (D.idPad (D.ident ask)) q.val j (D.seed ask)) = _
    rw [hv, chain_eq_iter L junk sg _ q ⟨j, hj⟩ 0 _ _ (by show 0 + ds.getD j 0 ≤ 3; omega)]

/-! ## Strong unforgeability with RFC 8554 key derivation -/

section Security

open ENNReal OracleComp OracleSpec TweakableHash GXMSS.Unforgeability
  GXMSS.Interval.Unforgeability GXMSS.IntervalMerkle GXMSS.Reductions
  GXMSS.Interval.Reductions GXMSS.Interval.Reductions.Chain SyncSignatureAlg
  GXMSS.PRFDerived.Unforgeability

/-- **Strong unforgeability of TzEL's LMS with RFC 8554 key derivation**
(DKKW25 Theorem 1 with PRF-derived keys, instantiated).  Against any
adversary making at most `qs` signing queries (one per epoch), the
probability of a new valid message/signature pair against the scheme whose
`I`, chain starts `x_q[i]` and grinding randomizers `C` are all derived from
`ask` is at most

* the PRF advantage of an explicit distinguisher against `tzelEval`
  (TzEL's derivation, as one keyed function of `ask`), plus
* the six hash-property terms of `Gxmss.tzel_lms_strong_unforgeability`
  (Merkle / chain / encoding target-collision resistance, chain
  undetectability and preimage resistance of the instance).

The identifier distribution of the instance is `idGen D` (a uniform felt,
truncated and padded), which is how a uniform response reads as `I`; the
three sampling laws of the VCV-io theorem then hold by construction.

The verifier of `tzelScheme` is `GXMSS.verify` (`tzelScheme_verify`), so by
`Gxmss.tzel_verify_gxmss` every signature the TzEL verifier accepts is
accepted here, and this bounds forging against the TzEL verifier.

Proof: VCV-io's PRF hop (`adaptive_strong_additive_bound`: the PRF-derived
game is within one PRF advantage of the uniform-start game) followed by
`Gxmss.tzel_lms_strong_unforgeability` for the uniform-start game. -/
theorem tzel_lms_strong_unforgeability_prf [SampleableType F] [DecidableEq F] (L : LmsHashes F)
    (junk : F → Tw → In F → F) (D : LmsKeyDerivation F) (askGen : ProbComp F) (K qs : ℕ)
    (adv : UnforgeableAdversary unifSpec (GXMSS.PublicKey F F)
      (Fin (2 ^ gH)) F (GXMSS.Signature F F gH gV))
    (hqueries : SigningQueryBound qs adv) :
    strongUnforgeableAdvantage (tzelScheme L junk D askGen K) ProbCompRuntime.probComp adv ≤
      (tzelPrf D askGen).prfAdvantage
          (randgenPRFReduction (inst L junk (idGen D)) (enc L (idGen D)) (interp D) K adv) +
        powerOfTwoReductionBound gH gW gV
          (SM_DT_TCR_Advantage (merkleTargetCollisionAdversary (inst L junk (idGen D))
            (enc L (idGen D)) K (Interval.full gH) adv))
          (IncomparableEncoding.TargetCollisionResistance.advantage
            (GXMSS.Interval.Reductions.encodingTargetCollisionReduction
              (inst L junk (idGen D)) (enc L (idGen D)) qs K (Interval.full gH) adv))
          (SM_DT_TCR_Advantage (sameMessageRandomizerChainTargetCollisionReduction
            (inst L junk (idGen D)) (enc L (idGen D)) K (Interval.full gH) adv))
          (SM_DT_TCR_Advantage (chainCutTargetCollisionReduction (inst L junk (idGen D))
            (enc L (idGen D)) K (Interval.full gH) adv))
          (SM_DT_UD_Advantage (chainUndetectabilityReduction (inst L junk (idGen D))
            (enc L (idGen D)) K (Interval.full gH) (by decide) (by decide) adv))
          (SM_DT_PRE_Advantage (chainPreimageReduction (inst L junk (idGen D)) (enc L (idGen D)) K
            (Interval.full gH) (by decide) (by decide) adv)) := by
  have hseed : PublicSeedSamplingLaw (inst L junk (idGen D)) (interp D) := by
    simp only [PublicSeedSamplingLaw, interp, inst, idGen]
  have hstart : ChainStartSamplingLaw (H := F) (interp D) := by
    simp only [ChainStartSamplingLaw, interp, id_map]
  have hretry : RetrySamplingLaw (R := F) (interp D) := by
    simp only [RetrySamplingLaw, interp, id_map]
  exact (adaptive_strong_additive_bound (inst L junk (idGen D)) (enc L (idGen D))
    (tzelPrf D askGen) (interp D) K adv hseed hstart hretry).trans
    (add_le_add_right (tzel_lms_strong_unforgeability L junk (idGen D) K qs adv hqueries) _)

end Security

end Tzel.Spec.GxmssPrf
