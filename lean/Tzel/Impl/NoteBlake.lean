import Tzel.Impl.Blake2sSpec
import Tzel.Impl.LmsBlake
import Tzel.Spec.BreakExtract

/-!
# Impl.NoteBlake — the break bound on RFC BLAKE2s

ROADMAP C1, C2.  The guest's note hashes are RFC 7693 BLAKE2s-256 with a
personalization, masked to 251 bits (B6: `hash*WithIv_spec`, `commitF_spec`).
`maskBytes` is that mask on the 32-byte digest (`toBytes_maskFelt`), and
`blakeT p bs = maskBytes (blake2s p bs)` is the hash a TzEL note hash
assumption is about.  `break_le_blake`: the hash-break probability of the
redirect game is at most the sum of the advantages of four explicit
collision finders for `blakeT` (personalizations `mrklSP__`, `cmmtSP__`,
`ownrSP__`, `sighSP__`; distinct byte strings with one digest) and one
explicit finder of a `sighSP__` input whose digest is a domain-tag felt.
-/

namespace Tzel.Impl.NoteBlake

open Tzel Tzel.Impl Tzel.Blake2s Tzel.Spec Tzel.Spec.BreakExtract Tzel.Spec.CRFinder OracleComp ENNReal
  Tzel.Spec.GxmssBlake

/-! ## The felt mask on bytes -/

theorem byte_mask (w : UInt64) (c : Nat) (hc : c = 56 ∨ c ≤ 48) :
    ((w &&& FELT_HIGH_MASK) >>> UInt64.ofNat c).toUInt8 =
      if c = 56 then (w >>> UInt64.ofNat c).toUInt8 &&& 7 else (w >>> UInt64.ofNat c).toUInt8 := by
  have hM : FELT_HIGH_MASK.toNat = 2 ^ 59 - 1 := by decide
  have hcm : (UInt64.ofNat c).toNat % 64 = c := by
    simp only [UInt64.toNat_ofNat']; omega
  apply UInt8.toNat_inj.mp
  apply Nat.eq_of_testBit_eq; intro i
  split
  · simp only [UInt64.toNat_toUInt8, UInt64.toNat_shiftRight, UInt64.toNat_and, hM, hcm,
      UInt8.toNat_and, Nat.testBit_mod_two_pow, Nat.testBit_shiftRight, Nat.testBit_and,
      Nat.testBit_two_pow_sub_one]
    rename_i h56
    have h7 : (UInt8.toNat 7) = 2 ^ 3 - 1 := rfl
    rw [h7, Nat.testBit_two_pow_sub_one]
    have hc56 : c = 56 := h56
    subst hc56
    by_cases h1 : i < 3
    · have h2 : i < 8 := by omega
      have : 56 + i < 59 := by omega
      simp [h1, h2, this]
    · have : ¬ 56 + i < 59 := by omega
      simp [h1, this]
  · simp only [UInt64.toNat_toUInt8, UInt64.toNat_shiftRight, UInt64.toNat_and, hM, hcm,
      Nat.testBit_mod_two_pow, Nat.testBit_shiftRight, Nat.testBit_and,
      Nat.testBit_two_pow_sub_one]
    rename_i h56
    by_cases h2 : i < 8
    · have : c + i < 59 := by omega
      simp [h2, this]
    · simp [h2]

/-- Clear the top five bits of byte 31 (the felt mask on the byte encoding). -/
def maskBytes (bs : List UInt8) : List UInt8 := bs.set 31 (bs.getD 31 0 &&& 7)

theorem byte_maskFelt (d : Felt) (k : Nat) (hk : k < 32) :
    (maskFelt d).byte k = if k = 31 then d.byte 31 &&& 7 else d.byte k := by
  interval_cases k <;> simp only [Felt.byte, maskFelt, Nat.reduceDiv, Nat.reduceMod, Nat.reduceMul,
    Nat.reduceEqDiff, ite_false, ite_true] <;> first
    | rfl
    | exact byte_mask d.w3 _ (by norm_num)

theorem toBytes_maskFelt (d : Felt) : (maskFelt d).toBytes = maskBytes d.toBytes := by
  apply List.ext_getElem
  · simp [maskBytes, Felt.toBytes_length]
  · intro k h1 h2
    simp only [Felt.toBytes_length] at h1
    simp only [maskBytes, List.getElem_set, Felt.toBytes, List.getElem_map, List.getElem_range,
      byte_maskFelt d k h1, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range
      (show 31 < 32 by omega), Option.map_some, Option.getD_some]
    split <;> simp_all [eq_comm]

/-! ## The note hashes as truncated RFC BLAKE2s -/

/-- RFC 7693 BLAKE2s-256, personalization `p`, masked to 251 bits. -/
def blakeT (p : List UInt8) (bs : List UInt8) : List UInt8 :=
  maskBytes (Spec.Blake2s.blake2s [] [] p 32 bs)

def pMerkle : List UInt8 := "mrklSP__".toUTF8.toList
def pCommit : List UInt8 := "cmmtSP__".toUTF8.toList
def pOwner : List UInt8 := "ownrSP__".toUTF8.toList
def pSigh : List UInt8 := "sighSP__".toUTF8.toList

theorem merkle_bytes (a b : Felt) : (hash2Merkle a b).toBytes = blakeT pMerkle (a.toBytes ++ b.toBytes) := by
  obtain ⟨d, hd, hb⟩ := hash2WithIv_spec pMerkle a b
  rw [hash2Merkle, guest_ivs.2.1, ← pMerkle, hd, toBytes_maskFelt, hb]; rfl

theorem sigh_bytes (a b : Felt) : (sighashFold a b).toBytes = blakeT pSigh (a.toBytes ++ b.toBytes) := by
  obtain ⟨d, hd, hb⟩ := hash2WithIv_spec pSigh a b
  rw [sighashFold, guest_ivs.2.2.2.2.2.2, ← pSigh, hd, toBytes_maskFelt, hb]; rfl

theorem owner_bytes (a b c : Felt) :
    (ownerTag a b c).toBytes = blakeT pOwner (a.toBytes ++ b.toBytes ++ c.toBytes) := by
  obtain ⟨d, hd, hb⟩ := hash3WithIv_spec pOwner a b c
  rw [ownerTag, guest_ivs.2.2.2.2.2.1, ← pOwner, hd, toBytes_maskFelt, hb]; rfl

theorem commit_bytes (a b c d e : Felt) :
    (commitF a b c d e).toBytes =
      blakeT pCommit (a.toBytes ++ b.toBytes ++ c.toBytes ++ d.toBytes ++ e.toBytes) := by
  obtain ⟨x, hx, hb⟩ := commitF_spec a b c d e
  rw [hx, toBytes_maskFelt, hb]; rfl

/-! ## Encodings -/

def enc2 (x : Felt × Felt) : List UInt8 := x.1.toBytes ++ x.2.toBytes
def enc3 (x : Felt × Felt × Felt) : List UInt8 := x.1.toBytes ++ x.2.1.toBytes ++ x.2.2.toBytes
def enc5 (x : Felt × Felt × Felt × Felt × Felt) : List UInt8 :=
  x.1.toBytes ++ x.2.1.toBytes ++ x.2.2.1.toBytes ++ x.2.2.2.1.toBytes ++ x.2.2.2.2.toBytes

theorem app_inj {a b : Felt} {xs ys : List UInt8} (h : xs ++ a.toBytes = ys ++ b.toBytes)
    (hl : xs.length = ys.length) : xs = ys ∧ a = b := by
  obtain ⟨h1, h2⟩ := List.append_inj h hl
  exact ⟨h1, Tzel.Impl.LmsBlake.toBytes_injective h2⟩

theorem enc2_injective : Function.Injective enc2 := by
  rintro ⟨a, b⟩ ⟨c, d⟩ h
  simp only [enc2] at h
  obtain ⟨h1, h2⟩ := app_inj (xs := a.toBytes) (ys := c.toBytes) h (by simp [Felt.toBytes_length])
  rw [Tzel.Impl.LmsBlake.toBytes_injective h1, h2]

theorem enc3_injective : Function.Injective enc3 := by
  rintro ⟨a, b, c⟩ ⟨a', b', c'⟩ h
  simp only [enc3] at h
  obtain ⟨h1, h3⟩ := app_inj (xs := a.toBytes ++ b.toBytes) h (by simp [Felt.toBytes_length])
  obtain ⟨h1, h2⟩ := app_inj (xs := a.toBytes) h1 (by simp [Felt.toBytes_length])
  rw [Tzel.Impl.LmsBlake.toBytes_injective h1, h2, h3]

theorem enc5_injective : Function.Injective enc5 := by
  rintro ⟨a, b, c, d, e⟩ ⟨a', b', c', d', e'⟩ h
  simp only [enc5] at h
  obtain ⟨h1, h5⟩ := app_inj (xs := a.toBytes ++ b.toBytes ++ c.toBytes ++ d.toBytes) h
    (by simp [Felt.toBytes_length])
  obtain ⟨h1, h4⟩ := app_inj (xs := a.toBytes ++ b.toBytes ++ c.toBytes) h1 (by simp [Felt.toBytes_length])
  obtain ⟨h1, h3⟩ := app_inj (xs := a.toBytes ++ b.toBytes) h1 (by simp [Felt.toBytes_length])
  obtain ⟨h1, h2⟩ := app_inj (xs := a.toBytes) h1 (by simp [Felt.toBytes_length])
  rw [Tzel.Impl.LmsBlake.toBytes_injective h1, h2, h3, h4, h5]

/-! ## Finders on bytes -/

/-- Re-encode a finder's outputs. -/
def _root_.Tzel.Spec.CRFinder.CRFinder.map {X X' : Type} (enc : X → X') (A : CRFinder X) : CRFinder X' :=
  ⟨(fun p => (enc p.1, enc p.2)) <$> A.find⟩

theorem finder_map_le {X X' Y Y' : Type} [DecidableEq X] [DecidableEq X'] [DecidableEq Y]
    [DecidableEq Y'] (H : X → Y) (H' : X' → Y') (enc : X → X') (henc : Function.Injective enc)
    (h : ∀ x y, H x = H y → H' (enc x) = H' (enc y)) (A : CRFinder X) :
    crFinderAdvantage H A ≤ crFinderAdvantage H' (A.map enc) := by
  unfold crFinderAdvantage crFinderExperiment CRFinder.map
  rw [Functor.map_map]
  apply evalDist_map_true_le
  intro p _ hp
  simp only [decide_eq_true_eq] at hp ⊢
  exact ⟨fun e => hp.1 (henc e), h _ _ hp.2⟩

/-- A tag-hit finder on bytes: a `sighSP__` input whose digest is the byte
encoding of a domain tag. -/
noncomputable def tagHitBytesAdvantage (A : CRFinder (List UInt8)) : ℝ≥0∞ :=
  𝒟[(fun p => decide (blakeT pSigh p.1 ∈ (tags notePrims).map Felt.toBytes)) <$> A.find] {true}

/-- The byte tag-hit finder of a felt tag-hit finder. -/
def tagBytesFinder (A : TagFinder Felt) : CRFinder (List UInt8) :=
  ⟨(fun p => (enc2 p, enc2 p)) <$> A.find⟩

theorem tag_le_bytes (A : TagFinder Felt) :
    tagHitAdvantage notePrims A ≤ tagHitBytesAdvantage (tagBytesFinder A) := by
  unfold tagHitAdvantage tagHitBytesAdvantage tagBytesFinder
  rw [Functor.map_map]
  apply evalDist_map_true_le
  rintro ⟨a, b⟩ _ hp
  simp only [decide_eq_true_eq] at hp ⊢
  rw [enc2, ← sigh_bytes]
  exact List.mem_map_of_mem hp

variable [SampleableType Felt]
  (alg : SyncSignatureAlg ProbComp Felt (Theft.PK Felt) (GXMSS.SecretKey Felt Felt Gxmss.gH Gxmss.gV)
    (Theft.Sig Felt) Theft.Ep)
  (A : Redirect.RedirectAdversary Felt)

/-- **The break bound on RFC BLAKE2s**: the guest's hash-break probability
is at most the advantages of four explicit collision finders for truncated
personalized BLAKE2s and one explicit tag-hit finder. -/
theorem break_le_blake (L : LmsHashes Felt) :
    𝒟[Redirect.breakExperiment notePrims L alg A] {true} ≤
      crFinderAdvantage (blakeT pMerkle) ((breakFinder notePrims alg A selMerkle).map enc2) +
      crFinderAdvantage (blakeT pCommit) ((breakFinder notePrims alg A selCommit).map enc5) +
      crFinderAdvantage (blakeT pOwner) ((breakFinder notePrims alg A selOwner).map enc3) +
      crFinderAdvantage (blakeT pSigh) ((breakFinder notePrims alg A selSigh).map enc2) +
      tagHitBytesAdvantage (tagBytesFinder (breakTagFinder notePrims alg A)) := by
  refine (break_le_finders notePrims alg A L Felt.ofU64_injective).trans ?_
  gcongr
  · exact finder_map_le _ _ _ enc2_injective (fun x y h => by
      simp only [enc2, ← merkle_bytes]; exact congrArg _ h) _
  · exact finder_map_le _ _ _ enc5_injective (fun x y h => by
      simp only [enc5, ← commit_bytes]; exact congrArg _ h) _
  · exact finder_map_le _ _ _ enc3_injective (fun x y h => by
      simp only [enc3, ← owner_bytes]; exact congrArg _ h) _
  · exact finder_map_le _ _ _ enc2_injective (fun x y h => by
      simp only [enc2, ← sigh_bytes]; exact congrArg _ h) _
  · exact tag_le_bytes _

end Tzel.Impl.NoteBlake
