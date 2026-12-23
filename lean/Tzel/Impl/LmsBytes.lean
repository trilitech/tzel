import Tzel.Impl.LmsBlake
import Tzel.Spec.LmsGxmssBlake

/-!
# Impl.LmsBytes — the guest's LMS hash inputs are an injective byte layout

ROADMAP B4.  Every LMS hash call of the guest is plain BLAKE2s-256
(`hashBytes`) of a fixed-width byte string
`I (16) || u32str(q) || u16str(i or D_*) || [u8str(j)] || payload`.
`siteBytes I t x` is that byte string for a (prefix, payload) pair of
`guestB` that TzEL hashes (with the prefix in the range the RFC encodings can
represent), and `none` otherwise.  `guestB_eval_bytes`: `guestB` is
`hashBytes ∘ siteBytes` there.  `siteBytes_injective`: under one `I`, distinct
pairs have distinct byte strings.  Hence `guestB_collision_bytes`: a collision
of `guestB` at such pairs is a BLAKE2s collision on distinct inputs.

The word-to-byte facts are proved bit by bit (`BitVec` extensionality; no
`bv_decide`).
-/

namespace Tzel.Impl.LmsBytes

open Tzel Tzel.Blake2s Tzel.Impl Tzel.Spec Tzel.Spec.Gxmss Tzel.Spec.GxmssBlake Tzel.Impl.LmsBlake

def b8 (w : UInt64) : List UInt8 := wordsToBytes [w]

theorem b8_eq (w : UInt64) : b8 w = [(w >>> 0).toUInt8, (w >>> 8).toUInt8, (w >>> 16).toUInt8,
    (w >>> 24).toUInt8, (w >>> 32).toUInt8, (w >>> 40).toUInt8, (w >>> 48).toUInt8, (w >>> 56).toUInt8] := by
  simp [b8, wordsToBytes, List.range_succ]

theorem byte_ext {a b : UInt8} (h : ∀ i < 8, a.toBitVec.getLsbD i = b.toBitVec.getLsbD i) : a = b := by
  apply UInt8.toBitVec_inj.mp
  ext i hi
  simpa [BitVec.getLsbD_eq_getElem hi] using h i hi

theorem hi_bits48 {h : UInt64} (hh : h >>> 48 = 0) :
    ∀ i (hi : i < 64), 48 ≤ i → h.toBitVec[i] = false := by
  intro i hi h48
  have := congrArg (fun w : UInt64 => w.toBitVec.getLsbD (i - 48)) hh
  simp at this
  rwa [show 48 + (i - 48) = i by omega, BitVec.getLsbD_eq_getElem hi] at this

theorem hi_bits56 {h : UInt64} (hh : h >>> 56 = 0) :
    ∀ i (hi : i < 64), 56 ≤ i → h.toBitVec[i] = false := by
  intro i hi h56
  have := congrArg (fun w : UInt64 => w.toBitVec.getLsbD (i - 56)) hh
  simp at this
  rwa [show 56 + (i - 56) = i by omega, BitVec.getLsbD_eq_getElem hi] at this

theorem gB (x y : UInt64) : b8 (x >>> 16 ||| y <<< 48) = (b8 x).drop 2 ++ (b8 y).take 2 := by
  simp only [b8_eq, List.drop, List.take, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp

theorem gA (h y : UInt64) (hh : h >>> 48 = 0) : b8 (h ||| y <<< 48) = (b8 h).take 6 ++ (b8 y).take 2 := by
  have hb := hi_bits48 hh
  simp only [b8_eq, List.drop, List.take, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp [hb]

theorem gC (x : UInt64) : b8 (x >>> 16) = (b8 x).drop 2 ++ [0, 0] := by
  simp only [b8_eq, List.drop, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp

theorem gD (h y : UInt64) (hh : h >>> 56 = 0) : b8 (h ||| y <<< 56) = (b8 h).take 7 ++ (b8 y).take 1 := by
  have hb := hi_bits56 hh
  simp only [b8_eq, List.take, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp [hb]

theorem gE (x y : UInt64) : b8 (x >>> 8 ||| y <<< 56) = (b8 x).drop 1 ++ (b8 y).take 1 := by
  simp only [b8_eq, List.drop, List.take, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp

theorem gF (x : UInt64) : b8 (x >>> 8) = (b8 x).drop 1 ++ [0] := by
  simp only [b8_eq, List.drop, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp

theorem gJ (h j : UInt64) (hh : h >>> 48 = 0) (hj : j >>> 8 = 0) :
    b8 (h ||| j <<< 48) = (b8 h).take 6 ++ [j.toUInt8, 0] := by
  have hb := hi_bits48 hh
  have hjb : ∀ i (hi : i < 64), 8 ≤ i → j.toBitVec[i] = false := by
    intro i hi h8
    have := congrArg (fun w : UInt64 => w.toBitVec.getLsbD (i - 8)) hj
    simp at this
    rwa [show 8 + (i - 8) = i by omega, BitVec.getLsbD_eq_getElem hi] at this
  simp only [b8_eq, List.take, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp [hb, hjb]

theorem header_hi (a : UInt32) (b : UInt64) : headerWord a b >>> 48 = 0 := by
  apply UInt64.toBitVec_inj.mp
  ext i hi
  simp [headerWord]
  interval_cases i <;> simp

def b4 (x : UInt32) : List UInt8 := [(x >>> 0).toUInt8, (x >>> 8).toUInt8, (x >>> 16).toUInt8, (x >>> 24).toUInt8]
def b2 (x : UInt16) : List UInt8 := [(x >>> 0).toUInt8, (x >>> 8).toUInt8]

theorem b8_header (a : UInt32) (b : UInt64) :
    (b8 (headerWord a b)).take 6 = b4 (swap32 a) ++ b2 (swap16 b.toUInt16) := by
  simp only [b8_eq, b4, b2, List.take, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp [headerWord, -swap32, -swap16] <;> interval_cases i <;> simp

theorem b4_inj {x y : UInt32} (h : b4 x = b4 y) : x = y := by
  simp only [b4, List.cons.injEq, and_true] at h
  obtain ⟨h0, h1, h2, h3⟩ := h
  apply UInt32.toBitVec_inj.mp
  ext i hi
  have key := fun (k : Nat) (e : (x >>> UInt32.ofNat (8 * (i / 8))).toUInt8 = (y >>> UInt32.ofNat (8 * (i / 8))).toUInt8) =>
    congrArg (fun z : UInt8 => z.toBitVec.getLsbD (i % 8)) e
  have hk : i / 8 = 0 ∨ i / 8 = 1 ∨ i / 8 = 2 ∨ i / 8 = 3 := by omega
  rcases hk with hk | hk | hk | hk
  · have := key 0 (by rw [hk]; exact h0); simp [hk] at this
    rw [show i % 8 = i by omega, BitVec.getLsbD_eq_getElem, BitVec.getLsbD_eq_getElem] at this
    simpa [show i < 8 by omega] using this
  · have := key 1 (by rw [hk]; exact h1); simp [hk] at this
    rw [show 8 + i % 8 = i by omega, BitVec.getLsbD_eq_getElem, BitVec.getLsbD_eq_getElem] at this
    simpa [show i % 8 < 8 by omega] using this
  · have := key 2 (by rw [hk]; exact h2); simp [hk] at this
    rw [show 16 + i % 8 = i by omega, BitVec.getLsbD_eq_getElem, BitVec.getLsbD_eq_getElem] at this
    simpa [show i % 8 < 8 by omega] using this
  · have := key 3 (by rw [hk]; exact h3); simp [hk] at this
    rw [show 24 + i % 8 = i by omega, BitVec.getLsbD_eq_getElem, BitVec.getLsbD_eq_getElem] at this
    simpa [show i % 8 < 8 by omega] using this

theorem swap32_swap32 (a : UInt32) : swap32 (swap32 a) = a := by
  apply UInt32.toBitVec_inj.mp
  ext i hi
  simp [swap32]
  interval_cases i <;> simp

theorem swap16_swap16 (a : UInt16) : swap16 (swap16 a) = a := by
  apply UInt16.toBitVec_inj.mp
  ext i hi
  simp [swap16]
  interval_cases i <;> simp

theorem b2_inj {x y : UInt16} (h : b2 x = b2 y) : x = y := by
  simp only [b2, List.cons.injEq, and_true] at h
  obtain ⟨h0, h1⟩ := h
  apply UInt16.toBitVec_inj.mp
  ext i hi
  have hk : i < 8 ∨ 8 ≤ i := by omega
  rcases hk with hk | hk
  · have := congrArg (fun z : UInt8 => z.toBitVec.getLsbD i) h0; simp at this
    simpa [hk, BitVec.getLsbD_eq_getElem hi] using this
  · have := congrArg (fun z : UInt8 => z.toBitVec.getLsbD (i - 8)) h1; simp at this
    rw [show 8 + (i - 8) = i by omega] at this
    simpa [show i - 8 < 8 by omega, BitVec.getLsbD_eq_getElem hi] using this

theorem b8_length (w : UInt64) : (b8 w).length = 8 := by simp [b8_eq]

theorem wordsToBytes_cons (w : UInt64) (l : List UInt64) :
    wordsToBytes (w :: l) = b8 w ++ wordsToBytes l := by
  simp [wordsToBytes, b8]

theorem wordsToBytes_append (l l' : List UInt64) :
    wordsToBytes (l ++ l') = wordsToBytes l ++ wordsToBytes l' := by
  simp [wordsToBytes]

theorem toBytes_eq (a : Felt) : a.toBytes = b8 a.w0 ++ b8 a.w1 ++ b8 a.w2 ++ b8 a.w3 := by
  simp [Felt.toBytes, List.range_succ, Felt.byte, b8_eq]

theorem toBytes_length (a : Felt) : a.toBytes.length = 32 := by simp [Felt.toBytes]

theorem wordsToBytes_nil : wordsToBytes [] = [] := rfl

theorem take6_drop2 (w : UInt64) : ((b8 w).drop 2 ++ [0, 0]).take 6 = (b8 w).drop 2 := by
  simp [b8_eq]

theorem td {α : Type} (xs rest : List α) (n : Nat) : xs.take n ++ (xs.drop n ++ rest) = xs ++ rest := by
  rw [← List.append_assoc, List.take_append_drop]

theorem shr16_hi (x : UInt64) : x >>> 16 >>> 48 = 0 := by
  apply UInt64.toNat_inj.mp
  simp only [UInt64.toNat_shiftRight, UInt64.toNat_zero]
  have := x.toNat_lt
  simp only [Nat.shiftRight_eq_div_pow]
  norm_num
  omega

theorem b8_lo6 (c : UInt64) (hc : c >>> 48 = 0) : b8 c = (b8 c).take 6 ++ [0, 0] := by
  have hb := hi_bits48 hc
  simp only [b8_eq, List.take, List.cons_append, List.nil_append, List.cons.injEq, and_true, true_and]
  refine ⟨?_, ?_⟩ <;> apply byte_ext <;> intro i hi <;>
    simp <;> interval_cases i <;> simp [hb]

theorem phase6_bytes (h : UInt64) (a : Felt) (hh : h >>> 48 = 0) :
    wordsToBytes (phase6 h a) = (b8 h).take 6 ++ a.toBytes ++ [0, 0] := by
  simp only [phase6, wordsToBytes_cons, gA h _ hh, gB, gC, toBytes_eq, List.append_assoc, td,
    wordsToBytes_nil, List.append_nil]

theorem take_left_len {α : Type} (xs ys : List α) (n : Nat) (h : xs.length = n) :
    (xs ++ ys).take n = xs := by
  subst h; exact List.take_left

theorem lmsHash54_bytes (id : LmsId) (h : UInt64) (a : Felt) (hh : h >>> 48 = 0) :
    lmsHash54 id h a = hashBytes (b8 id.1 ++ b8 id.2 ++ (b8 h).take 6 ++ a.toBytes) := by
  unfold lmsHash54 hashPrefix
  rw [List.cons_append, List.cons_append, List.nil_append, wordsToBytes_cons, wordsToBytes_cons,
    phase6_bytes h a hh]
  congr 1

theorem lmsHash86_bytes (id : LmsId) (h : UInt64) (a b : Felt) (hh : h >>> 48 = 0) :
    lmsHash86 id h a b = hashBytes (b8 id.1 ++ b8 id.2 ++ (b8 h).take 6 ++ a.toBytes ++ b.toBytes) := by
  unfold lmsHash86 hashPrefix
  simp only [phase6, List.getD_cons_succ, List.getD_cons_zero, List.take, List.cons_append,
    List.nil_append]
  have h3 := shr16_hi a.w3
  have e : wordsToBytes ((h ||| a.w0 <<< 48) :: (a.w0 >>> 16 ||| a.w1 <<< 48) ::
      (a.w1 >>> 16 ||| a.w2 <<< 48) :: (a.w2 >>> 16 ||| a.w3 <<< 48) ::
      phase6 (a.w3 >>> 16) b) = (b8 h).take 6 ++ a.toBytes ++ b.toBytes ++ [0, 0] := by
    rw [wordsToBytes_cons, wordsToBytes_cons, wordsToBytes_cons, wordsToBytes_cons,
      phase6_bytes _ b h3, gA h _ hh, gB, gB, gB, gC]
    simp only [toBytes_eq, List.append_assoc, take6_drop2, td]
  rw [wordsToBytes_cons, wordsToBytes_cons]
  unfold phase6 at e
  rw [e]
  congr 1

theorem pblcBody_bytes (zs : List Felt) : ∀ c : UInt64, c >>> 48 = 0 →
    wordsToBytes (pblcBody c zs) = (b8 c).take 6 ++ zs.flatMap Felt.toBytes ++ [0, 0] := by
  induction zs with
  | nil =>
    intro c hc
    simp only [pblcBody, wordsToBytes_cons, wordsToBytes_nil, List.append_nil, List.flatMap_nil]
    exact b8_lo6 c hc
  | cons z zs ih =>
    intro c hc
    simp only [pblcBody, phase6, List.take, List.getD_cons_succ, List.getD_cons_zero,
      List.cons_append, List.nil_append, wordsToBytes_cons, ih _ (shr16_hi z.w3), gA c _ hc, gB,
      gC, take6_drop2, List.flatMap_cons, toBytes_eq, List.append_assoc, td]

theorem flatMap_toBytes_length (zs : List Felt) : (zs.flatMap Felt.toBytes).length = 32 * zs.length := by
  induction zs with
  | nil => simp
  | cons z zs ih => simp [List.flatMap_cons, toBytes_length, ih]; ring

theorem pblcHash_bytes (id : LmsId) (q : UInt32) (zs : List Felt) (hz : zs.length = 133) :
    pblcHash id q zs = hashBytes (b8 id.1 ++ b8 id.2 ++ (b8 (headerWord q D_PBLC)).take 6 ++
      zs.flatMap Felt.toBytes) := by
  unfold pblcHash hashPrefix pblcWords
  rw [List.cons_append, List.cons_append, List.nil_append, wordsToBytes_cons, wordsToBytes_cons,
    pblcBody_bytes zs _ (header_hi _ _)]
  congr 1
  simp only [← List.append_assoc]
  exact take_left_len _ _ _ (by
    simp only [List.length_append, b8_length, List.length_take, flatMap_toBytes_length, hz]; rfl)

theorem u32_shr8 (j : UInt32) (hj : j.toNat < 256) : j.toUInt64 >>> 8 = 0 := by
  apply UInt64.toNat_inj.mp
  simp only [UInt64.toNat_shiftRight, UInt64.toNat_zero, UInt32.toNat_toUInt64,
    Nat.shiftRight_eq_div_pow]
  norm_num
  omega

theorem or_hi56 (h j : UInt64) (hh : h >>> 48 = 0) (hj : j >>> 8 = 0) : (h ||| j <<< 48) >>> 56 = 0 := by
  have hb := hi_bits48 hh
  have hjb : ∀ i (hi : i < 64), 8 ≤ i → j.toBitVec[i] = false := by
    intro i hi h8
    have := congrArg (fun w : UInt64 => w.toBitVec.getLsbD (i - 8)) hj
    simp at this
    rwa [show 8 + (i - 8) = i by omega, BitVec.getLsbD_eq_getElem hi] at this
  apply UInt64.toBitVec_inj.mp
  ext i hi
  simp
  constructor
  · rcases lt_or_ge (56 + i) 64 with hl | hl
    · rw [BitVec.getLsbD_eq_getElem hl]; exact hb _ hl (by omega)
    · exact BitVec.getLsbD_of_ge _ _ hl
  · intro hl _
    rw [BitVec.getLsbD_eq_getElem (by omega)]; exact hjb _ (by omega) (by omega)

theorem chainStep_bytes (id : LmsId) (q : UInt32) (i : UInt16) (j : UInt32) (tmp : Felt)
    (hj : j.toNat < 256) :
    chainStep id q i j tmp = hashBytes (b8 id.1 ++ b8 id.2 ++ (b8 (headerWord q i.toUInt64)).take 6 ++
      [j.toUInt64.toUInt8] ++ tmp.toBytes) := by
  have hq := header_hi q i.toUInt64
  have hj8 := u32_shr8 j hj
  unfold chainStep hashPrefix
  simp only [wordsToBytes_cons, wordsToBytes_nil, List.append_nil,
    gD _ _ (or_hi56 _ _ hq hj8), gJ _ _ hq hj8, gE, gF, toBytes_eq]
  congr 1

/-! ## The sites -/

/-- `I` as the first 16 bytes of every LMS hash input. -/
def idB (I : Felt) : List UInt8 := b8 I.w0 ++ b8 I.w1

/-- The 6-byte header `u32str(a) || u16str(b)`. -/
def hdr (a : UInt32) (b : UInt64) : List UInt8 := (b8 (headerWord a b)).take 6

/-- The bytes BLAKE2s hashes at a (prefix, payload) pair TzEL uses. -/
def siteBytes (I : Felt) : BTw → BIn Felt → Option (List UInt8)
  | .chain q i j, .inl (.digest y) =>
      if q < 2 ^ 32 ∧ i < 2 ^ 16 ∧ j < 2 ^ 8 then
        some (idB I ++ hdr q.toUInt32 i.toUInt16.toUInt64 ++ [j.toUInt32.toUInt64.toUInt8] ++ y.toBytes)
      else none
  | .mesg q, .inl (.pair C m) =>
      if q < 2 ^ 32 then some (idB I ++ hdr q.toUInt32 D_MESG ++ C.toBytes ++ m.toBytes) else none
  | .pblc q, .inl (.vec v) =>
      if q < 2 ^ 32 then some (idB I ++ hdr q.toUInt32 D_PBLC ++ (List.ofFn v).flatMap Felt.toBytes)
      else none
  | .leaf r, .inr k => if r < 2 ^ 32 then some (idB I ++ hdr r.toUInt32 D_LEAF ++ k.toBytes) else none
  | .intr r, .inl (.pair l r') =>
      if r < 2 ^ 32 then some (idB I ++ hdr r.toUInt32 D_INTR ++ l.toBytes ++ r'.toBytes) else none
  | _, _ => none

/-! ## The guest's calls are BLAKE2s of the site bytes -/

theorem chainF_bytes (I : Felt) (q i j : Nat) (y : Felt) (hq : q < 2 ^ 32) (hi : i < 2 ^ 16)
    (hj : j < 2 ^ 8) :
    chainF I q i j y = hashBytes (idB I ++ hdr q.toUInt32 i.toUInt16.toUInt64 ++
      [j.toUInt32.toUInt64.toUInt8] ++ y.toBytes) := by
  show chainStep _ _ _ _ _ = _
  rw [chainStep_bytes _ _ _ _ _ (by simp; omega)]
  rfl

theorem mesg_bytes (I : Felt) (q : Nat) (C m : Felt) :
    lmsPrims.mesg I q C m = hashBytes (idB I ++ hdr q.toUInt32 D_MESG ++ C.toBytes ++ m.toBytes) := by
  show lmsHash86 _ _ _ _ = _
  rw [lmsHash86_bytes _ _ _ _ (header_hi _ _)]
  rfl

theorem pblc_bytes (I : Felt) (q : Nat) (v : Fin gV → Felt) :
    lmsPrims.pblc I q (List.ofFn v) =
      hashBytes (idB I ++ hdr q.toUInt32 D_PBLC ++ (List.ofFn v).flatMap Felt.toBytes) := by
  show pblcHash _ _ _ = _
  rw [pblcHash_bytes _ _ _ List.length_ofFn]
  rfl

theorem leaf_bytes (I : Felt) (r : Nat) (k : Felt) :
    lmsPrims.leaf I r k = hashBytes (idB I ++ hdr r.toUInt32 D_LEAF ++ k.toBytes) := by
  show lmsHash54 _ _ _ = _
  rw [lmsHash54_bytes _ _ _ (header_hi _ _)]
  rfl

theorem intr_bytes (I : Felt) (r : Nat) (l r' : Felt) :
    lmsPrims.intr I r l r' = hashBytes (idB I ++ hdr r.toUInt32 D_INTR ++ l.toBytes ++ r'.toBytes) := by
  show lmsHash86 _ _ _ _ = _
  rw [lmsHash86_bytes _ _ _ _ (header_hi _ _)]
  rfl

/-! ## Injectivity -/

theorem idB_length (I : Felt) : (idB I).length = 16 := by simp [idB, b8_length]

theorem hdr_length (a : UInt32) (b : UInt64) : (hdr a b).length = 6 := by simp [hdr, b8_length]

theorem hdr_inj {a a' : UInt32} {b b' : UInt64} (h : hdr a b = hdr a' b') :
    a = a' ∧ b.toUInt16 = b'.toUInt16 := by
  simp only [hdr, b8_header] at h
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp [b4])
  refine ⟨?_, ?_⟩
  · have := congrArg swap32 (b4_inj h1); rwa [swap32_swap32, swap32_swap32] at this
  · have := congrArg swap16 (b2_inj h2); rwa [swap16_swap16, swap16_swap16] at this

theorem flat_inj : ∀ (l l' : List Felt), l.length = l'.length →
    l.flatMap Felt.toBytes = l'.flatMap Felt.toBytes → l = l'
  | [], [], _, _ => rfl
  | a :: l, a' :: l', hl, h => by
    simp only [List.flatMap_cons] at h
    obtain ⟨h1, h2⟩ := List.append_inj h (by simp [toBytes_length])
    rw [toBytes_injective h1, flat_inj l l' (by simpa using hl) h2]

theorem toUInt32_inj {q q' : Nat} (hq : q < 2 ^ 32) (hq' : q' < 2 ^ 32)
    (h : q.toUInt32 = q'.toUInt32) : q = q' := by
  have := congrArg UInt32.toNat h
  simp at this
  omega

theorem toUInt16_inj {q q' : Nat} (hq : q < 2 ^ 16) (hq' : q' < 2 ^ 16)
    (h : q.toUInt16.toUInt64.toUInt16 = q'.toUInt16.toUInt64.toUInt16) : q = q' := by
  have := congrArg UInt16.toNat h
  simp at this
  omega

theorem toUInt8_inj {q q' : Nat} (hq : q < 2 ^ 8) (hq' : q' < 2 ^ 8)
    (h : q.toUInt32.toUInt64.toUInt8 = q'.toUInt32.toUInt64.toUInt8) : q = q' := by
  have := congrArg UInt8.toNat h
  simp at this
  omega

theorem strip {I : Felt} {a a' : UInt32} {b b' : UInt64} {P P' : List UInt8}
    (h : idB I ++ (hdr a b ++ P) = idB I ++ (hdr a' b' ++ P')) :
    a' = a ∧ b'.toUInt16 = b.toUInt16 ∧ P' = P := by
  have h1 := List.append_cancel_left h
  obtain ⟨h2, h3⟩ := List.append_inj h1 (by simp [hdr_length])
  obtain ⟨e1, e2⟩ := hdr_inj h2
  exact ⟨e1.symm, e2.symm, h3.symm⟩

theorem pair_inj {a b a' b' : Felt} (h : a.toBytes ++ b.toBytes = a'.toBytes ++ b'.toBytes) :
    a = a' ∧ b = b' := by
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp [toBytes_length])
  exact ⟨toBytes_injective h1, toBytes_injective h2⟩

/-- **The byte layout is injective**: under one `I`, two (prefix, payload)
pairs TzEL hashes with the same BLAKE2s input are equal. -/
theorem siteBytes_injective (I : Felt) {t t' : BTw} {x x' : BIn Felt} {bs : List UInt8}
    (h1 : siteBytes I t x = some bs) (h2 : siteBytes I t' x' = some bs) : t = t' ∧ x = x' := by
  rcases t with ⟨q, i, j⟩ | q | q | r | r | ⟨z, t⟩ <;> rcases x with ((y | ⟨l, r'⟩ | v) | k) <;>
    simp only [siteBytes, reduceCtorEq] at h1
  all_goals (split_ifs at h1 with hc; cases h1)
  all_goals
    rcases t' with ⟨q', i', j'⟩ | q' | q' | r'' | r'' | ⟨z', t'⟩ <;>
      rcases x' with ((y' | ⟨l', r'''⟩ | v') | k') <;>
      simp only [siteBytes, reduceCtorEq] at h2
  all_goals (split_ifs at h2 with hc'; have E := Option.some.inj h2)
  all_goals try (have hl := congrArg List.length E
                 simp only [List.length_append, idB_length, hdr_length, toBytes_length,
                   flatMap_toBytes_length, List.length_ofFn, List.length_singleton, gV] at hl
                 omega)
  all_goals simp only [List.append_assoc] at E
  all_goals obtain ⟨ea, eb, eP⟩ := strip E
  · obtain ⟨ej, ey⟩ := List.cons.inj (show _ :: _ = _ :: _ from eP)
    refine ⟨?_, by rw [toBytes_injective ey]⟩
    rw [toUInt32_inj hc.1 hc'.1 ea, toUInt16_inj hc.2.1 hc'.2.1 eb,
      toUInt8_inj hc.2.2 hc'.2.2 ej]
  · obtain ⟨e1, e2⟩ := pair_inj eP
    rw [toUInt32_inj hc hc' ea, e1, e2]; exact ⟨rfl, rfl⟩
  · exact absurd eb (by decide)
  · have hv := flat_inj _ _ (by rw [List.length_ofFn, List.length_ofFn]) eP
    rw [toUInt32_inj hc hc' ea, List.ofFn_injective hv]; exact ⟨rfl, rfl⟩
  · rw [toUInt32_inj hc hc' ea, toBytes_injective eP]; exact ⟨rfl, rfl⟩
  · exact absurd eb (by decide)
  · obtain ⟨e1, e2⟩ := pair_inj eP
    rw [toUInt32_inj hc hc' ea, e1, e2]; exact ⟨rfl, rfl⟩

/-! ## The guest's hash, total -/

/-- Bytes for the pairs TzEL never hashes: 4300 zero bytes, a shape tag and
the payload.  Longer than any site string, and injective in the payload. -/
def junkBytes : BIn Felt → List UInt8
  | .inl (.digest y) => List.replicate 4300 0 ++ 0 :: y.toBytes
  | .inl (.pair a b) => List.replicate 4300 0 ++ 1 :: (a.toBytes ++ b.toBytes)
  | .inl (.vec v) => List.replicate 4300 0 ++ 2 :: (List.ofFn v).flatMap Felt.toBytes
  | .inr k => List.replicate 4300 0 ++ 3 :: k.toBytes

/-- The BLAKE2s input of the guest's hash at every pair. -/
def allBytes (I : Felt) (t : BTw) (x : BIn Felt) : List UInt8 :=
  (siteBytes I t x).getD (junkBytes x)

/-- **The guest's LMS hash** as one domain-separated tweakable hash: plain
BLAKE2s-256 of `allBytes`.  At every pair TzEL hashes this is the guest's
call (`chainF_bytes`, …); elsewhere it is BLAKE2s of a disjoint junk string. -/
def guestB (sg : ProbComp Felt) : TweakableHash Felt BTw (BIn Felt) Felt :=
  ⟨sg, fun I t x => hashBytes (allBytes I t x)⟩

theorem siteBytes_length_le (I : Felt) (t : BTw) (x : BIn Felt) (bs : List UInt8)
    (h : siteBytes I t x = some bs) : bs.length ≤ 4278 := by
  rcases t with ⟨q, i, j⟩ | q | q | r | r | ⟨z, t⟩ <;> rcases x with ((y | ⟨l, r'⟩ | v) | k) <;>
    simp only [siteBytes, reduceCtorEq] at h
  all_goals (split_ifs at h with hc; cases h)
  all_goals simp only [List.length_append, idB_length, hdr_length, toBytes_length,
    flatMap_toBytes_length, List.length_ofFn, List.length_singleton, gV]
  all_goals omega

theorem junkBytes_length (x : BIn Felt) : 4300 < (junkBytes x).length := by
  rcases x with ((y | ⟨l, r'⟩ | v) | k) <;>
    simp only [junkBytes, List.length_append, List.length_replicate, List.length_cons] <;> omega

theorem junkBytes_injective : Function.Injective junkBytes := by
  intro x x' h
  rcases x with ((y | ⟨l, r⟩ | v) | k) <;> rcases x' with ((y' | ⟨l', r'⟩ | v') | k') <;>
    have h' := List.cons.inj (List.append_cancel_left h) <;>
    obtain ⟨ht, hp⟩ := h' <;> (try (exact absurd ht (by decide)))
  · rw [toBytes_injective hp]
  · obtain ⟨e1, e2⟩ := pair_inj hp; rw [e1, e2]
  · rw [List.ofFn_injective (flat_inj _ _ (by rw [List.length_ofFn, List.length_ofFn]) hp)]
  · rw [toBytes_injective hp]

/-- **The encoding is injective**: under one `I` and one prefix, `allBytes`
separates payloads. -/
theorem allBytes_injective (I : Felt) (t : BTw) : Function.Injective (allBytes I t) := by
  intro x x' h
  unfold allBytes at h
  cases h1 : siteBytes I t x with
  | some bs =>
    cases h2 : siteBytes I t x' with
    | some bs' =>
      rw [h1, h2] at h
      exact (siteBytes_injective I h1 (by rw [h2]; exact congrArg some h.symm)).2
    | none =>
      rw [h1, h2] at h
      have := siteBytes_length_le I t x bs h1
      have := junkBytes_length x'
      simp only [Option.getD_some, Option.getD_none] at h
      rw [h] at *; omega
  | none =>
    cases h2 : siteBytes I t x' with
    | some bs' =>
      rw [h1, h2] at h
      have := siteBytes_length_le I t x' bs' h2
      have := junkBytes_length x
      simp only [Option.getD_some, Option.getD_none] at h
      rw [← h] at *; omega
    | none =>
      rw [h1, h2] at h
      exact junkBytes_injective h

/-- **`guestB` is BLAKE2s of `siteBytes`** wherever `siteBytes` is defined. -/
theorem guestB_eval_bytes (sg : ProbComp Felt) (I : Felt) (t : BTw) (x : BIn Felt)
    (bs : List UInt8) (h : siteBytes I t x = some bs) :
    (guestB sg).eval I t x = hashBytes bs := by
  show hashBytes ((siteBytes I t x).getD _) = _
  rw [h]; rfl

/-- **A collision of the guest's hash is a BLAKE2s collision**: two different
payloads under one prefix and one `I` with equal `guestB` values have
different BLAKE2s inputs with equal digests. -/
theorem guestB_collision_bytes (sg : ProbComp Felt) (I : Felt) (t : BTw) (a b : BIn Felt)
    (hne : a ≠ b) (hcol : (guestB sg).eval I t a = (guestB sg).eval I t b) :
    allBytes I t a ≠ allBytes I t b ∧ hashBytes (allBytes I t a) = hashBytes (allBytes I t b) :=
  ⟨fun e => hne (allBytes_injective I t e), hcol⟩

end Tzel.Impl.LmsBytes
