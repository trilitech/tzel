import Tzel.Impl.Hashes
import Tzel.Spec.Blake2s

/-!
# Impl.Blake2sSpec — the guest's BLAKE2s is RFC 7693 (ROADMAP B6)

`Impl/Blake2s.lean` mirrors the guest's word-level BLAKE2s (u64-packed
lanes, arrays, `|||`-based rotation).  `Spec/Blake2s.lean` transcribes RFC
7693.  This file proves them equal:

* `compress_eq` — the guest compression on any chaining value and any
  8-word block is RFC `F` on the 32-bit lanes, for every counter and flag;
* `hashBytes_spec` — the guest's plain BLAKE2s-256 of any byte string is RFC
  `BLAKE2s` with a 32-byte digest, no key, no salt, no personalization;
  `hashPrefix_spec` for the prefix form every LMS hash uses;
* `hash1WithIv_spec`, `hash2WithIv_spec`, `hash3WithIv_spec`, `commitF_spec`
  — the guest's personalized felt hashes (32-, 64-, 96- and 160-byte messages)
  are RFC `BLAKE2s` with personalization `p`, for every input, then masked to
  251 bits; `iv_*` identify the guest's `IV_*` constants with the RFC initial
  state for TzEL's personalization strings.
-/

namespace Tzel.Blake2s

open Tzel

/-- The sixteen 32-bit lanes of little-endian 64-bit words. -/
def lanes (ws : List UInt64) : List UInt32 := ws.flatMap fun (w : UInt64) => [w.toUInt32, (w >>> 32).toUInt32]

/-- Eight 32-bit words packed into four little-endian 64-bit words. -/
def pack (ws : List UInt32) : Felt :=
  ⟨ws[0]!.toUInt64 ||| ws[1]!.toUInt64 <<< 32, ws[2]!.toUInt64 ||| ws[3]!.toUInt64 <<< 32,
   ws[4]!.toUInt64 ||| ws[5]!.toUInt64 <<< 32, ws[6]!.toUInt64 ||| ws[7]!.toUInt64 <<< 32⟩

/-! ## The compression function -/

theorem rotr_16 (x : UInt32) : rotr x 16 = Spec.Blake2s.rotr x 16 := by
  apply UInt32.toBitVec_inj.mp; simp [rotr, Spec.Blake2s.rotr, BitVec.rotateRight_def]
theorem rotr_12 (x : UInt32) : rotr x 12 = Spec.Blake2s.rotr x 12 := by
  apply UInt32.toBitVec_inj.mp; simp [rotr, Spec.Blake2s.rotr, BitVec.rotateRight_def]
theorem rotr_8 (x : UInt32) : rotr x 8 = Spec.Blake2s.rotr x 8 := by
  apply UInt32.toBitVec_inj.mp; simp [rotr, Spec.Blake2s.rotr, BitVec.rotateRight_def]
theorem rotr_7 (x : UInt32) : rotr x 7 = Spec.Blake2s.rotr x 7 := by
  apply UInt32.toBitVec_inj.mp; simp [rotr, Spec.Blake2s.rotr, BitVec.rotateRight_def]

theorem arr16 (v : Array UInt32) (hv : v.size = 16) : ∃ v0 v1 v2 v3 v4 v5 v6 v7 v8 v9 v10 v11 v12 v13 v14 v15 : UInt32,
    v = #[v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15] := by
  obtain ⟨l⟩ := v
  simp only [List.size_toArray] at hv
  match l, hv with
  | [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15], _ =>
    exact ⟨v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, rfl⟩

theorem mix_size (v : Array UInt32) (a b c d : Nat) (x y : UInt32) : (mix v a b c d x y).size = v.size := by
  simp [mix]

theorem mix_eq (v : Array UInt32) (hv : v.size = 16) (x y : UInt32) (a b c d : Nat)
    (habcd : (a, b, c, d) ∈ [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
      (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]) :
    (mix v a b c d x y).toList = Spec.Blake2s.G v.toList a b c d x y := by
  obtain ⟨v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, rfl⟩ := arr16 v hv
  simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at habcd
  rcases habcd with ⟨rfl, rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl, rfl⟩ |
    ⟨rfl, rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl, rfl⟩ <;>
  simp [mix, Spec.Blake2s.G, Spec.Blake2s.R1, Spec.Blake2s.R2, Spec.Blake2s.R3, Spec.Blake2s.R4,
    rotr_16, rotr_12, rotr_8, rotr_7]


theorem arr_get {α : Type} [Inhabited α] (a : Array α) (i : Nat) : a[i]! = a.toList[i]! := by
  obtain ⟨l⟩ := a; simp

theorem round_size (m v : Array UInt32) (s : Array Nat) : (round m v s).size = v.size := by
  simp [round, mix_size]

theorem round_eq (m v : Array UInt32) (s : Array Nat) (hv : v.size = 16) :
    (round m v s).toList = Spec.Blake2s.round m.toList v.toList s.toList := by
  have h := fun (v : Array UInt32) (hv : v.size = 16) x y a b c d habcd => mix_eq v hv x y a b c d habcd
  simp only [round, Spec.Blake2s.round, arr_get]
  rw [h _ (by simp [mix_size, hv]) _ _ 3 4 9 14 (by simp), h _ (by simp [mix_size, hv]) _ _ 2 7 8 13 (by simp),
    h _ (by simp [mix_size, hv]) _ _ 1 6 11 12 (by simp), h _ (by simp [mix_size, hv]) _ _ 0 5 10 15 (by simp),
    h _ (by simp [mix_size, hv]) _ _ 3 7 11 15 (by simp), h _ (by simp [mix_size, hv]) _ _ 2 6 10 14 (by simp),
    h _ (by simp [mix_size, hv]) _ _ 1 5 9 13 (by simp), h _ hv _ _ 0 4 8 12 (by simp)]

theorem rounds_eq (m : Array UInt32) : ∀ (rows : List (Array Nat)) (v : Array UInt32), v.size = 16 →
    (rows.foldl (round m) v).toList = (rows.map Array.toList).foldl (Spec.Blake2s.round m.toList) v.toList := by
  intro rows
  induction rows with
  | nil => intro v _; rfl
  | cons s rows ih =>
    intro v hv
    simp only [List.foldl_cons, List.map_cons]
    rw [ih _ (by rw [round_size, hv]), round_eq m v s hv]

theorem sigma_eq : (SIGMA.toList.map Array.toList) = (List.range 10).map fun i => Spec.Blake2s.SIGMA[i % 10]! := by
  decide


theorem t_lo (t : UInt64) : t.toUInt32 = UInt32.ofNat (t.toNat % 2 ^ 32) := by
  apply UInt32.toNat_inj.mp; simp

theorem t_hi (t : UInt64) : (t >>> 32).toUInt32 = UInt32.ofNat (t.toNat / 2 ^ 32) := by
  apply UInt32.toNat_inj.mp
  simp [UInt64.toNat_shiftRight, Nat.shiftRight_eq_div_pow]

def initV (h : Array UInt64) (t : UInt64) (last : Bool) : Array UInt32 :=
  let v0 : Array UInt32 := (Array.range 16).map fun i => if i < 8 then lane h i else IV32[i - 8]!
  let v0 := v0.set! 12 (v0[12]! ^^^ t.toUInt32)
  let v0 := v0.set! 13 (v0[13]! ^^^ (t >>> 32).toUInt32)
  if last then v0.set! 14 (~~~ v0[14]!) else v0

def outW (h : Array UInt64) (v : Array UInt32) : Array UInt64 :=
  let word (i : Nat) : UInt64 := (lane h i ^^^ v[i]! ^^^ v[i + 8]!).toUInt64
  (Array.range 4).map fun k => word (2 * k) ||| (word (2 * k + 1) <<< 32)

theorem compressArr_unfold (h b : Array UInt64) (t : UInt64) (last : Bool) :
    compressArr h b t last = outW h (SIGMA.foldl (round ((Array.range 16).map (lane b))) (initV h t last)) := rfl

def specInit (h : List UInt32) (t : Nat) (f : Bool) : List UInt32 :=
  let v := h ++ Spec.Blake2s.IV
  let v := v.set 12 (v[12]! ^^^ UInt32.ofNat (t % 2 ^ 32))
  let v := v.set 13 (v[13]! ^^^ UInt32.ofNat (t / 2 ^ 32))
  if f then v.set 14 (~~~ v[14]!) else v

theorem F_unfold (h m : List UInt32) (t : Nat) (f : Bool) :
    Spec.Blake2s.F h m t f = (List.range 8).map (fun i => h[i]! ^^^
      ((List.range 10).foldl (fun v i => Spec.Blake2s.round m v Spec.Blake2s.SIGMA[i % 10]!) (specInit h t f))[i]! ^^^
      ((List.range 10).foldl (fun v i => Spec.Blake2s.round m v Spec.Blake2s.SIGMA[i % 10]!) (specInit h t f))[i + 8]!) := rfl

theorem initV_eq (h0 h1 h2 h3 t : UInt64) (last : Bool) :
    (initV #[h0, h1, h2, h3] t last).toList = specInit (lanes [h0, h1, h2, h3]) t.toNat last ∧
      (initV #[h0, h1, h2, h3] t last).size = 16 := by
  cases last <;> simp [initV, specInit, lanes, lane, List.range_succ, IV32, Spec.Blake2s.IV, t_lo, Nat.shiftRight_eq_div_pow] <;>
    (rw [Nat.mod_eq_of_lt]; have := t.toNat_lt; omega)

theorem fold_eq (mA v : Array UInt32) (hv : v.size = 16) :
    (SIGMA.foldl (round mA) v).toList =
      (List.range 10).foldl (fun v i => Spec.Blake2s.round mA.toList v Spec.Blake2s.SIGMA[i % 10]!) v.toList := by
  rw [← Array.foldl_toList, rounds_eq mA _ v hv, sigma_eq, List.foldl_map]

theorem compress_eq (h : Felt) (m : List UInt64) (hm : m.length = 8) (t : UInt64) (last : Bool) :
    compress h m t last = pack (Spec.Blake2s.F (lanes h.toWords) (lanes m) t.toNat last) := by
  match m, hm with
  | [b0, b1, b2, b3, b4, b5, b6, b7], _ =>
  obtain ⟨h0, h1, h2, h3⟩ := h
  simp only [compress, List.length_cons, List.length_nil, Nat.sub_self,
    List.replicate_zero, List.append_nil, compressArr_unfold, F_unfold]
  have hmL : ((Array.range 16).map (lane [b0, b1, b2, b3, b4, b5, b6, b7].toArray)).toList =
      lanes [b0, b1, b2, b3, b4, b5, b6, b7] := by
    simp [lanes, lane, List.range_succ]
  obtain ⟨hI, hIs⟩ := initV_eq h0 h1 h2 h3 t last
  have hF := fold_eq ((Array.range 16).map (lane [b0, b1, b2, b3, b4, b5, b6, b7].toArray)) _ hIs
  rw [hmL, hI] at hF
  simp only [Felt.toWords]
  generalize SIGMA.foldl _ _ = vF at hF ⊢
  generalize List.foldl _ _ _ = vL at hF ⊢
  subst hF
  simp [outW, pack, arr_get, lanes, lane, List.range_succ]

/-! ## Bytes -/

theorem pack_toNat (x y : UInt32) : (x.toUInt64 ||| y.toUInt64 <<< 32).toNat = x.toNat + 2 ^ 32 * y.toNat := by
  have hx := x.toNat_lt; have hy := y.toNat_lt
  rw [UInt64.toNat_or, UInt64.toNat_shiftLeft]
  simp only [UInt32.toNat_toUInt64]
  have h32 : (32 : UInt64).toNat % 64 = 32 := by decide
  rw [h32, Nat.mod_eq_of_lt (by rw [Nat.shiftLeft_eq]; omega), Nat.or_comm,
    ← Nat.shiftLeft_add_eq_or_of_lt (by omega), Nat.shiftLeft_eq]
  ring

theorem lo_pack (x y : UInt32) : (x.toUInt64 ||| y.toUInt64 <<< 32).toUInt32 = x := by
  apply UInt32.toNat_inj.mp
  rw [UInt64.toNat_toUInt32, pack_toNat]; have := x.toNat_lt; omega

theorem hi_pack (x y : UInt32) : ((x.toUInt64 ||| y.toUInt64 <<< 32) >>> 32).toUInt32 = y := by
  apply UInt32.toNat_inj.mp
  rw [UInt64.toNat_toUInt32, UInt64.toNat_shiftRight, pack_toNat]
  have := x.toNat_lt; have := y.toNat_lt
  simp [Nat.shiftRight_eq_div_pow]; omega

theorem byte_pack (x y : UInt32) (j : Nat) (hj : j < 8) :
    (((x.toUInt64 ||| y.toUInt64 <<< 32) >>> UInt64.ofNat (j * 8)).toUInt8).toNat =
      if j < 4 then x.toNat / 2 ^ (8 * j) % 256 else y.toNat / 2 ^ (8 * (j - 4)) % 256 := by
  rw [UInt64.toNat_toUInt8, UInt64.toNat_shiftRight, pack_toNat]
  have := x.toNat_lt; have := y.toNat_lt
  interval_cases j <;> simp [Nat.shiftRight_eq_div_pow] <;> omega

theorem byte_pack' (x y : UInt32) (j : Nat) (hj : j < 8) :
    ((x.toUInt64 ||| y.toUInt64 <<< 32) >>> UInt64.ofNat (j * 8)).toUInt8 =
      if j < 4 then UInt8.ofNat (x.toNat / 2 ^ (8 * j) % 256) else UInt8.ofNat (y.toNat / 2 ^ (8 * (j - 4)) % 256) := by
  apply UInt8.toNat_inj.mp
  rw [byte_pack x y j hj]
  split <;> simp

theorem toBytes_words (f : Felt) : f.toBytes = wordsToBytes f.toWords := by
  obtain ⟨a, b, c, d⟩ := f; rfl

theorem bytes8_pack (x y : UInt32) :
    (List.range 8).map (fun k => ((x.toUInt64 ||| y.toUInt64 <<< 32) >>> UInt64.ofNat (8 * k)).toUInt8) =
      Spec.Blake2s.wordBytes x ++ Spec.Blake2s.wordBytes y := by
  apply List.ext_getElem (by simp [Spec.Blake2s.wordBytes])
  intro j h1 _
  simp only [List.length_map, List.length_range] at h1
  rw [List.getElem_map, List.getElem_range, mul_comm, byte_pack' x y j h1]
  interval_cases j <;> simp [Spec.Blake2s.wordBytes]

theorem le32_word (w : UInt64) (rest : List UInt8) :
    Spec.Blake2s.le32 (((List.range 8).map fun k => (w >>> UInt64.ofNat (8 * k)).toUInt8) ++ rest) = w.toUInt32 := by
  apply UInt32.toNat_inj.mp
  simp [Spec.Blake2s.le32, List.range_succ, UInt64.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
  have := w.toNat_lt
  omega

theorem le32_word_hi (w : UInt64) (rest : List UInt8) :
    Spec.Blake2s.le32 ((((List.range 8).map fun k => (w >>> UInt64.ofNat (8 * k)).toUInt8) ++ rest).drop 4) =
      (w >>> 32).toUInt32 := by
  apply UInt32.toNat_inj.mp
  simp [Spec.Blake2s.le32, List.range_succ, UInt64.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
  have := w.toNat_lt
  omega

theorem bytes_length (w : UInt64) : ((List.range 8).map fun k => (w >>> UInt64.ofNat (8 * k)).toUInt8).length = 8 := by simp

theorem blockWords_aux : ∀ ws : List UInt64,
    (List.range (2 * ws.length)).map (fun i => Spec.Blake2s.le32 ((wordsToBytes ws).drop (4 * i))) = lanes ws := by
  intro ws
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    rw [List.length_cons, show 2 * (ws.length + 1) = 2 * ws.length + 1 + 1 by ring, List.range_succ_eq_map,
      List.range_succ_eq_map]
    simp only [List.map_cons, List.map_map, wordsToBytes, List.flatMap_cons]
    rw [show 4 * 0 = 0 by rfl, List.drop_zero, le32_word, show 4 * Nat.succ 0 = 4 by rfl, le32_word_hi]
    simp only [lanes, List.flatMap_cons, List.cons_append, List.nil_append, List.cons.injEq, true_and]
    rw [show List.flatMap (fun w : UInt64 => [w.toUInt32, (w >>> 32).toUInt32]) ws = lanes ws from rfl, ← ih]
    apply List.map_congr_left
    intro i _
    simp only [Function.comp, Nat.succ_eq_add_one, wordsToBytes]
    rw [show 4 * (i + 1 + 1) = 8 + 4 * i by ring, ← List.drop_drop, List.drop_left' (bytes_length w)]

theorem lanes_pack (ws : List UInt32) (h : ws.length = 8) : lanes (pack ws).toWords = ws := by
  match ws, h with
  | [x0, x1, x2, x3, x4, x5, x6, x7], _ =>
    simp only [lanes, pack, Felt.toWords, List.flatMap_cons, List.flatMap_nil, List.getElem!_cons_zero,
      List.getElem!_cons_succ, lo_pack, hi_pack]
    rfl

theorem wordsToBytes_pack (ws : List UInt32) (h : ws.length = 8) :
    wordsToBytes (pack ws).toWords = ws.flatMap Spec.Blake2s.wordBytes := by
  match ws, h with
  | [x0, x1, x2, x3, x4, x5, x6, x7], _ =>
    simp only [pack, Felt.toWords, wordsToBytes, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    simp only [List.getElem!_cons_zero, List.getElem!_cons_succ, bytes8_pack, List.append_assoc]

theorem toBytes_pack (ws : List UInt32) (h : ws.length = 8) :
    (pack ws).toBytes = ws.flatMap Spec.Blake2s.wordBytes := by
  rw [toBytes_words, wordsToBytes_pack ws h]

theorem wordsToBytes_append (xs ys : List UInt64) :
    wordsToBytes (xs ++ ys) = wordsToBytes xs ++ wordsToBytes ys := by
  simp [wordsToBytes]

theorem wordsToBytes_length (ws : List UInt64) : (wordsToBytes ws).length = 8 * ws.length := by
  induction ws with
  | nil => rfl
  | cons w ws ih => simp only [wordsToBytes, List.flatMap_cons, List.length_append] at ih ⊢; simp; ring

theorem blockWords_words (ws : List UInt64) (h : ws.length = 8) :
    Spec.Blake2s.blockWords (wordsToBytes ws) = lanes ws := by
  rw [← blockWords_aux, h]; rfl

theorem F_length (h m : List UInt32) (t : Nat) (f : Bool) : (Spec.Blake2s.F h m t f).length = 8 := by
  simp [Spec.Blake2s.F]

theorem initState_length (nn kk : Nat) (salt personal : List UInt8) :
    (Spec.Blake2s.initState nn kk salt personal).length = 8 := by
  simp [Spec.Blake2s.initState, Spec.Blake2s.paramBlock, Spec.Blake2s.IV]

theorem digest_take (ws : List UInt32) (h : ws.length = 8) :
    (ws.flatMap Spec.Blake2s.wordBytes).take 32 = ws.flatMap Spec.Blake2s.wordBytes := by
  apply List.take_of_length_le
  match ws, h with
  | [x0, x1, x2, x3, x4, x5, x6, x7], _ => simp [Spec.Blake2s.wordBytes]

/-- The RFC initial state for a 32-byte unkeyed digest with personalization
`p`, packed as the guest packs its IVs. -/
def personalIV (p : List UInt8) : Felt := pack (Spec.Blake2s.initState 32 0 [] p)

theorem lanes_personalIV (p : List UInt8) :
    lanes (personalIV p).toWords = Spec.Blake2s.initState 32 0 [] p :=
  lanes_pack _ (initState_length _ _ _ _)

/-! ## RFC BLAKE2s on short unkeyed messages -/

theorem blake2s_64 (p msg : List UInt8) (h : msg.length = 64) :
    Spec.Blake2s.blake2s [] [] p 32 msg =
      (Spec.Blake2s.F (Spec.Blake2s.initState 32 0 [] p) (Spec.Blake2s.blockWords msg) 64 true).flatMap
        Spec.Blake2s.wordBytes := by
  rw [← digest_take _ (F_length _ _ _ _)]
  simp [Spec.Blake2s.blake2s, Spec.Blake2s.blocks, Spec.Blake2s.bb, h, List.take_of_length_le]

theorem blake2s_32 (p msg : List UInt8) (h : msg.length = 32) :
    Spec.Blake2s.blake2s [] [] p 32 msg =
      (Spec.Blake2s.F (Spec.Blake2s.initState 32 0 [] p)
        (Spec.Blake2s.blockWords (msg ++ List.replicate 32 0)) 32 true).flatMap Spec.Blake2s.wordBytes := by
  rw [← digest_take _ (F_length _ _ _ _)]
  simp [Spec.Blake2s.blake2s, Spec.Blake2s.blocks, Spec.Blake2s.bb, h, List.take_of_length_le]

theorem blake2s_96 (p msg : List UInt8) (h : msg.length = 96) :
    Spec.Blake2s.blake2s [] [] p 32 msg =
      (Spec.Blake2s.F
        (Spec.Blake2s.F (Spec.Blake2s.initState 32 0 [] p) (Spec.Blake2s.blockWords (msg.take 64)) 64 false)
        (Spec.Blake2s.blockWords (msg.drop 64 ++ List.replicate 32 0)) 96 true).flatMap
        Spec.Blake2s.wordBytes := by
  rw [← digest_take _ (F_length _ _ _ _)]
  simp [Spec.Blake2s.blake2s, Spec.Blake2s.blocks, Spec.Blake2s.bb, h, List.take_of_length_le, List.range_succ,
    List.take_append_of_le_length, List.drop_append_of_le_length]

theorem blake2s_160 (p msg : List UInt8) (h : msg.length = 160) :
    Spec.Blake2s.blake2s [] [] p 32 msg =
      (Spec.Blake2s.F
        (Spec.Blake2s.F
          (Spec.Blake2s.F (Spec.Blake2s.initState 32 0 [] p) (Spec.Blake2s.blockWords (msg.take 64)) 64 false)
          (Spec.Blake2s.blockWords ((msg.drop 64).take 64)) 128 false)
        (Spec.Blake2s.blockWords (msg.drop 128 ++ List.replicate 32 0)) 160 true).flatMap
        Spec.Blake2s.wordBytes := by
  rw [← digest_take _ (F_length _ _ _ _)]
  simp [Spec.Blake2s.blake2s, Spec.Blake2s.blocks, Spec.Blake2s.bb, h, List.take_of_length_le, List.range_succ,
    List.take_append_of_le_length, List.drop_append_of_le_length]

theorem wordsToBytes_take : ∀ (ws : List UInt64) (k : Nat),
    (wordsToBytes ws).take (8 * k) = wordsToBytes (ws.take k)
  | [], k => by simp [wordsToBytes]
  | w :: ws, 0 => by simp [wordsToBytes]
  | w :: ws, k + 1 => by
    have ih := wordsToBytes_take ws k
    simp only [wordsToBytes, List.flatMap_cons, List.take_succ_cons] at ih ⊢
    rw [show 8 * (k + 1) = 8 + 8 * k by ring, List.take_append, List.take_of_length_le (by simp),
      bytes_length, show 8 + 8 * k - 8 = 8 * k by omega, ih]

theorem wordsToBytes_drop : ∀ (ws : List UInt64) (k : Nat),
    (wordsToBytes ws).drop (8 * k) = wordsToBytes (ws.drop k)
  | [], k => by simp [wordsToBytes]
  | w :: ws, 0 => by simp [wordsToBytes]
  | w :: ws, k + 1 => by
    have ih := wordsToBytes_drop ws k
    simp only [wordsToBytes, List.flatMap_cons, List.drop_succ_cons] at ih ⊢
    rw [show 8 * (k + 1) = 8 + 8 * k by ring, ← List.drop_drop, List.drop_left' (bytes_length w), ih]

theorem zeros_bytes : List.replicate 32 (0 : UInt8) = wordsToBytes [0, 0, 0, 0] := by decide

theorem felt_bytes (a : Felt) : a.toBytes = wordsToBytes [a.w0, a.w1, a.w2, a.w3] := toBytes_words a

/-! ## Bytes to words -/

theorem or_shl_toNat (acc : UInt64) (b : UInt8) (i : Nat) (hi : i < 8) (h : acc.toNat < 2 ^ (8 * i)) :
    (acc ||| b.toUInt64 <<< UInt64.ofNat (8 * i)).toNat = acc.toNat + 2 ^ (8 * i) * b.toNat := by
  have hb := b.toNat_lt
  rw [UInt64.toNat_or, UInt64.toNat_shiftLeft]
  simp only [UInt8.toNat_toUInt64]
  have hs : (UInt64.ofNat (8 * i)).toNat % 64 = 8 * i := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have hlt : b.toNat * 2 ^ (8 * i) < 2 ^ 64 := by
    calc b.toNat * 2 ^ (8 * i) < 2 ^ 8 * 2 ^ (8 * i) := by
          exact Nat.mul_lt_mul_of_pos_right (by simpa using hb) (by positivity)
      _ = 2 ^ (8 + 8 * i) := by rw [pow_add]
      _ ≤ 2 ^ 64 := Nat.pow_le_pow_right (by norm_num) (by omega)
  rw [hs, Nat.shiftLeft_eq, Nat.mod_eq_of_lt hlt, Nat.or_comm, ← Nat.shiftLeft_eq,
    ← Nat.shiftLeft_add_eq_or_of_lt h, Nat.shiftLeft_eq]
  ring

/-- Little-endian value of bytes placed from byte `k` on. -/
def leVal : Nat → List UInt8 → Nat
  | _, [] => 0
  | k, b :: bs => 2 ^ (8 * k) * b.toNat + leVal (k + 1) bs

theorem fold_toNat : ∀ (bs : List UInt8) (k : Nat) (acc : UInt64), k + bs.length ≤ 8 →
    acc.toNat < 2 ^ (8 * k) →
    ((bs.zipIdx k).foldl (fun acc (b, i) => acc ||| (b.toUInt64 <<< UInt64.ofNat (8 * i))) acc).toNat =
      acc.toNat + leVal k bs
  | [], k, acc, _, _ => by simp [leVal]
  | b :: bs, k, acc, hl, ha => by
    simp only [List.zipIdx_cons, List.foldl_cons, List.length_cons] at hl ⊢
    have hb := b.toNat_lt
    have hk : k < 8 := by omega
    rw [fold_toNat bs (k + 1) _ (by omega), or_shl_toNat _ _ k hk ha]
    · simp only [leVal]; ring
    · rw [or_shl_toNat _ _ k hk ha, show 8 * (k + 1) = 8 * k + 8 by ring, pow_add]
      have : 2 ^ (8 * k) * b.toNat ≤ 2 ^ (8 * k) * 255 := Nat.mul_le_mul_left _ (by omega)
      omega

theorem bytesToWord_toNat (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    (bytesToWord [b0, b1, b2, b3, b4, b5, b6, b7]).toNat =
      b0.toNat + 2 ^ 8 * b1.toNat + 2 ^ 16 * b2.toNat + 2 ^ 24 * b3.toNat + 2 ^ 32 * b4.toNat +
        2 ^ 40 * b5.toNat + 2 ^ 48 * b6.toNat + 2 ^ 56 * b7.toNat := by
  unfold bytesToWord
  rw [show [b0, b1, b2, b3, b4, b5, b6, b7].zipIdx = [b0, b1, b2, b3, b4, b5, b6, b7].zipIdx 0 from rfl,
    fold_toNat _ 0 0 (by simp) (by simp)]
  simp [leVal]; ring

theorem bytes_bytesToWord (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    (List.range 8).map (fun k => (bytesToWord [b0, b1, b2, b3, b4, b5, b6, b7] >>> UInt64.ofNat (8 * k)).toUInt8) =
      [b0, b1, b2, b3, b4, b5, b6, b7] := by
  have h := bytesToWord_toNat b0 b1 b2 b3 b4 b5 b6 b7
  have h0 := b0.toNat_lt; have h1 := b1.toNat_lt; have h2 := b2.toNat_lt; have h3 := b3.toNat_lt
  have h4 := b4.toNat_lt; have h5 := b5.toNat_lt; have h6 := b6.toNat_lt; have h7 := b7.toNat_lt
  simp only [List.range_succ, List.range_zero, List.nil_append, List.map_cons,
    List.map_nil, List.cons_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply UInt8.toNat_inj.mp <;>
    simp [UInt64.toNat_shiftRight, Nat.shiftRight_eq_div_pow, h] <;> omega

theorem bytesToWords_inv : ∀ (m : Nat) (bs : List UInt8), bs.length = 8 * m →
    wordsToBytes (bytesToWords bs) = bs ∧ (bytesToWords bs).length = m
  | 0, bs, h => by
    have : bs = [] := List.eq_nil_of_length_eq_zero (by simpa using h)
    subst this; simp [bytesToWords, wordsToBytes]
  | m + 1, b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: rest, h => by
    have hr : rest.length = 8 * m := by simp at h; omega
    obtain ⟨ih1, ih2⟩ := bytesToWords_inv m rest hr
    rw [bytesToWords]
    simp only [List.take_succ_cons, List.take_zero, List.drop_succ_cons, List.drop_zero]
    refine ⟨?_, by simp [ih2]⟩
    simp only [wordsToBytes, List.flatMap_cons] at ih1 ⊢
    rw [bytes_bytesToWord, ih1]; rfl
  | m + 1, [], h | m + 1, [_], h | m + 1, [_, _], h | m + 1, [_, _, _], h | m + 1, [_, _, _, _], h
  | m + 1, [_, _, _, _, _], h | m + 1, [_, _, _, _, _, _], h | m + 1, [_, _, _, _, _, _, _], h => by
    simp only [List.length_cons, List.length_nil] at h; omega

theorem lanes_bytesToWords (blk : List UInt8) (h : blk.length = 64) :
    lanes (bytesToWords blk) = Spec.Blake2s.blockWords blk ∧ (bytesToWords blk).length = 8 := by
  obtain ⟨h1, h2⟩ := bytesToWords_inv 8 blk h
  refine ⟨?_, h2⟩
  conv_rhs => rw [← h1]
  rw [blockWords_words _ h2]

/-! ## Plain BLAKE2s-256 of any byte string -/

/-- Block `j` of a padded byte string. -/
def blk (P : List UInt8) (j : Nat) : List UInt8 := (P.drop (64 * j)).take 64

/-- RFC `F` over the non-final blocks `[i, i + k)`. -/
def chainF (P : List UInt8) (h : List UInt32) (js : List Nat) : List UInt32 :=
  js.foldl (fun s j => Spec.Blake2s.F s (Spec.Blake2s.blockWords (blk P j)) ((j + 1) * 64) false) h

theorem blk_length (P : List UInt8) (N j : Nat) (hP : P.length = 64 * N) (hj : j < N) :
    (blk P j).length = 64 := by
  simp only [blk, List.length_take, List.length_drop, hP]
  have : 64 * j + 64 ≤ 64 * N := by omega
  omega

theorem go_eq (len N : Nat) (P : List UInt8) (hP : P.length = 64 * N) (hlen : len < 2 ^ 64)
    (hN : 64 * N < 2 ^ 64) : ∀ (fuel i : Nat) (h : Felt), i + fuel = N → 0 < fuel →
    hashBytes.go len N P h i fuel =
      pack (Spec.Blake2s.F (chainF P (lanes h.toWords) (List.range' i (fuel - 1)))
        (Spec.Blake2s.blockWords (blk P (N - 1))) len true) := by
  intro fuel
  induction fuel with
  | zero => intro _ _ _ h; omega
  | succ k ih =>
    intro i h hi _
    obtain ⟨hl, hl8⟩ := lanes_bytesToWords (blk P i) (blk_length P N i hP (by omega))
    rw [hashBytes.go]
    simp only [show ∀ j, (P.drop (64 * j)).take 64 = blk P j from fun _ => rfl]
    by_cases hlast : i + 1 = N
    · simp only [hlast, ↓reduceIte]
      have hk : k = 0 := by omega
      subst hk
      rw [compress_eq _ _ hl8, hl, UInt64.toNat_ofNat', Nat.mod_eq_of_lt hlen,
        show N - 1 = i by omega]
      rfl
    · simp only [hlast, ↓reduceIte]
      have hk : 0 < k := by omega
      rw [ih (i + 1) _ (by omega) hk, compress_eq _ _ hl8, lanes_pack _ (F_length _ _ _ _), hl,
        UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
      congr 2
      obtain ⟨k', rfl⟩ : ∃ k', k = k' + 1 := ⟨k - 1, by omega⟩
      simp only [Nat.add_sub_cancel, List.range'_succ, chainF, List.foldl_cons]
      congr 2; ring

theorem zip_range_map {α : Type} (f : Nat → α) (n : Nat) :
    (List.range (n - 1)).zip ((List.range n).map f) = (List.range (n - 1)).map fun i => (i, f i) := by
  apply List.ext_getElem
  · simp
  · intro i h1 h2
    simp

theorem getLast_range_map {α : Type} [Inhabited α] (f : Nat → α) (n : Nat) (hn : 0 < n) :
    ((List.range n).map f).getLast! = f (n - 1) := by
  obtain ⟨m, rfl⟩ : ∃ m, n = m + 1 := ⟨n - 1, by omega⟩
  rw [List.range_succ, List.map_append]
  simp

/-- RFC BLAKE2s-256 (no key, no salt, personalization `p`) unrolled over the
same padded blocks the guest uses. -/
theorem blake2s_unkeyed (p bs : List UInt8) :
    let N := max 1 ((bs.length + 63) / 64)
    let P := bs ++ List.replicate (64 * N - bs.length) 0
    Spec.Blake2s.blake2s [] [] p 32 bs =
      ((Spec.Blake2s.F (chainF P (Spec.Blake2s.initState 32 0 [] p) (List.range (N - 1)))
        (Spec.Blake2s.blockWords (blk P (N - 1))) bs.length true).flatMap Spec.Blake2s.wordBytes).take 32 := by
  intro N P
  by_cases h0 : bs = []
  · subst h0
    simp [N, P, Spec.Blake2s.blake2s, Spec.Blake2s.blocks, Spec.Blake2s.bb, chainF, blk]
  · have hl : 0 < bs.length := List.length_pos_iff.mpr h0
    have hN : N = (bs.length + 63) / 64 := by simp only [N]; omega
    have hb : Spec.Blake2s.blocks bs = (List.range N).map (blk P) := by
      simp only [Spec.Blake2s.blocks, Spec.Blake2s.bb, P, hN]
      congr 1
    have hne : (List.range N).map (blk P) ≠ [] := by
      simp only [ne_eq, List.map_eq_nil_iff, List.range_eq_nil]; omega
    simp only [Spec.Blake2s.blake2s, List.length_nil, ite_true, List.nil_append, hb, hne, ite_false,
      List.length_map, List.length_range, zip_range_map, List.foldl_map,
      getLast_range_map _ N (by omega)]
    rfl

/-- **The guest's plain BLAKE2s-256 is RFC 7693**: for every byte string
(shorter than `2^64 - 64` bytes), `hashBytes` returns the RFC digest with
`nn = 32`, no key, no salt and no personalization. -/
theorem hashBytes_spec (bs : List UInt8) (hlen : bs.length + 64 < 2 ^ 64) :
    (hashBytes bs).toBytes = Spec.Blake2s.blake2s [] [] [] 32 bs := by
  have hiv : lanes IV.toWords = Spec.Blake2s.initState 32 0 [] [] := by decide +kernel
  rw [blake2s_unkeyed]
  simp only [hashBytes]
  have hN : 0 < max 1 ((bs.length + 63) / 64) := by omega
  have hP : (bs ++ List.replicate (64 * max 1 ((bs.length + 63) / 64) - bs.length) 0).length =
      64 * max 1 ((bs.length + 63) / 64) := by
    simp only [List.length_append, List.length_replicate]; omega
  rw [go_eq _ _ _ hP (by omega) (by omega) _ 0 IV (by omega) hN, toBytes_pack _ (F_length _ _ _ _),
    hiv, ← List.range_eq_range', digest_take _ (F_length _ _ _ _)]

/-- `hash_prefix_with::<len>` is RFC BLAKE2s-256 of the first `len` bytes. -/
theorem hashPrefix_spec (len : Nat) (words : List UInt64) (hlen : len + 64 < 2 ^ 64) :
    (hashPrefix len words).toBytes = Spec.Blake2s.blake2s [] [] [] 32 ((wordsToBytes words).take len) :=
  hashBytes_spec _ (by simp only [List.length_take]; omega)

end Tzel.Blake2s

/-! ## The guest's felt hashes -/

namespace Tzel.Impl

open Tzel Tzel.Blake2s

/-- **`hash1_with_iv` is RFC BLAKE2s** of the 32 bytes of `a`, with
personalization `p`, masked to 251 bits. -/
theorem hash1WithIv_spec (p : List UInt8) (a : Felt) :
    ∃ d : Felt, hash1WithIv (personalIV p) a = maskFelt d ∧
      d.toBytes = Spec.Blake2s.blake2s [] [] p 32 a.toBytes := by
  refine ⟨_, rfl, ?_⟩
  rw [compress_eq _ _ rfl, toBytes_pack _ (F_length _ _ _ _), lanes_personalIV,
    blake2s_32 _ _ (Felt.toBytes_length a), felt_bytes, zeros_bytes, ← wordsToBytes_append,
    blockWords_words _ rfl]
  rfl

/-- **`hash2_with_iv` is RFC BLAKE2s** of the 64 bytes of `a, b`. -/
theorem hash2WithIv_spec (p : List UInt8) (a b : Felt) :
    ∃ d : Felt, hash2WithIv (personalIV p) a b = maskFelt d ∧
      d.toBytes = Spec.Blake2s.blake2s [] [] p 32 (a.toBytes ++ b.toBytes) := by
  refine ⟨_, rfl, ?_⟩
  rw [compress_eq _ _ rfl, toBytes_pack _ (F_length _ _ _ _), lanes_personalIV,
    blake2s_64 _ _ (by simp [Felt.toBytes_length]), felt_bytes, felt_bytes, ← wordsToBytes_append,
    blockWords_words _ rfl]
  rfl

/-- **`hash3_with_iv` is RFC BLAKE2s** of the 96 bytes of `a, b, c` (two blocks). -/
theorem hash3WithIv_spec (p : List UInt8) (a b c : Felt) :
    ∃ d : Felt, hash3WithIv (personalIV p) a b c = maskFelt d ∧
      d.toBytes = Spec.Blake2s.blake2s [] [] p 32 (a.toBytes ++ b.toBytes ++ c.toBytes) := by
  refine ⟨_, rfl, ?_⟩
  rw [compress_eq _ _ rfl, toBytes_pack _ (F_length _ _ _ _), compress_eq _ _ rfl,
    lanes_pack _ (F_length _ _ _ _), lanes_personalIV,
    blake2s_96 _ _ (by simp [Felt.toBytes_length]), felt_bytes, felt_bytes, felt_bytes,
    ← wordsToBytes_append, List.take_left' (by rw [wordsToBytes_length]; rfl),
    List.drop_left' (by rw [wordsToBytes_length]; rfl), zeros_bytes, ← wordsToBytes_append,
    blockWords_words _ rfl, blockWords_words _ rfl]
  rfl

/-- **`commit` is RFC BLAKE2s** of the 160 bytes of `d_j, v, asset, rcm,
owner_tag` (three blocks). -/
theorem commitF_spec (d_j vF asset rcm otag : Felt) :
    ∃ d : Felt, commitF d_j vF asset rcm otag = maskFelt d ∧
      d.toBytes = Spec.Blake2s.blake2s [] [] "cmmtSP__".toUTF8.toList 32
        (d_j.toBytes ++ vF.toBytes ++ asset.toBytes ++ rcm.toBytes ++ otag.toBytes) := by
  have hiv : IV_COMMIT = personalIV "cmmtSP__".toUTF8.toList := by decide +kernel
  refine ⟨_, rfl, ?_⟩
  rw [compress_eq _ _ rfl, toBytes_pack _ (F_length _ _ _ _), compress_eq _ _ rfl,
    lanes_pack _ (F_length _ _ _ _), compress_eq _ _ rfl, lanes_pack _ (F_length _ _ _ _), hiv,
    lanes_personalIV, blake2s_160 _ _ (by simp [Felt.toBytes_length]), felt_bytes, felt_bytes,
    felt_bytes, felt_bytes, felt_bytes, ← wordsToBytes_append, ← wordsToBytes_append,
    ← wordsToBytes_append, ← wordsToBytes_append,
    show 64 = 8 * 8 from rfl, show 128 = 8 * 16 from rfl, wordsToBytes_take, wordsToBytes_drop,
    wordsToBytes_drop, wordsToBytes_take, zeros_bytes, ← wordsToBytes_append]
  simp only [List.cons_append, List.nil_append, List.take_succ_cons, List.take_zero,
    List.drop_succ_cons, List.drop_zero]
  rw [blockWords_words _ rfl, blockWords_words _ rfl, blockWords_words _ rfl]
  rfl

/-- **The guest's IVs are the RFC initial states** for a 32-byte unkeyed
digest with TzEL's personalizations (spec.md §"Domain Separation"):
none for the generic hash, `mrklSP__`, `nulfSP__`, `cmmtSP__`, `nktgSP__`,
`ownrSP__`, `sighSP__`. -/
theorem guest_ivs :
    IV_GENERIC = personalIV [] ∧ IV_MERKLE = personalIV "mrklSP__".toUTF8.toList ∧
    IV_NULLIFIER = personalIV "nulfSP__".toUTF8.toList ∧ IV_COMMIT = personalIV "cmmtSP__".toUTF8.toList ∧
    IV_NK_TAG = personalIV "nktgSP__".toUTF8.toList ∧ IV_OWNER = personalIV "ownrSP__".toUTF8.toList ∧
    IV_SIGHASH = personalIV "sighSP__".toUTF8.toList := by
  decide +kernel

end Tzel.Impl
