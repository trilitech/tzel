import Tzel.Impl.Hashes
import Tzel.Spec.Lms

/-!
# Impl.Lmots — LM-OTS in the guest's word layout

Mirror of the LM-OTS part of `lib.rs` (`:305-465`):

| Lean                  | guest (`lib.rs`)                                   |
|-----------------------|----------------------------------------------------|
| `headerWord`          | `header_word` (`:312`)                             |
| `phase6`              | `phase6` (`:319`)                                  |
| `lmsHash54/86`        | `lms_hash54` (`:331`), `lms_hash86` (`:340`)       |
| `lmsId`               | `lms_id` (`:350`)                                  |
| `byteOf`              | `byte_of` (`:358`)                                 |
| `lmotsDigits`         | `lmots_digits` (`:364`)                            |
| `lmotsVerifierSteps`  | `lmots_verifier_steps` (`:384`)                    |
| `chainStep`           | `LmotsChainTemplate::step` (`:417`)                |
| `chain`               | `LmotsChainTemplate::chain` (`:405`)               |
| `cfChain`             | one iteration of the outer loop of `lmots_public_key_hash` (`:451-458`): the constant-flow chain that visits all 3 steps and hashes from its digit on |
| `pblcWords`           | the words `lmots_public_key_hash` streams (`:449-463`) |
| `lmotsPublicKeyHash`  | `lmots_public_key_hash` (`:440`)                   |

`lmots_public_key_hash` interleaves computing a chain end with streaming it
into the hash; here the chain ends are computed first (`chainEnds`) and then
streamed (`pblcWords`).  The streamed words are a function of the chain ends
only, so the value is the same.
-/

namespace Tzel.Impl

open Tzel Tzel.Blake2s Tzel.Spec

def D_PBLC : UInt64 := 0x8080
def D_MESG : UInt64 := 0x8181
def D_LEAF : UInt64 := 0x8282
def D_INTR : UInt64 := 0x8383
def LMOTS_TARGET_SUM : UInt32 := 180
def AUTH_DEPTH : Nat := 15

/-- `u32::swap_bytes`. -/
def swap32 (a : UInt32) : UInt32 :=
  ((a &&& 0xff) <<< 24) ||| (((a >>> 8) &&& 0xff) <<< 16) ||| (((a >>> 16) &&& 0xff) <<< 8) |||
    (a >>> 24)

/-- `u16::swap_bytes`. -/
def swap16 (b : UInt16) : UInt16 := (b <<< 8) ||| (b >>> 8)

/-- `header_word(a, b) = (a.swap_bytes() as u64) | (((b as u16).swap_bytes() as u64) << 32)`:
the 6 bytes `u32str(a) || u16str(b)` as a little-endian word. -/
def headerWord (a : UInt32) (b : UInt64) : UInt64 :=
  (swap32 a).toUInt64 ||| ((swap16 b.toUInt16).toUInt64 <<< 32)

/-- `phase6(header, a)`: `header (6 bytes) || a (32 bytes)` after `I`. -/
def phase6 (header : UInt64) (a : Felt) : List UInt64 :=
  [header ||| (a.w0 <<< 48), (a.w0 >>> 16) ||| (a.w1 <<< 48), (a.w1 >>> 16) ||| (a.w2 <<< 48),
   (a.w2 >>> 16) ||| (a.w3 <<< 48), a.w3 >>> 16]

abbrev LmsId := UInt64 × UInt64

/-- `H(I || header || a)`, 54 bytes. -/
def lmsHash54 (id : LmsId) (header : UInt64) (a : Felt) : Felt :=
  hashPrefix 54 ([id.1, id.2] ++ phase6 header a)

/-- `H(I || header || a || b)`, 86 bytes. -/
def lmsHash86 (id : LmsId) (header : UInt64) (a b : Felt) : Felt :=
  let w := phase6 header a
  let v := phase6 (w.getD 4 0) b
  hashPrefix 86 ([id.1, id.2] ++ w.take 4 ++ v)

/-- The identifier words of `auth_pub_seed = I || 0^16`. -/
def idOf (seed : Felt) : LmsId := (seed.w0, seed.w1)

/-- `lms_id` (`lib.rs:350`). -/
def lmsId (seed : Felt) : Res LmsId :=
  if seed.w2 ≠ 0 ∨ seed.w3 ≠ 0 then .error .BadAuthPubSeed else .ok (seed.w0, seed.w1)

/-- `byte_of(w, k) = (w[k >> 3] >> ((k & 7) * 8)) as u8`. -/
def byteOf (w : Felt) (k : Nat) : UInt8 := w.byte k

def digitsOfByte (b : UInt8) : List UInt8 := [(b >>> 6) &&& 3, (b >>> 4) &&& 3, (b >>> 2) &&& 3, b &&& 3]

/-- `12 - u32::from(d[0] + d[1] + d[2] + d[3])`. -/
def byteWork (b : UInt8) : UInt32 :=
  let d0 : UInt8 := (b >>> 6) &&& 3
  let d1 : UInt8 := (b >>> 4) &&& 3
  let d2 : UInt8 := (b >>> 2) &&& 3
  let d3 : UInt8 := b &&& 3
  12 - (d0 + d1 + d2 + d3).toUInt32

/-- The five checksum digits from `ck = ((sum << LMOTS_LS) as u16).to_be_bytes()`. -/
def cksmDigitsGuest (sum : UInt32) : List UInt8 :=
  let ck := (sum <<< 6).toUInt16
  let ck0 := (ck >>> 8).toUInt8
  let ck1 := ck.toUInt8
  [(ck0 >>> 6) &&& 3, (ck0 >>> 4) &&& 3, (ck0 >>> 2) &&& 3, ck0 &&& 3, (ck1 >>> 6) &&& 3]

/-- `lmots_digits(id, q, c, message)` (`lib.rs:364`). -/
def lmotsDigits (id : LmsId) (q : UInt32) (c msg : Felt) : List UInt8 :=
  let qd := lmsHash86 id (headerWord q D_MESG) c msg
  let ds := (List.range 32).flatMap fun k => digitsOfByte (byteOf qd k)
  let sum := (List.range 32).foldl (fun s k => s + byteWork (byteOf qd k)) (0 : UInt32)
  ds ++ cksmDigitsGuest sum

/-- `lmots_verifier_steps` (`lib.rs:384`). -/
def lmotsVerifierSteps (digits : List UInt8) : UInt32 :=
  digits.foldl (fun s a => s + (3 - a.toUInt32)) 0

/-- `LmotsChainTemplate::step(q, i, j, tmp)`: the 55-byte message
`I || u32str(q) || u16str(i) || u8str(j) || tmp` (`lib.rs:417`). -/
def chainStep (id : LmsId) (q : UInt32) (i : UInt16) (j : UInt32) (tmp : Felt) : Felt :=
  let qi := headerWord q i.toUInt64
  hashPrefix 55 [id.1, id.2, qi ||| (j.toUInt64 <<< 48) ||| (tmp.w0 <<< 56),
    (tmp.w0 >>> 8) ||| (tmp.w1 <<< 56), (tmp.w1 >>> 8) ||| (tmp.w2 <<< 56),
    (tmp.w2 >>> 8) ||| (tmp.w3 <<< 56), tmp.w3 >>> 8]

/-- `n` iterations of the `while j < to` loop starting at `j`. -/
def chainLoop (id : LmsId) (q : UInt32) (i : UInt16) : Nat → Felt → UInt32 → Felt
  | 0, tmp, _ => tmp
  | n + 1, tmp, j => chainLoop id q i n (chainStep id q i j tmp) (j + 1)

/-- `LmotsChainTemplate::chain(q, i, x, from, to)` (`lib.rs:405`). -/
def chain (id : LmsId) (q : UInt32) (i : UInt16) (x : Felt) (frm upto : UInt32) : Felt :=
  chainLoop id q i (upto.toNat - frm.toNat) x frm

/-- The constant-flow chain of `lmots_public_key_hash`:
`for j in 0..3 { if a_i <= j { tmp = step(q, i, j, tmp) } }`. -/
def cfChain (id : LmsId) (q : UInt32) (i : Nat) (a : UInt8) (x : Felt) : Felt :=
  (List.range 3).foldl
    (fun tmp j => if a.toUInt64 ≤ (UInt64.ofNat j) then chainStep id q i.toUInt16 j.toUInt32 tmp else tmp) x

/-- Chain ends `z_i` for `i = 0 .. p-1`. -/
def chainEnds (id : LmsId) (q : UInt32) : Nat → List Felt → List UInt8 → List Felt
  | i, x :: xs, a :: as => cfChain id q i a x :: chainEnds id q (i + 1) xs as
  | _, _, _ => []

/-- The words `lmots_public_key_hash` streams: `[I] ++ phase6 chunks ++ [carry]`. -/
def pblcBody : UInt64 → List Felt → List UInt64
  | carry, [] => [carry]
  | carry, z :: zs => let w := phase6 carry z; w.take 4 ++ pblcBody (w.getD 4 0) zs

def pblcWords (id : LmsId) (q : UInt32) (zs : List Felt) : List UInt64 :=
  [id.1, id.2] ++ pblcBody (headerWord q D_PBLC) zs

/-- `K = H(I || u32str(q) || u16str(D_PBLC) || z_0 || ... || z_132)`. -/
def pblcHash (id : LmsId) (q : UInt32) (zs : List Felt) : Felt :=
  hashPrefix (22 + 32 * 133) (pblcWords id q zs)

/-- `lmots_public_key_hash(id, q, x, a)` (`lib.rs:440`). -/
def lmotsPublicKeyHash (id : LmsId) (q : UInt32) (x : List Felt) (a : List UInt8) : Felt :=
  pblcHash id q (chainEnds id q 0 x a)

/-! ## Proofs: byte-level digits and checksum -/


theorem nat_and3 (n : Nat) : n &&& 3 = n % 4 := Nat.and_two_pow_sub_one_eq_mod n 2

theorem nat_and3' (n : Nat) : 3 &&& n = n % 4 := by rw [Nat.and_comm]; exact nat_and3 n

theorem range_four {α : Type} (n : Nat) (f : Nat → α) :
    (List.range (4 * n)).map f =
      (List.range n).flatMap (fun k => [f (4 * k), f (4 * k + 1), f (4 * k + 2), f (4 * k + 3)]) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [show 4 * (n + 1) = 4 * n + 1 + 1 + 1 + 1 by ring]
    simp only [List.range_succ, List.map_append, List.flatMap_append, ← ih]
    simp

theorem digitsOfByte_toNat (b : UInt8) : (digitsOfByte b).map UInt8.toNat =
    [b.toNat / 64 % 4, b.toNat / 16 % 4, b.toNat / 4 % 4, b.toNat % 4] := by
  simp [digitsOfByte, nat_and3, Nat.shiftRight_eq_div_pow]

theorem coef_eq (qd : Felt) :
    ((List.range 32).flatMap fun k => digitsOfByte (byteOf qd k)).map UInt8.toNat =
      coefRfc qd.toBytes := by
  rw [coefRfc, show lmots_msg_digits = 4 * 32 from rfl, range_four, List.map_flatMap]
  apply List.flatMap_congr
  intro k hk
  rw [List.mem_range] at hk
  rw [digitsOfByte_toNat]
  have hb : qd.toBytes.getD k 0 = byteOf qd k := by
    simp [Felt.toBytes, byteOf, hk]
  rw [show (4 * k) * 2 / 8 = k by omega, show 4 * k % (8 / 2) = 0 by omega,
    show (4 * k + 1) * 2 / 8 = k by omega, show (4 * k + 1) % (8 / 2) = 1 by omega,
    show (4 * k + 2) * 2 / 8 = k by omega, show (4 * k + 2) % (8 / 2) = 2 by omega,
    show (4 * k + 3) * 2 / 8 = k by omega, show (4 * k + 3) % (8 / 2) = 3 by omega, hb]
  simp [nat_and3', Nat.shiftRight_eq_div_pow]

theorem byteWork_toNat (b : UInt8) : (byteWork b).toNat =
    12 - (b.toNat / 64 % 4 + b.toNat / 16 % 4 + b.toNat / 4 % 4 + b.toNat % 4) := by
  unfold byteWork
  simp only
  generalize hS : ((b >>> (6:UInt8) &&& (3:UInt8)) + (b >>> (4:UInt8) &&& (3:UInt8)) +
    (b >>> (2:UInt8) &&& (3:UInt8)) + (b &&& (3:UInt8)) : UInt8) = S
  have hSn : S.toNat = b.toNat / 64 % 4 + b.toNat / 16 % 4 + b.toNat / 4 % 4 + b.toNat % 4 := by
    subst hS
    simp [nat_and3, Nat.shiftRight_eq_div_pow]
    omega
  rw [UInt32.toNat_sub_of_le]
  · simp [hSn]
  · rw [UInt32.le_iff_toNat_le]; simp [hSn]; omega

theorem byteWork_le (b : UInt8) : (byteWork b).toNat ≤ 12 := by rw [byteWork_toNat]; omega

theorem foldl_u32_sum (L : List Nat) (g : Nat → UInt32) (s0 : UInt32)
    (hb : s0.toNat + (L.map fun k => (g k).toNat).sum < 2 ^ 32) :
    (L.foldl (fun s k => s + g k) s0).toNat = s0.toNat + (L.map fun k => (g k).toNat).sum := by
  induction L generalizing s0 with
  | nil => simp
  | cons k ks ih =>
    simp only [List.map_cons, List.sum_cons] at hb ⊢
    simp only [List.foldl_cons]
    rw [ih]
    · rw [UInt32.toNat_add]; rw [Nat.mod_eq_of_lt (by omega)]; omega
    · rw [UInt32.toNat_add, Nat.mod_eq_of_lt (by omega)]; omega

theorem verifierSteps_flatMap (L : List Nat) (h : Nat → UInt8) :
    verifierSteps ((L.flatMap fun k => digitsOfByte (h k)).map UInt8.toNat) =
      (L.map fun k => (byteWork (h k)).toNat).sum := by
  induction L with
  | nil => rfl
  | cons k ks ih =>
    simp only [List.flatMap_cons, List.map_append, List.map_cons, List.sum_cons]
    rw [← ih]
    simp only [verifierSteps, List.map_append, List.sum_append, digitsOfByte_toNat, byteWork_toNat]
    simp [lmots_chain_len_val]
    omega

theorem sum_bound (L : List Nat) (h : Nat → UInt8) :
    (L.map fun k => (byteWork (h k)).toNat).sum ≤ 12 * L.length := by
  induction L with
  | nil => simp
  | cons k ks ih =>
    simp only [List.map_cons, List.sum_cons, List.length_cons]
    have := byteWork_le (h k); omega

theorem cksm_eq (sum : UInt32) (h : sum.toNat ≤ 384) :
    (cksmDigitsGuest sum).map UInt8.toNat = cksmDigitsRfc sum.toNat := by
  simp [cksmDigitsGuest, cksmDigitsRfc, lmots_cksm_digits, lmots_ls, List.range_succ,
    nat_and3, Nat.shiftRight_eq_div_pow, UInt16.toNat_shiftRight, Nat.shiftLeft_eq]
  omega

/-- The guest's byte-level digits are the RFC digits `Q || Cksm(Q)`. -/
theorem lmotsDigits_toNat (id : LmsId) (q : UInt32) (c msg : Felt) :
    (lmotsDigits id q c msg).map UInt8.toNat =
      lmotsDigitsOf (fun Q => coefRfc Q.toBytes) (lmsHash86 id (headerWord q D_MESG) c msg) := by
  unfold lmotsDigits lmotsDigitsOf
  generalize lmsHash86 id (headerWord q D_MESG) c msg = qd
  simp only [List.map_append, coef_eq]
  congr 1
  have hb := sum_bound (List.range 32) (byteOf qd)
  simp only [List.length_range] at hb
  have hs := foldl_u32_sum (List.range 32) (fun k => byteWork (byteOf qd k)) 0 (by simp; omega)
  have hc : checksum (coefRfc qd.toBytes) = ((List.range 32).map fun k => (byteWork (byteOf qd k)).toNat).sum := by
    rw [checksum, ← coef_eq, verifierSteps_flatMap]
  rw [cksm_eq _ (by rw [hs]; simp; omega), ← cksmDigitsRfc_eq, hs, hc]
  · simp
  · rw [hc]; simp [lmots_cksm_digits]; omega

theorem lmotsDigits_range (id : LmsId) (q : UInt32) (c msg : Felt) :
    ∀ d ∈ lmotsDigits id q c msg, d.toNat ≤ 3 := by
  intro d hd
  have h : d.toNat ∈ (lmotsDigits id q c msg).map UInt8.toNat := List.mem_map_of_mem hd
  rw [lmotsDigits_toNat] at h
  simp only [lmotsDigitsOf, cksmDigits, List.mem_append, List.mem_reverse] at h
  rcases h with h | h
  · exact coefRfc_range _ _ h
  · exact base4Digits_range _ _ _ h

theorem lmotsDigits_length (id : LmsId) (q : UInt32) (c msg : Felt) :
    (lmotsDigits id q c msg).length = lmots_p := by
  have h := congrArg List.length (lmotsDigits_toNat id q c msg)
  simp only [List.length_map] at h
  rw [h]; simp [lmotsDigitsOf, cksmDigits, coefRfc_length, base4Digits_length, lmots_p]

/-- `lmots_verifier_steps` computes `Σ (3 - a_i)` without wrap-around. -/
theorem lmotsVerifierSteps_toNat (ds : List UInt8) (hr : ∀ d ∈ ds, d.toNat ≤ 3)
    (hl : ds.length ≤ 1000) : (lmotsVerifierSteps ds).toNat = verifierSteps (ds.map UInt8.toNat) := by
  unfold lmotsVerifierSteps verifierSteps
  have key : ∀ (L : List UInt8) (s0 : UInt32), (∀ d ∈ L, d.toNat ≤ 3) → s0.toNat + 3 * L.length < 2 ^ 32 →
      (L.foldl (fun s a => s + (3 - a.toUInt32)) s0).toNat =
        s0.toNat + ((L.map UInt8.toNat).map fun d => lmots_chain_len - d).sum := by
    intro L
    induction L with
    | nil => intro s0 _ _; simp
    | cons a as ih =>
      intro s0 hr hb
      simp only [List.mem_cons, forall_eq_or_imp] at hr
      simp only [List.foldl_cons, List.map_cons, List.sum_cons, List.length_cons] at hb ⊢
      have ha : (3 - a.toUInt32).toNat = 3 - a.toNat := by
        rw [UInt32.toNat_sub_of_le]
        · simp
        · rw [UInt32.le_iff_toNat_le]; simp; omega
      have hstep : (s0 + (3 - a.toUInt32)).toNat = s0.toNat + (3 - a.toNat) := by
        rw [UInt32.toNat_add, ha, Nat.mod_eq_of_lt (by omega)]
      rw [ih _ hr.2 (by rw [hstep]; omega), hstep, lmots_chain_len_val]
      omega
  rw [key ds 0 hr (by simp; omega)]; simp

/-! ### Chains -/

/-- The chain step as an instance of the spec's `F I q i j tmp`. -/
def chainF (I : Felt) (q i j : Nat) (x : Felt) : Felt :=
  chainStep (idOf I) q.toUInt32 i.toUInt16 j.toUInt32 x

/-- `LmotsChainTemplate::chain` (used by signers and key generation) is the
spec's chain iteration, as long as the `u32` step counter does not wrap. -/
theorem chainLoop_eq (seed : Felt) (q : UInt32) (i : UInt16) :
    ∀ (n : Nat) (x : Felt) (j : UInt32), j.toNat + n < 2 ^ 32 →
      chainLoop (idOf seed) q i n x j = iter chainF n x seed q.toNat i.toNat j.toNat := by
  intro n
  induction n with
  | zero => intro x j _; rfl
  | succ n ih =>
    intro x j hj
    have hj1 : (j + 1).toNat = j.toNat + 1 := by
      rw [UInt32.toNat_add]; simp; omega
    simp only [chainLoop, iter_succ_unfold]
    rw [ih _ _ (by omega), hj1]
    simp [step, chainF]

theorem chain_eq (seed : Felt) (q : UInt32) (i : UInt16) (x : Felt) (frm upto : UInt32) :
    chain (idOf seed) q i x frm upto =
      iter chainF (upto.toNat - frm.toNat) x seed q.toNat i.toNat frm.toNat :=
  chainLoop_eq seed q i _ x frm (by have := upto.toNat_lt; have := frm.toNat_lt; omega)

theorem cfChain_eq (seed : Felt) (q : UInt32) (i : Nat) (a : UInt8) (x : Felt) :
    cfChain (idOf seed) q i a x = iter chainF (lmots_chain_len - a.toNat) x seed q.toNat i a.toNat := by
  have hle : ∀ j : Nat, j < 3 → (a.toUInt64 ≤ UInt64.ofNat j ↔ a.toNat ≤ j) := by
    intro j hj; rw [UInt64.le_iff_toNat_le]; simp; omega
  have hq : q.toNat.toUInt32 = q := by simp
  unfold cfChain
  simp only [List.range_succ, List.range_zero, List.nil_append, List.cons_append, List.foldl_cons, List.foldl_nil,
    lmots_chain_len_val]
  rw [if_congr (hle 0 (by norm_num)) rfl rfl, if_congr (hle 1 (by norm_num)) rfl rfl,
    if_congr (hle 2 (by norm_num)) rfl rfl]
  rcases (by omega : a.toNat = 0 ∨ a.toNat = 1 ∨ a.toNat = 2 ∨ 3 ≤ a.toNat) with h | h | h | h
  · simp [h, iter, step, chainF, hq]
  · simp [h, iter, step, chainF, hq]
  · simp [h, iter, step, chainF, hq]
  · rw [show 3 - a.toNat = 0 by omega]
    simp [show ¬ a.toNat ≤ 0 by omega, show ¬ a.toNat ≤ 1 by omega, show ¬ a.toNat ≤ 2 by omega, iter]

theorem chainEnds_eq (seed : Felt) (q : UInt32) :
    ∀ (i : Nat) (xs : List Felt) (as : List UInt8),
      chainEnds (idOf seed) q i xs as = recoverAll chainF seed q.toNat i (as.map UInt8.toNat) xs := by
  intro i xs
  induction xs generalizing i with
  | nil => intro as; cases as <;> rfl
  | cons x xs ih =>
    intro as
    cases as with
    | nil => rfl
    | cons a as =>
      simp only [chainEnds, List.map_cons, recoverAll, recoverEndpoint]
      rw [cfChain_eq, ih]

end Tzel.Impl
