import Mathlib.Tactic

/-!
# Spec.Blake2s — BLAKE2s as RFC 7693 writes it

A transcription of RFC 7693 for BLAKE2s (`w = 32`, `r = 10`, `bb = 64`,
rotations `16, 12, 8, 7`), written from the RFC and not from the guest:

* §2.6 `IV`, §2.7 `SIGMA`;
* §2.3 `x >>> n` is rotation (`rotr`, `BitVec.rotateRight`);
* §2.4 little-endian byte order (`le32`, `wordBytes`);
* §3.1 the mixing function `G`, written as the RFC's eight sequential
  assignments to the working vector;
* §3.2 the compression function `F`, with the 2w-bit offset counter `t` and
  the final-block flag `f`;
* §2.8 the parameter block (`paramBlock`: digest length, key length,
  fanout 1, depth 1, salt and personalization; the RFC's §3.3 pseudocode is
  the special case of zero salt and personalization);
* §3.3 padding of the key and the data to blocks of `bb` zero-padded bytes, and
  the digest: the first `nn` bytes of `h` in little-endian order.

`Impl/Blake2sSpec.lean` proves the guest's word-level BLAKE2s equal to this.
-/

namespace Tzel.Spec.Blake2s

/-- §2.6 initialization vector. -/
def IV : List UInt32 :=
  [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

/-- §2.7 message schedule. -/
def SIGMA : List (List Nat) := [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]]

/-- §2.1 BLAKE2s: block bytes `bb`, rounds `r`, rotation constants. -/
def bb : Nat := 64
def r : Nat := 10
def R1 : Nat := 16
def R2 : Nat := 12
def R3 : Nat := 8
def R4 : Nat := 7

/-- §2.3 `x >>> n`: rotation of `x` by `n` bits to the right. -/
def rotr (x : UInt32) (n : Nat) : UInt32 := UInt32.ofBitVec (x.toBitVec.rotateRight n)

/-- §3.1 the mixing function `G`, its eight assignments in order. -/
def G (v : List UInt32) (a b c d : Nat) (x y : UInt32) : List UInt32 :=
  let v := v.set a (v[a]! + v[b]! + x)
  let v := v.set d (rotr (v[d]! ^^^ v[a]!) R1)
  let v := v.set c (v[c]! + v[d]!)
  let v := v.set b (rotr (v[b]! ^^^ v[c]!) R2)
  let v := v.set a (v[a]! + v[b]! + y)
  let v := v.set d (rotr (v[d]! ^^^ v[a]!) R3)
  let v := v.set c (v[c]! + v[d]!)
  v.set b (rotr (v[b]! ^^^ v[c]!) R4)

/-- §3.2 one round: the eight `G` calls with the schedule row `s`. -/
def round (m : List UInt32) (v : List UInt32) (s : List Nat) : List UInt32 :=
  let v := G v 0 4 8 12 m[s[0]!]! m[s[1]!]!
  let v := G v 1 5 9 13 m[s[2]!]! m[s[3]!]!
  let v := G v 2 6 10 14 m[s[4]!]! m[s[5]!]!
  let v := G v 3 7 11 15 m[s[6]!]! m[s[7]!]!
  let v := G v 0 5 10 15 m[s[8]!]! m[s[9]!]!
  let v := G v 1 6 11 12 m[s[10]!]! m[s[11]!]!
  let v := G v 2 7 8 13 m[s[12]!]! m[s[13]!]!
  G v 3 4 9 14 m[s[14]!]! m[s[15]!]!

/-- §3.2 the compression function `F(h, m, t, f)`: state `h` (8 words),
message block `m` (16 words), offset counter `t` (`2w = 64` bits), final-block
flag `f`. -/
def F (h m : List UInt32) (t : Nat) (f : Bool) : List UInt32 :=
  let v := h ++ IV
  let v := v.set 12 (v[12]! ^^^ UInt32.ofNat (t % 2 ^ 32))
  let v := v.set 13 (v[13]! ^^^ UInt32.ofNat (t / 2 ^ 32))
  let v := if f then v.set 14 (~~~ v[14]!) else v
  let v := (List.range r).foldl (fun v i => round m v SIGMA[i % 10]!) v
  (List.range 8).map fun i => h[i]! ^^^ v[i]! ^^^ v[i + 8]!

/-! ## Bytes (§2.4: little-endian) -/

/-- The word stored little-endian in the first four bytes of `b` (missing
bytes read as zero). -/
def le32 (b : List UInt8) : UInt32 :=
  UInt32.ofNat (b[0]!.toNat + 2 ^ 8 * b[1]!.toNat + 2 ^ 16 * b[2]!.toNat + 2 ^ 24 * b[3]!.toNat)

/-- The 16 words of a 64-byte block. -/
def blockWords (blk : List UInt8) : List UInt32 := (List.range 16).map fun i => le32 (blk.drop (4 * i))

/-- The four little-endian bytes of a word. -/
def wordBytes (w : UInt32) : List UInt8 := (List.range 4).map fun k => UInt8.ofNat (w.toNat / 2 ^ (8 * k) % 256)

/-- §2.8 the parameter block as eight words: digest length `nn`, key length
`kk`, fanout 1, depth 1, leaf length 0, node offset 0, node depth 0, inner
length 0, then the 8-byte salt and the 8-byte personalization. -/
def paramBlock (nn kk : Nat) (salt personal : List UInt8) : List UInt32 :=
  [UInt32.ofNat (nn + 2 ^ 8 * kk + 2 ^ 16 * 1 + 2 ^ 24 * 1), 0, 0, 0,
   le32 salt, le32 (salt.drop 4), le32 personal, le32 (personal.drop 4)]

/-- The initial state: `IV` xor the parameter block (§2.8; §3.3's
`h[0] := h[0] ^ 0x01010000 ^ (kk << 8) ^ nn` when salt and personalization
are zero). -/
def initState (nn kk : Nat) (salt personal : List UInt8) : List UInt32 :=
  List.zipWith (· ^^^ ·) IV (paramBlock nn kk salt personal)

/-- §3.3 the data blocks: the input padded with zero bytes to whole blocks,
cut into blocks of `bb` bytes. -/
def blocks (bs : List UInt8) : List (List UInt8) :=
  let n := (bs.length + bb - 1) / bb
  let padded := bs ++ List.replicate (bb * n - bs.length) 0
  (List.range n).map fun i => (padded.drop (bb * i)).take bb

/-- §3.3 `BLAKE2(d[0..dd-1], ll, kk, nn)`, with the parameter block of §2.8.
The key, if any, is the first data block; empty data is one zero block. -/
def blake2s (key salt personal : List UInt8) (nn : Nat) (msg : List UInt8) : List UInt8 :=
  let kk := key.length
  let ll := msg.length
  let d := (if kk = 0 then [] else blocks key) ++ blocks msg
  let d := if d = [] then [List.replicate bb 0] else d
  let h := initState nn kk salt personal
  let h := ((List.range (d.length - 1)).zip d).foldl
    (fun h (i, blk) => F h (blockWords blk) ((i + 1) * bb) false) h
  let h := F h (blockWords d.getLast!) (if kk = 0 then ll else ll + bb) true
  (h.flatMap wordBytes).take nn

/-! ## RFC 7693 test vectors -/

/-- Appendix C: BLAKE2s-256("abc"). -/
example : blake2s [] [] [] 32 [0x61, 0x62, 0x63] =
    [0x50, 0x8C, 0x5E, 0x8C, 0x32, 0x7C, 0x14, 0xE2, 0xE1, 0xA7, 0x2B, 0xA3, 0x4E, 0xEB, 0x45, 0x2F,
     0x37, 0x45, 0x8B, 0x20, 0x9E, 0xD6, 0x3A, 0x29, 0x4D, 0x99, 0x9B, 0x4C, 0x86, 0x67, 0x59, 0x82] := by
  decide +kernel

/-! Further vectors, computed with Python's `hashlib.blake2s` (the reference
C implementation): empty input, two blocks, personalization, keyed, short
digest. -/

example : blake2s [] [] [] 32 [] =
    [0x69, 0x21, 0x7A, 0x30, 0x79, 0x90, 0x80, 0x94, 0xE1, 0x11, 0x21, 0xD0, 0x42, 0x35, 0x4A, 0x7C,
     0x1F, 0x55, 0xB6, 0x48, 0x2C, 0xA1, 0xA5, 0x1E, 0x1B, 0x25, 0x0D, 0xFD, 0x1E, 0xD0, 0xEE, 0xF9] := by
  decide +kernel

example : blake2s [] [] [] 32 ((List.range 100).map UInt8.ofNat) =
    [0x81, 0xDC, 0xC3, 0xA5, 0x05, 0xEA, 0xCE, 0x3F, 0x87, 0x9D, 0x8F, 0x70, 0x27, 0x76, 0x77, 0x0F,
     0x9D, 0xF5, 0x0E, 0x52, 0x1D, 0x14, 0x28, 0xA8, 0x5D, 0xAF, 0x04, 0xF9, 0xAD, 0x21, 0x50, 0xE0] := by
  decide +kernel

/-- Personalization `mrklSP__`, as TzEL's Merkle hash uses it. -/
example : blake2s [] [] "mrklSP__".toUTF8.toList 32 ((List.range 64).map UInt8.ofNat) =
    [0xFA, 0xD1, 0xE4, 0x4C, 0x69, 0xE3, 0x1A, 0x06, 0xBC, 0x48, 0xF8, 0x4F, 0x50, 0xEA, 0x4E, 0x7E,
     0xD4, 0x9B, 0x6F, 0xE7, 0x9A, 0x10, 0x66, 0xCA, 0xC6, 0x0F, 0xA2, 0xA4, 0xDA, 0x49, 0xB8, 0xE5] := by
  decide +kernel

example : blake2s ((List.range 32).map UInt8.ofNat) [] [] 32 [0, 1, 2] =
    [0x1D, 0x22, 0x0D, 0xBE, 0x2E, 0xE1, 0x34, 0x66, 0x1F, 0xDF, 0x6D, 0x9E, 0x74, 0xB4, 0x17, 0x04,
     0x71, 0x05, 0x56, 0xF2, 0xF6, 0xE5, 0xA0, 0x91, 0xB2, 0x27, 0x69, 0x74, 0x45, 0xDB, 0xEA, 0x6B] := by
  decide +kernel

example : blake2s ((List.range 32).map UInt8.ofNat) [] [] 16 [] =
    [0x95, 0x36, 0xF9, 0xB2, 0x67, 0x65, 0x57, 0x43, 0xDE, 0xE9, 0x7B, 0x8A, 0x67, 0x0F, 0x9F, 0x53] := by
  decide +kernel

end Tzel.Spec.Blake2s
