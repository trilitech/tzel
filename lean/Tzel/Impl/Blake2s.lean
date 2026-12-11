import Tzel.Common.Felt

/-!
# Impl.Blake2s — executable BLAKE2s-256 (RFC 7693)

Mirrors the word-level API the guest uses:

* `compress h m t last` — the BLAKE2s compression on a chaining value of four
  little-endian u64 words and a block of eight u64 words; the guest's
  `exact::compress` (`lib.rs:187`) / `leanvm_guest::blake2s_compress`
  (leanVM `sdk/src/blake2s.rs:488`, portable version `:525`);
* `hashPrefix len words` — plain (unkeyed, 32-byte digest) BLAKE2s-256 of the
  first `len` bytes of the little-endian encoding of `words`; this is
  `leanvm_guest::hash_prefix_with::<LEN>` (`blake2s.rs:286`) and
  `Template::digest_prefix::<LEN>` (`blake2s.rs:201`).

The circuit proofs never unfold these definitions: the `Spec` layer treats
every hash as an abstract function and the refinement proofs are agnostic to
the hash.  `Impl/Blake2sSpec.lean` proves this implementation equal to RFC
7693 as transcribed in `Spec/Blake2s.lean` (ROADMAP B6).  That it mirrors the
Rust guest is checked by the conformance test (`lean/difftest/`).
-/

namespace Tzel.Blake2s

def IV32 : Array UInt32 :=
  #[0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

def SIGMA : Array (Array Nat) := #[
  #[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  #[14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  #[11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  #[7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  #[9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  #[2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  #[12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  #[13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  #[6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  #[10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]]

@[inline] def rotr (x : UInt32) (n : UInt32) : UInt32 := (x >>> n) ||| (x <<< (32 - n))

/-- The 32-bit little-endian lane `i` of a word array. -/
@[inline] def lane (ws : Array UInt64) (i : Nat) : UInt32 :=
  (ws[i / 2]! >>> (UInt64.ofNat (32 * (i % 2)))).toUInt32

def mix (v : Array UInt32) (a b c d : Nat) (x y : UInt32) : Array UInt32 :=
  let va := v[a]! + v[b]! + x
  let vd := rotr (v[d]! ^^^ va) 16
  let vc := v[c]! + vd
  let vb := rotr (v[b]! ^^^ vc) 12
  let va := va + vb + y
  let vd := rotr (vd ^^^ va) 8
  let vc := vc + vd
  let vb := rotr (vb ^^^ vc) 7
  ((v.set! a va).set! b vb |>.set! c vc).set! d vd

def round (m : Array UInt32) (v : Array UInt32) (s : Array Nat) : Array UInt32 :=
  let v := mix v 0 4 8 12 m[s[0]!]! m[s[1]!]!
  let v := mix v 1 5 9 13 m[s[2]!]! m[s[3]!]!
  let v := mix v 2 6 10 14 m[s[4]!]! m[s[5]!]!
  let v := mix v 3 7 11 15 m[s[6]!]! m[s[7]!]!
  let v := mix v 0 5 10 15 m[s[8]!]! m[s[9]!]!
  let v := mix v 1 6 11 12 m[s[10]!]! m[s[11]!]!
  let v := mix v 2 7 8 13 m[s[12]!]! m[s[13]!]!
  mix v 3 4 9 14 m[s[14]!]! m[s[15]!]!

/-- RFC 7693 §3.2 compression, on u64-packed words (`blake2s.rs:525`). -/
def compressArr (h : Array UInt64) (block : Array UInt64) (t : UInt64) (last : Bool) : Array UInt64 :=
  let m : Array UInt32 := (Array.range 16).map (lane block)
  let v0 : Array UInt32 := (Array.range 16).map fun i => if i < 8 then lane h i else IV32[i - 8]!
  let v0 := v0.set! 12 (v0[12]! ^^^ t.toUInt32)
  let v0 := v0.set! 13 (v0[13]! ^^^ (t >>> 32).toUInt32)
  let v0 := if last then v0.set! 14 (~~~ v0[14]!) else v0
  let v := SIGMA.foldl (round m) v0
  let word (i : Nat) : UInt64 := (lane h i ^^^ v[i]! ^^^ v[i + 8]!).toUInt64
  (Array.range 4).map fun k => word (2 * k) ||| (word (2 * k + 1) <<< 32)

/-- `compress(h, m, t, last)` on a `Felt`-shaped chaining value. -/
def compress (h : Felt) (m : List UInt64) (t : UInt64) (last : Bool) : Felt :=
  let r := compressArr h.toWords.toArray (m ++ List.replicate (8 - m.length) 0).toArray t last
  ⟨r[0]!, r[1]!, r[2]!, r[3]!⟩

/-- The plain BLAKE2s-256 IV with the parameter block (no key, 32-byte digest)
folded in (`blake2s.rs:14`). -/
def IV : Felt :=
  ⟨0xBB67AE85_6A09E667 ^^^ 0x01010020, 0xA54FF53A_3C6EF372, 0x9B05688C_510E527F, 0x5BE0CD19_1F83D9AB⟩

def wordsToBytes (ws : List UInt64) : List UInt8 :=
  ws.flatMap fun w => (List.range 8).map fun k => (w >>> UInt64.ofNat (8 * k)).toUInt8

def bytesToWord (bs : List UInt8) : UInt64 :=
  (bs.zipIdx.foldl (fun acc (b, i) => acc ||| (b.toUInt64 <<< UInt64.ofNat (8 * i))) 0)

def bytesToWords : List UInt8 → List UInt64
  | [] => []
  | b :: bs => bytesToWord ((b :: bs).take 8) :: bytesToWords (bs.drop 7)
termination_by bs => bs.length
decreasing_by simp

/-- BLAKE2s-256 of a byte string, as four little-endian words. -/
def hashBytes (bs : List UInt8) : Felt :=
  let len := bs.length
  let nblocks := max 1 ((len + 63) / 64)
  let padded := bs ++ List.replicate (64 * nblocks - len) 0
  let rec go (h : Felt) (i : Nat) (fuel : Nat) : Felt :=
    match fuel with
    | 0 => h
    | fuel + 1 =>
      let blk := bytesToWords ((padded.drop (64 * i)).take 64)
      if i + 1 = nblocks then compress h blk (UInt64.ofNat len) true
      else go (compress h blk (UInt64.ofNat (64 * (i + 1))) false) (i + 1) fuel
  go IV 0 nblocks

/-- `hash_prefix_with::<len>` / `digest_prefix::<len>`: BLAKE2s-256 of the
first `len` bytes of the little-endian bytes of `words`. -/
def hashPrefix (len : Nat) (words : List UInt64) : Felt :=
  hashBytes ((wordsToBytes words).take len)

end Tzel.Blake2s
