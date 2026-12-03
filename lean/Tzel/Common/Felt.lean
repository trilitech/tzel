import Mathlib.Tactic

/-!
# Common.Felt — the guest's concrete felt representation

The leanVM guest (`third_party/leanvm/programs/tzel/guest/src/lib.rs:12`)
represents every 256-bit value (and every 251-bit TzEL felt) as
`pub type Felt = [u64; 4]`: four little-endian 64-bit words.  The `Impl`
layer uses exactly this representation, so it is executable and can be
compared word-for-word with the Rust guest.

The `Spec` layer does *not* use this type: it is generic over an abstract felt
type `F` (see `Tzel.CR` for why), and the `Impl` layer instantiates `F := Felt`.
-/

namespace Tzel

/-- `[u64; 4]`, little-endian words (`lib.rs:12`). -/
structure Felt where
  w0 : UInt64
  w1 : UInt64
  w2 : UInt64
  w3 : UInt64
  deriving DecidableEq, Repr, Inhabited

namespace Felt

/-- `ZERO` / `ASSET_TEZ` (`lib.rs:15`, `lib.rs:18`). -/
def zero : Felt := ⟨0, 0, 0, 0⟩

/-- `u64_to_felt` (`lib.rs:112`). -/
def ofU64 (v : UInt64) : Felt := ⟨v, 0, 0, 0⟩

theorem ofU64_injective : Function.Injective ofU64 := by
  intro a b h; simp [ofU64] at h; exact h

/-- Word `k` (`d[k]` in Rust). -/
def word (f : Felt) : Fin 4 → UInt64
  | 0 => f.w0
  | 1 => f.w1
  | 2 => f.w2
  | 3 => f.w3

def toWords (f : Felt) : List UInt64 := [f.w0, f.w1, f.w2, f.w3]

/-- Byte `k` (`0 ≤ k < 32`) of the 32-byte little-endian encoding; the
guest's `byte_of` (`lib.rs:358`) is this function. -/
def byte (f : Felt) (k : Nat) : UInt8 :=
  let w := match k / 8 with
    | 0 => f.w0
    | 1 => f.w1
    | 2 => f.w2
    | _ => f.w3
  (w >>> (UInt64.ofNat ((k % 8) * 8))).toUInt8

/-- The 32 bytes of the little-endian encoding (spec.md "Felt252 Representation"). -/
def toBytes (f : Felt) : List UInt8 := (List.range 32).map f.byte

theorem toBytes_length (f : Felt) : f.toBytes.length = 32 := by
  simp [toBytes]

/-! ### Hex I/O (conformance driver only; byte order = little-endian bytes) -/

def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def byteHex (b : UInt8) : String :=
  String.ofList [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)]

def toHex (f : Felt) : String :=
  String.join (f.toBytes.map byteHex)

def hexVal (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 55)
  else none

/-- Little-endian bytes → u64. -/
def wordOfBytes (bs : List Nat) : UInt64 :=
  (bs.zipIdx.foldl (fun acc (b, i) => acc ||| (UInt64.ofNat b <<< UInt64.ofNat (8 * i))) 0)

def parseBytes : List Char → Option (List Nat)
  | [] => some []
  | a :: b :: rest => do
      let x ← hexVal a
      let y ← hexVal b
      let r ← parseBytes rest
      pure ((16 * x + y) :: r)
  | _ => none

def ofHex (s : String) : Option Felt := do
  let bs ← parseBytes s.toList
  if bs.length ≠ 32 then none
  else
    pure ⟨wordOfBytes (bs.take 8), wordOfBytes ((bs.drop 8).take 8),
          wordOfBytes ((bs.drop 16).take 8), wordOfBytes ((bs.drop 24).take 8)⟩

end Felt

end Tzel
