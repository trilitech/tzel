import Tzel.Impl.Blake2s
import Tzel.Spec.Hashes

/-!
# Impl.Hashes — the guest's felt hashes and constant-flow helpers

Mirror of `third_party/leanvm/programs/tzel/guest/src/lib.rs`:

| Lean                | guest (`lib.rs`)                         |
|---------------------|------------------------------------------|
| `TzelError`         | `enum TzelError` (`:70`)                 |
| `IV_*`              | `IV_GENERIC .. IV_SIGHASH` (`:141-182`)  |
| `maskFelt`          | `mask_felt` (`:199`)                     |
| `hash1WithIv`       | `hash1_with_iv` (`:205`)                 |
| `hash2WithIv`       | `hash2_with_iv` (`:216`)                 |
| `hash3WithIv`       | `hash3_with_iv` (`:232`)                 |
| `commitF`/`commit`  | `commit` (`:253`)                        |
| `deriveRcm`         | `derive_rcm` (`:266`)                    |
| `deriveNkTag`       | `derive_nk_tag` (`:272`)                 |
| `ownerTag`          | `owner_tag` (`:277`)                     |
| `nullifier`         | `nullifier` (`:282`)                     |
| `sighashFold`       | `sighash_fold` (`:288`)                  |
| `hash2Merkle`       | `hash2_merkle` (`:227`)                  |
| `ctEq`              | `ct_eq` (`:537`)                         |
| `ctOrder`           | `ct_order` (`:544`)                      |
| `assetClass`        | `asset_class` (`:553`)                   |
| `ctRoute`           | `ct_route` (`:564`)                      |

`opaque` (`:529`, `opaqueVal` here) is the identity on values (an empty `asm!` that only hides
the value from the optimizer) and is modelled as such.  Rust `u128`
accumulators are modelled as `Nat` with explicit wrap-around (`u128Add`); the
refinement proofs show the wrap never happens.
-/

namespace Tzel.Impl

open Tzel Tzel.Blake2s

/-- `enum TzelError` (`lib.rs:70`). -/
inductive TzelError where
  | ProducerAssetNotTez | ProducerFeeZero | BadCommitment | BadProducerCommitment
  | BadPubkeyHash | AuthKeyIndexOutOfRange | BadAuthPubSeed | LmotsTargetSumMismatch
  | AuthRootMismatch | BadInputCount | BadAsset | MerkleIndexOutOfRange | MerkleRootMismatch
  | BadNullifier | DuplicateNullifier | TezBalanceMismatch | PrimaryBalanceMismatch
  | BadDisabledChangeSlot | PublicAmountZero
  deriving DecidableEq, Repr

abbrev Res (α : Type) := Except TzelError α

def IV_GENERIC : Felt := ⟨0xBB67AE856B08E647, 0xA54FF53A3C6EF372, 0x9B05688C510E527F, 0x5BE0CD191F83D9AB⟩
def IV_MERKLE : Felt := ⟨0xBB67AE856B08E647, 0xA54FF53A3C6EF372, 0x9B05688C510E527F, 0x04BF9D4A73E8ABC6⟩
def IV_NULLIFIER : Felt := ⟨0xBB67AE856B08E647, 0xA54FF53A3C6EF372, 0x9B05688C510E527F, 0x04BF9D4A79EFACC5⟩
def IV_COMMIT : Felt := ⟨0xBB67AE856B08E647, 0xA54FF53A3C6EF372, 0x9B05688C510E527F, 0x04BF9D4A6BEEB4C8⟩
def IV_NK_TAG : Felt := ⟨0xBB67AE856B08E647, 0xA54FF53A3C6EF372, 0x9B05688C510E527F, 0x04BF9D4A78F7B2C5⟩
def IV_OWNER : Felt := ⟨0xBB67AE856B08E647, 0xA54FF53A3C6EF372, 0x9B05688C510E527F, 0x04BF9D4A6DEDAEC4⟩
def IV_SIGHASH : Felt := ⟨0xBB67AE856B08E647, 0xA54FF53A3C6EF372, 0x9B05688C510E527F, 0x04BF9D4A77E4B0D8⟩

def FELT_HIGH_MASK : UInt64 := 0x07FFFFFFFFFFFFFF
def TAG_RCM : UInt64 := 0x0072636D

def maskFelt (d : Felt) : Felt := { d with w3 := d.w3 &&& FELT_HIGH_MASK }

def hash1WithIv (iv a : Felt) : Felt := maskFelt (compress iv [a.w0, a.w1, a.w2, a.w3, 0, 0, 0, 0] 32 true)

def hash1 (a : Felt) : Felt := hash1WithIv IV_GENERIC a

def hash2WithIv (iv a b : Felt) : Felt :=
  maskFelt (compress iv [a.w0, a.w1, a.w2, a.w3, b.w0, b.w1, b.w2, b.w3] 64 true)

def hash2Generic (a b : Felt) : Felt := hash2WithIv IV_GENERIC a b

def hash2Merkle (a b : Felt) : Felt := hash2WithIv IV_MERKLE a b

def hash3WithIv (iv a b c : Felt) : Felt :=
  let s1 := compress iv [a.w0, a.w1, a.w2, a.w3, b.w0, b.w1, b.w2, b.w3] 64 false
  maskFelt (compress s1 [c.w0, c.w1, c.w2, c.w3, 0, 0, 0, 0] 96 true)

/-- `commit` with the value already encoded as a felt (the body of
`lib.rs:253` after `let v_felt = u64_to_felt(v)`). -/
def commitF (d_j vF asset rcm otag : Felt) : Felt :=
  let s1 := compress IV_COMMIT [d_j.w0, d_j.w1, d_j.w2, d_j.w3, vF.w0, vF.w1, vF.w2, vF.w3] 64 false
  let s2 := compress s1 [asset.w0, asset.w1, asset.w2, asset.w3, rcm.w0, rcm.w1, rcm.w2, rcm.w3] 128 false
  maskFelt (compress s2 [otag.w0, otag.w1, otag.w2, otag.w3, 0, 0, 0, 0] 160 true)

/-- `commit(d_j, v, asset, rcm, otag)` (`lib.rs:253`). -/
def commit (d_j : Felt) (v : UInt64) (asset rcm otag : Felt) : Felt :=
  commitF d_j (Felt.ofU64 v) asset rcm otag

def deriveRcm (rseed : Felt) : Felt := hash2Generic (hash1 (Felt.ofU64 TAG_RCM)) rseed

def deriveNkTag (nkSpend : Felt) : Felt := hash1WithIv IV_NK_TAG nkSpend

def ownerTag (authRoot authPubSeed nkTag : Felt) : Felt := hash3WithIv IV_OWNER authRoot authPubSeed nkTag

def nfHash (a b : Felt) : Felt := hash2WithIv IV_NULLIFIER a b

def nullifier (nkSpend cm : Felt) (pos : UInt64) : Felt :=
  nfHash nkSpend (nfHash cm (Felt.ofU64 pos))

def sighashFold (a b : Felt) : Felt := hash2WithIv IV_SIGHASH a b

/-- The guest's felt hashes as an instance of the spec's hash families. -/
def notePrims : Spec.NoteHashes Felt where
  ofU64 := Felt.ofU64
  zero := Felt.zero
  commit := commitF
  rcm := deriveRcm
  nkTag := deriveNkTag
  owner := ownerTag
  nf := nfHash
  sigh := sighashFold
  merkle := hash2Merkle

@[simp] theorem notePrims_ofU64 : notePrims.ofU64 = Felt.ofU64 := rfl
@[simp] theorem notePrims_zero : notePrims.zero = Felt.zero := rfl
@[simp] theorem notePrims_tez : notePrims.tez = Felt.zero := rfl
@[simp] theorem notePrims_commit : notePrims.commit = commitF := rfl
@[simp] theorem notePrims_rcm : notePrims.rcm = deriveRcm := rfl
@[simp] theorem notePrims_nkTag : notePrims.nkTag = deriveNkTag := rfl
@[simp] theorem notePrims_owner : notePrims.owner = ownerTag := rfl
@[simp] theorem notePrims_nf : notePrims.nf = nfHash := rfl
@[simp] theorem notePrims_sigh : notePrims.sigh = sighashFold := rfl
@[simp] theorem notePrims_merkle : notePrims.merkle = hash2Merkle := rfl

theorem commit_eq (d_j : Felt) (v : UInt64) (asset rseed authRoot pubSeed nkTag : Felt) :
    commit d_j v asset (deriveRcm rseed) (ownerTag authRoot pubSeed nkTag) =
      notePrims.commitment d_j v asset rseed authRoot pubSeed nkTag := rfl

theorem nullifier_eq (nk cm : Felt) (pos : UInt64) :
    nullifier nk cm pos = notePrims.nullifier nk cm pos := rfl

/-- A left fold of `sighash_fold` statements is the spec's fold. -/
theorem foldl_sighash (acc : Felt) (xs : List Felt) :
    xs.foldl sighashFold acc = notePrims.fold acc xs := rfl

/-! ## Constant-flow helpers -/

/-- `opaque` (`lib.rs:529`): the identity. -/
@[inline] def opaqueVal (x : UInt64) : UInt64 := x

/-- `ct_eq` (`lib.rs:537`). -/
def ctEq (a b : Felt) : UInt64 :=
  let d := (a.w0 ^^^ b.w0) ||| (a.w1 ^^^ b.w1) ||| (a.w2 ^^^ b.w2) ||| (a.w3 ^^^ b.w3)
  (1 : UInt64) ^^^ ((d ||| (0 - d)) >>> 63)

/-- `ct_order` (`lib.rs:544`), wordwise. -/
def ctOrder (bit : UInt64) (a b : Felt) : Felt × Felt :=
  let mask := 0 - bit
  let l (x y : UInt64) := x ^^^ ((x ^^^ y) &&& mask)
  let left : Felt := ⟨l a.w0 b.w0, l a.w1 b.w1, l a.w2 b.w2, l a.w3 b.w3⟩
  let right : Felt := ⟨a.w0 ^^^ b.w0 ^^^ left.w0, a.w1 ^^^ b.w1 ^^^ left.w1,
    a.w2 ^^^ b.w2 ^^^ left.w2, a.w3 ^^^ b.w3 ^^^ left.w3⟩
  (left, right)

/-- `asset_class` (`lib.rs:553`). -/
def assetClass (asset primary : Felt) : Res UInt64 :=
  let isTez := opaqueVal (ctEq asset Felt.zero)
  if (isTez ||| ctEq asset primary) = 0 then throw .BadAsset else pure isTez

/-- `ct_route` (`lib.rs:564`); `u128` results as `Nat`. -/
def ctRoute (isTez v : UInt64) : Nat × Nat :=
  let mask := 0 - isTez
  ((v &&& mask).toNat, (v &&& ~~~mask).toNat)

/-- Rust `u128` addition (wrapping model; shown never to wrap). -/
def u128Add (a b : Nat) : Nat := (a + b) % 2 ^ 128

/-! ### Lemmas about the helpers -/

theorem u64_xor_xor_cancel (x y : UInt64) : x ^^^ (x ^^^ y) = y := by
  rw [← UInt64.xor_assoc]; simp

theorem u64_xor_xor_cancel' (x y : UInt64) : x ^^^ y ^^^ y = x := by
  rw [UInt64.xor_assoc]; simp

theorem u64_xor_xor_left (x y : UInt64) : x ^^^ y ^^^ x = y := by
  rw [UInt64.xor_comm x y, UInt64.xor_assoc]; simp

theorem ctOrder_zero (a b : Felt) : ctOrder 0 a b = (a, b) := by
  simp [ctOrder, u64_xor_xor_left]

theorem ctOrder_one (a b : Felt) : ctOrder 1 a b = (b, a) := by
  simp [ctOrder, u64_xor_xor_cancel, u64_xor_xor_cancel']

theorem ctOrder_bit (bit : UInt64) (a b : Felt) (h : bit.toNat < 2) :
    ctOrder bit a b = if bit.toNat % 2 = 1 then (b, a) else (a, b) := by
  rcases (show bit = 0 ∨ bit = 1 by
    rcases (by omega : bit.toNat = 0 ∨ bit.toNat = 1) with h | h
    · left; exact UInt64.toNat_inj.mp (by simp [h])
    · right; exact UInt64.toNat_inj.mp (by simp [h])) with rfl | rfl
  · simp [ctOrder_zero]
  · simp [ctOrder_one]

/-- For non-zero `d`, `(d | -d) >> 63 = 1`. -/
theorem or_neg_shift (d : UInt64) (hd : d ≠ 0) : (d ||| (0 - d)) >>> 63 = 1 := by
  have hn : d.toNat ≠ 0 := fun h => hd (UInt64.toNat_inj.mp (by simp [h]))
  have hlt : d.toNat < 2 ^ 64 := d.toNat_lt
  have hneg : (0 - d).toNat = 2 ^ 64 - d.toNat := by
    rw [UInt64.toNat_sub]; simp; omega
  apply UInt64.toNat_inj.mp
  rw [UInt64.toNat_shiftRight, UInt64.toNat_or, hneg]
  simp only [Nat.shiftRight_eq_div_pow]
  generalize hy : 2 ^ 64 - d.toNat = y
  have hxy : d.toNat + y = 2 ^ 64 := by omega
  have h1 := Nat.left_le_or (n := d.toNat) (m := y)
  have h2 := Nat.right_le_or (n := d.toNat) (m := y)
  have h3 : d.toNat ||| y < 2 ^ 64 := Nat.or_lt_two_pow hlt (by omega)
  generalize d.toNat ||| y = z at h1 h2 h3 ⊢
  have : z / 2 ^ 63 = 1 := Nat.div_eq_of_lt_le (by norm_num; omega) (by norm_num at h3 ⊢; omega)
  simpa using this

/-- `ct_eq` is equality. -/
theorem ctEq_spec (a b : Felt) : ctEq a b = if a = b then 1 else 0 := by
  unfold ctEq
  by_cases h : a = b
  · subst h; simp
  · dsimp only
    simp only [h, ite_false]; rw [or_neg_shift]
    · decide
    · intro hd
      apply h
      simp at hd
      cases a; cases b; simp_all

/-- `asset_class`: `1` for tez, `0` for the primary asset, else `BadAsset`. -/
theorem assetClass_spec (asset primary : Felt) :
    assetClass asset primary =
      if asset = Felt.zero then .ok 1 else if asset = primary then .ok 0 else .error .BadAsset := by
  unfold assetClass opaqueVal
  rw [ctEq_spec, ctEq_spec]
  by_cases h1 : asset = Felt.zero
  · subst h1; simp; rfl
  · by_cases h2 : asset = primary
    · subst h2; simp [h1]; rfl
    · simp [h1, h2]; rfl

theorem ctRoute_one (v : UInt64) : ctRoute 1 v = (v.toNat, 0) := by
  simp [ctRoute]

theorem ctRoute_zero (v : UInt64) : ctRoute 0 v = (0, v.toNat) := by
  simp [ctRoute]

end Tzel.Impl
