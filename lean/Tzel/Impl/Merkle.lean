import Tzel.Impl.Hashes
import Tzel.Spec.Merkle

/-!
# Impl.Merkle — commitment-tree membership (`merkle_verify`)

Mirror of `merkle_verify` (`lib.rs:569`):

```rust
if path_indices >= (1u64 << TREE_DEPTH) { return Err(MerkleIndexOutOfRange) }
let mut current = *leaf; let mut idx = path_indices;
for sibling in siblings {
    let (left, right) = ct_order(idx & 1, &current, sibling);
    current = hash2_merkle(&left, &right);
    idx >>= 1;
}
if &current != root { return Err(MerkleRootMismatch) }
```

`siblings: &[Felt; TREE_DEPTH]` is a list whose length (48) is a hypothesis
of the refinement theorem (it is a Rust type-level fact).
-/

namespace Tzel.Impl

open Tzel Tzel.Spec

def TREE_DEPTH : Nat := 48

/-- One iteration of the loop body. -/
def merkleLoopStep (st : Felt × UInt64) (s : Felt) : Felt × UInt64 :=
  let lr := ctOrder (st.2 &&& 1) st.1 s
  (hash2Merkle lr.1 lr.2, st.2 >>> 1)

def merkleVerify (leaf root : Felt) (siblings : List Felt) (pathIndices : UInt64) : Res Unit :=
  if pathIndices ≥ ((1 : UInt64) <<< 48) then throw .MerkleIndexOutOfRange
  else if (siblings.foldl merkleLoopStep (leaf, pathIndices)).1 ≠ root then throw .MerkleRootMismatch
  else pure ()

theorem and_one_lt (x : UInt64) : (x &&& 1).toNat < 2 := by
  simp [UInt64.toNat_and]; omega

theorem ctOrder_low_bit (x : UInt64) (a b : Felt) :
    ctOrder (x &&& 1) a b = if x.toNat % 2 = 1 then (b, a) else (a, b) := by
  rw [ctOrder_bit _ _ _ (and_one_lt x)]
  simp [UInt64.toNat_and]

theorem merkle_loop_eq (sibs : List Felt) (leaf : Felt) (idx : UInt64) :
    (sibs.foldl merkleLoopStep (leaf, idx)).1 =
      merkleRoot hash2Merkle (natToBits sibs.length idx.toNat) sibs leaf := by
  induction sibs generalizing leaf idx with
  | nil => rfl
  | cons s ss ih =>
    simp only [List.foldl_cons, List.length_cons, natToBits, merkleRoot_cons]
    rw [ih]
    simp only [merkleLoopStep, ctOrder_low_bit, merkleStep]
    have hs : (idx >>> 1).toNat = idx.toNat / 2 := by
      simp [UInt64.toNat_shiftRight, Nat.shiftRight_eq_div_pow]
    rw [hs]
    by_cases h : idx.toNat % 2 = 1 <;> simp [h]

/-- **Refinement**: the guest's `merkle_verify` accepts exactly the spec's
commitment-tree membership. -/
theorem merkleVerify_refines (leaf root : Felt) (sibs : List Felt) (idx : UInt64)
    (hlen : sibs.length = TREE_DEPTH) :
    merkleVerify leaf root sibs idx = .ok () ↔
      Spec.merkleVerify notePrims.merkle leaf root sibs idx.toNat := by
  have h48 : ((1 : UInt64) <<< 48).toNat = 2 ^ 48 := by decide
  unfold merkleVerify Spec.merkleVerify
  rw [notePrims_merkle]
  rw [merkle_loop_eq, hlen]
  simp only [TREE_DEPTH, tree_depth] at hlen ⊢
  by_cases hi : idx ≥ (1 : UInt64) <<< 48
  · have : ¬ idx.toNat < 2 ^ 48 := by
      rw [ge_iff_le, UInt64.le_iff_toNat_le, h48] at hi; omega
    simp only [hi, ite_true]
    constructor
    · intro h; cases h
    · rintro ⟨_, h, _⟩; exact absurd h this
  · have : idx.toNat < 2 ^ 48 := by
      rw [ge_iff_le, UInt64.le_iff_toNat_le, h48] at hi; omega
    simp only [hi, ite_false, this, true_and]
    by_cases hr : merkleRoot hash2Merkle (natToBits 48 idx.toNat) sibs leaf = root
    · simp [hr]; rfl
    · simp [hr]

end Tzel.Impl
