import Tzel.Spec.Hashes

/-!
# Spec.Merkle — abstract Merkle path verification

Source: spec.md §"Merkle Tree Structure" (commitment tree, depth 48, left/right
by the bits of `pos`, LSB first) and §"Auth Key Tree" (LMS tree, RFC 8554 §5.3:
heap node numbers, root `r = 1`, children `2r, 2r+1`, leaves `2^h + q`).

Two variants:
* `merkleRoot` — uniform node hash (commitment tree);
* `authRoot` — node-number-indexed node hash (LMS tree).

Key results: path composition (`merkleRoot_append`), binding under collision
resistance (`merkle_binding`, `auth_binding`), the integer-loop walks and their
bit decompositions (`authWalk_bits`, `natToBits_leaf_node`), and the range
check (`idx_zero_iff_in_range`).  Ported from the former Rocq model (`coq/Spec/Merkle.v`, since removed).
-/

namespace Tzel.Spec

open Tzel.CR

variable {F : Type}

/-! ## Uniform-hash Merkle path (commitment tree) -/

section MerkleVerify

variable (H : F → F → F)

/-- One level: `bit = false` ⇒ current node is the left child. -/
def merkleStep (bit : Bool) (current sibling : F) : F :=
  if bit then H sibling current else H current sibling

/-- Walk from the leaf to the root; `bits` LSB first, one sibling per level. -/
def merkleRoot : List Bool → List F → F → F
  | b :: bs, s :: ss, leaf => merkleRoot bs ss (merkleStep H b leaf s)
  | _, _, leaf => leaf

theorem merkleRoot_nil (leaf : F) : merkleRoot H [] [] leaf = leaf := rfl

theorem merkleRoot_cons (b : Bool) (bs : List Bool) (s : F) (ss : List F) (leaf : F) :
    merkleRoot H (b :: bs) (s :: ss) leaf = merkleRoot H bs ss (merkleStep H b leaf s) := rfl

/-- Path composition (the Merkle analogue of `iter_compose`). -/
theorem merkleRoot_append (bits1 bits2 : List Bool) (sibs1 sibs2 : List F) (leaf : F)
    (h : bits1.length = sibs1.length) :
    merkleRoot H (bits1 ++ bits2) (sibs1 ++ sibs2) leaf =
      merkleRoot H bits2 sibs2 (merkleRoot H bits1 sibs1 leaf) := by
  induction bits1 generalizing sibs1 leaf with
  | nil =>
    cases sibs1 with
    | nil => rfl
    | cons _ _ => simp at h
  | cons b bs ih =>
    cases sibs1 with
    | nil => simp at h
    | cons s ss =>
      simp only [List.cons_append, merkleRoot_cons]
      exact ih ss _ (by simpa using h)

theorem merkleRoot_snoc (bits : List Bool) (b : Bool) (sibs : List F) (s leaf : F)
    (h : bits.length = sibs.length) :
    merkleRoot H (bits ++ [b]) (sibs ++ [s]) leaf = merkleStep H b (merkleRoot H bits sibs leaf) s := by
  rw [merkleRoot_append H _ _ _ _ _ h]; rfl

end MerkleVerify

/-! ## Node-number-indexed path (LMS auth tree) -/

section AuthTree

variable (Hn : Nat → F → F → F)

/-- RFC 8554 Algorithm 6a step 4: at each level the parent is `node / 2`. -/
def authRoot : List Bool → List F → F → Nat → F
  | b :: bs, s :: ss, cur, node =>
      authRoot bs ss (if b then Hn (node / 2) s cur else Hn (node / 2) cur s) (node / 2)
  | _, _, cur, _ => cur

theorem authRoot_nil (leaf : F) (node : Nat) : authRoot Hn [] [] leaf node = leaf := rfl

theorem authRoot_cons (b : Bool) (bs : List Bool) (s : F) (ss : List F) (leaf : F) (node : Nat) :
    authRoot Hn (b :: bs) (s :: ss) leaf node =
      authRoot Hn bs ss (if b then Hn (node / 2) s leaf else Hn (node / 2) leaf s) (node / 2) := rfl

end AuthTree

/-- With a node hash that ignores its node number, `authRoot` is `merkleRoot`. -/
theorem auth_merkle_uniform (H : F → F → F) (bits : List Bool) (sibs : List F) (leaf : F)
    (node : Nat) : authRoot (fun _ => H) bits sibs leaf node = merkleRoot H bits sibs leaf := by
  induction bits generalizing sibs leaf node with
  | nil => cases sibs <;> rfl
  | cons b bs ih =>
    cases sibs with
    | nil => rfl
    | cons s ss =>
      simp only [authRoot_cons, merkleRoot_cons, merkleStep]
      exact ih _ _ _

/-! ## Binding under collision resistance -/

/-- Same root, same position bits ⇒ same leaf and same siblings (Rocq
`merkle_binding`). -/
theorem merkle_binding (H : F → F → F) (hH : Inj2 H) (bits : List Bool) (sibs1 sibs2 : List F)
    (leaf1 leaf2 : F) (h1 : bits.length = sibs1.length) (h2 : bits.length = sibs2.length)
    (heq : merkleRoot H bits sibs1 leaf1 = merkleRoot H bits sibs2 leaf2) :
    leaf1 = leaf2 ∧ sibs1 = sibs2 := by
  induction bits generalizing sibs1 sibs2 leaf1 leaf2 with
  | nil =>
    cases sibs1 with
    | cons _ _ => simp at h1
    | nil =>
      cases sibs2 with
      | cons _ _ => simp at h2
      | nil => exact ⟨heq, rfl⟩
  | cons b bs ih =>
    cases sibs1 with
    | nil => simp at h1
    | cons s1 ss1 =>
      cases sibs2 with
      | nil => simp at h2
      | cons s2 ss2 =>
        simp only [merkleRoot_cons] at heq
        obtain ⟨hstep, hss⟩ := ih ss1 ss2 _ _ (by simpa using h1) (by simpa using h2) heq
        unfold merkleStep at hstep
        cases b
        · obtain ⟨hl, hs⟩ := hH _ _ _ _ (by simpa using hstep)
          exact ⟨hl, by rw [hs, hss]⟩
        · obtain ⟨hs, hl⟩ := hH _ _ _ _ (by simpa using hstep)
          exact ⟨hl, by rw [hs, hss]⟩

/-- Per-node-number injectivity of the LMS interior hash with `I` fixed
(Rocq `node_injective`); cross-node separation comes from `u32str(r)`. -/
def NodeInjective (Hn : Nat → F → F → F) : Prop :=
  ∀ r a b c d, Hn r a b = Hn r c d → a = c ∧ b = d

/-- Auth-tree binding (Rocq `auth_binding`). -/
theorem auth_binding (Hn : Nat → F → F → F) (hH : NodeInjective Hn) (bits : List Bool)
    (sibs1 sibs2 : List F) (leaf1 leaf2 : F) (node : Nat)
    (h1 : bits.length = sibs1.length) (h2 : bits.length = sibs2.length)
    (heq : authRoot Hn bits sibs1 leaf1 node = authRoot Hn bits sibs2 leaf2 node) :
    leaf1 = leaf2 ∧ sibs1 = sibs2 := by
  induction bits generalizing sibs1 sibs2 leaf1 leaf2 node with
  | nil =>
    cases sibs1 with
    | cons _ _ => simp at h1
    | nil =>
      cases sibs2 with
      | cons _ _ => simp at h2
      | nil => exact ⟨heq, rfl⟩
  | cons b bs ih =>
    cases sibs1 with
    | nil => simp at h1
    | cons s1 ss1 =>
      cases sibs2 with
      | nil => simp at h2
      | cons s2 ss2 =>
        simp only [authRoot_cons] at heq
        obtain ⟨hstep, hss⟩ := ih ss1 ss2 _ _ _ (by simpa using h1) (by simpa using h2) heq
        cases b
        · obtain ⟨hl, hs⟩ := hH _ _ _ _ _ (by simpa using hstep)
          exact ⟨hl, by rw [hs, hss]⟩
        · obtain ⟨hs, hl⟩ := hH _ _ _ _ _ (by simpa using hstep)
          exact ⟨hl, by rw [hs, hss]⟩

/-! ## Index bit decomposition and integer-loop walks -/

/-- `n` LSB-first bits of `idx` (the `idx & 1` / `idx >>= 1` loop). -/
def natToBits : Nat → Nat → List Bool
  | 0, _ => []
  | n + 1, idx => (idx % 2 == 1) :: natToBits n (idx / 2)

theorem natToBits_length (n idx : Nat) : (natToBits n idx).length = n := by
  induction n generalizing idx with
  | zero => rfl
  | succ n ih => simp [natToBits, ih]

theorem natToBits_add_pow (n q k : Nat) : natToBits n (q + 2 ^ n * k) = natToBits n q := by
  induction n generalizing q k with
  | zero => rfl
  | succ n ih =>
    simp only [natToBits]
    have e : q + 2 ^ (n + 1) * k = q + 2 * (2 ^ n * k) := by rw [pow_succ]; ring
    rw [e]
    congr 1
    · simp [Nat.add_mul_mod_self_left]
    · rw [show q + 2 * (2 ^ n * k) = q + (2 ^ n * k) * 2 by ring, Nat.add_mul_div_right _ _ (by norm_num)]
      exact ih _ _

/-- The parity walk from the leaf node `2^h + q` uses the bits of `q`. -/
theorem natToBits_leaf_node (h q : Nat) : natToBits h (2 ^ h + q) = natToBits h q := by
  have := natToBits_add_pow h q 1
  rw [Nat.mul_one] at this
  rw [Nat.add_comm]; exact this

section AuthWalk

variable (Hn : Nat → F → F → F)

/-- Integer-loop auth walk (`node & 1`, parent `node / 2`). -/
def authWalk : Nat → List F → F → Nat → F
  | n + 1, s :: ss, cur, node =>
      authWalk n ss (if node % 2 == 1 then Hn (node / 2) s cur else Hn (node / 2) cur s) (node / 2)
  | _, _, cur, _ => cur

theorem authWalk_bits (n : Nat) (sibs : List F) (cur : F) (node : Nat) (h : sibs.length = n) :
    authWalk Hn n sibs cur node = authRoot Hn (natToBits n node) sibs cur node := by
  induction n generalizing sibs cur node with
  | zero => cases sibs <;> simp_all [authWalk, natToBits, authRoot]
  | succ n ih =>
    cases sibs with
    | nil => simp at h
    | cons s ss =>
      simp only [authWalk, natToBits, authRoot_cons]
      exact ih ss _ _ (by simpa using h)

end AuthWalk

/-- After `n` halvings the index is zero iff `idx < 2^n` (the range check). -/
theorem idx_zero_iff_in_range (idx n : Nat) : idx / 2 ^ n = 0 ↔ idx < 2 ^ n := by
  rw [Nat.div_eq_zero_iff]; simp

/-! ## Commitment-tree membership as the spec states it -/

/-- spec.md: membership of `leaf` at position `pos` against `root`; the path
has `TREE_DEPTH` siblings and `0 ≤ pos < 2^TREE_DEPTH`. -/
def merkleVerify (H : F → F → F) (leaf root : F) (siblings : List F) (pos : Nat) : Prop :=
  siblings.length = tree_depth ∧ pos < 2 ^ tree_depth ∧
    merkleRoot H (natToBits tree_depth pos) siblings leaf = root

/-- Binding of commitment-tree membership: two memberships at the same
position under the same root are for the same leaf. -/
theorem merkleVerify_unique_leaf (H : F → F → F) (hH : Inj2 H) (leaf1 leaf2 root : F)
    (s1 s2 : List F) (pos : Nat) (h1 : merkleVerify H leaf1 root s1 pos)
    (h2 : merkleVerify H leaf2 root s2 pos) : leaf1 = leaf2 := by
  obtain ⟨l1, _, r1⟩ := h1
  obtain ⟨l2, _, r2⟩ := h2
  exact (merkle_binding H hH _ s1 s2 leaf1 leaf2 (by rw [natToBits_length, l1])
    (by rw [natToBits_length, l2]) (r1.trans r2.symm)).1

end Tzel.Spec
