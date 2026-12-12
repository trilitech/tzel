import Tzel.Common.CR

/-!
# Spec.Hashes — abstract hash families, protocol constants, notes

Source: `specs/spec.md` §"Key Hierarchy", §"Note Structure", §"Domain
Separation", §"Sighash", §"Position and Index Canonicalization";
`docs/whitepaper.tex` §"Notes, Commitments, and Nullifiers".
This layer is transcribed from the documents, not from the guest code.

The felt type `F` is abstract (see `Tzel.CR`).  Every hash use-site of the
protocol is a separate field of `NoteHashes` (felt hashes, BLAKE2s-256 truncated
to 251 bits with distinct personalizations) or of `Tzel.Spec.LmsHashes`
(`Spec/Lms.lean`; plain full-width BLAKE2s-256 over RFC 8554 layouts).
-/

namespace Tzel.Spec

/-! ## Protocol constants -/

/-- LM-OTS `w = 2` bits per digit. -/
def lmots_w_bits : Nat := 2
/-- Chain length `2^w - 1 = 3`. -/
def lmots_chain_len : Nat := 2 ^ lmots_w_bits - 1
def lmots_msg_digits : Nat := 128
def lmots_cksm_digits : Nat := 5
/-- `p = 133` chains. -/
def lmots_p : Nat := lmots_msg_digits + lmots_cksm_digits
/-- Checksum left shift `ls = 6`. -/
def lmots_ls : Nat := 6
/-- `LMOTS_TARGET_SUM = 180` (spec.md §"Auth Key Tree", "Signatures"). -/
def lmots_target_sum : Nat := 180
/-- Signature = randomizer `C` followed by `y_0 .. y_132`. -/
def auth_sig_felts : Nat := 1 + lmots_p
/-- LMS tree height `h = 15`. -/
def auth_depth : Nat := 15
/-- Commitment tree depth (spec.md §"Position and Index Canonicalization"). -/
def tree_depth : Nat := 48
/-- Maximum number of spent inputs.  NOTE: `specs/spec.md` §"Transfer"
and `docs/whitepaper.tex` §"Transfer" still say `1 ≤ N ≤ 7`; the deployed
circuit and the rest of the stack use 5 (`MAX_INPUTS`, guest `lib.rs:45`).
The spec value here is 5; with 7 every Impl ⇒ Spec theorem would still hold
(the circuit's bound is stricter). -/
def max_inputs : Nat := 5

theorem lmots_chain_len_val : lmots_chain_len = 3 := rfl
theorem lmots_p_val : lmots_p = 133 := rfl
theorem auth_sig_felts_val : auth_sig_felts = 134 := rfl

/-- Circuit-type tags of the sighash / pubkey-hash folds (spec.md §"Sighash",
§"Deposit-Pool Identifiers"). -/
def tag_transfer : UInt64 := 1
def tag_unshield : UInt64 := 2
def tag_shield : UInt64 := 3
def tag_pubkey : UInt64 := 4

/-! ## Felt hash families -/

/-- The felt-valued hash families and encodings used by the note layer
(spec.md §"Note Structure", §"Domain Separation"). -/
structure NoteHashes (F : Type) where
  /-- Canonical encoding of a `u64` as a felt (values, positions, tags). -/
  ofU64 : UInt64 → F
  /-- `0x00..00`, which is also `ASSET_TEZ` (spec.md §"Asset identity"). -/
  zero : F
  /-- `H_commit(d_j, v, asset_id, rcm, owner_tag)` (`cmmtSP__`). -/
  commit : F → F → F → F → F → F
  /-- `rcm = H(H(TAG_RCM), rseed)` (unpersonalized). -/
  rcm : F → F
  /-- `nk_tag = H_nktg(nk_spend)` (`nktgSP__`). -/
  nkTag : F → F
  /-- `owner_tag = H_owner(auth_root, pub_seed, nk_tag)` (`ownrSP__`). -/
  owner : F → F → F → F
  /-- `H_nf` (`nulfSP__`). -/
  nf : F → F → F
  /-- `H_sigh` (`sighSP__`), the sighash / pubkey-hash fold step. -/
  sigh : F → F → F
  /-- Commitment-tree internal node `H_merkle(left, right)` (`mrklSP__`). -/
  merkle : F → F → F

variable {F : Type}

namespace NoteHashes

variable (P : NoteHashes F)

/-- `ASSET_TEZ = 0x00..00`. -/
def tez : F := P.zero

/-- The sequential left fold `fold(x_0, x_1, ..., x_n)` (spec.md §"Sighash"). -/
def fold (acc : F) (xs : List F) : F := xs.foldl P.sigh acc

theorem fold_nil (acc : F) : P.fold acc [] = acc := rfl

theorem fold_cons (acc x : F) (xs : List F) :
    P.fold acc (x :: xs) = P.fold (P.sigh acc x) xs := rfl

theorem fold_append (acc : F) (xs ys : List F) :
    P.fold acc (xs ++ ys) = P.fold (P.fold acc xs) ys := by
  simp [fold, List.foldl_append]

/-- Fold with a leading circuit-type tag. -/
def taggedFold (tag : UInt64) (xs : List F) : F := P.fold (P.ofU64 tag) xs

/-- Position-dependent nullifier `nf = H_nf(nk_spend, H_nf(cm, pos))`
(spec.md §"Position-Dependent Nullifiers"). -/
def nullifier (nkSpend cm : F) (pos : UInt64) : F :=
  P.nf nkSpend (P.nf cm (P.ofU64 pos))

/-- `owner_tag` from an address. -/
def ownerTag (authRoot pubSeed nkTag : F) : F := P.owner authRoot pubSeed nkTag

/-- `cm = H_commit(d_j, v, asset, rcm(rseed), owner_tag)`. -/
def commitment (d_j : F) (v : UInt64) (asset rseed authRoot pubSeed nkTag : F) : F :=
  P.commit d_j (P.ofU64 v) asset (P.rcm rseed) (P.owner authRoot pubSeed nkTag)

end NoteHashes

/-! ## Notes -/

/-- The data a commitment opens to: recipient address fields and note
contents (spec.md §"Note Structure"). -/
structure Note (F : Type) where
  d_j : F
  v : UInt64
  asset : F
  rseed : F
  authRoot : F
  pubSeed : F
  nkTag : F

def Note.cm (P : NoteHashes F) (n : Note F) : F :=
  P.commitment n.d_j n.v n.asset n.rseed n.authRoot n.pubSeed n.nkTag

/-! ## Per-asset sums -/

/-- Sum of the values whose asset equals `a`. -/
def sumAt [DecidableEq F] (a : F) (xs : List (F × Nat)) : Nat :=
  (xs.map fun p => if p.1 = a then p.2 else 0).sum

section SumAt
variable [DecidableEq F]

@[simp] theorem sumAt_nil (a : F) : sumAt a ([] : List (F × Nat)) = 0 := rfl

@[simp] theorem sumAt_cons (a : F) (p : F × Nat) (xs : List (F × Nat)) :
    sumAt a (p :: xs) = (if p.1 = a then p.2 else 0) + sumAt a xs := by
  simp [sumAt]

theorem sumAt_append (a : F) (xs ys : List (F × Nat)) :
    sumAt a (xs ++ ys) = sumAt a xs + sumAt a ys := by
  simp [sumAt]

/-- If every asset is `b ≠ a`, the sum at `a` is zero. -/
theorem sumAt_eq_zero_of_ne (a : F) (xs : List (F × Nat)) (h : ∀ p ∈ xs, p.1 ≠ a) :
    sumAt a xs = 0 := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    simp only [sumAt_cons, List.mem_cons, forall_eq_or_imp] at h ⊢
    simp [h.1, ih h.2]

end SumAt

end Tzel.Spec
