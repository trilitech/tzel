(** * Impl.Merkle — extractable Merkle path verification

    Mirror of the commitment-tree [merkle_verify] in
    [third_party/leanvm/programs/tzel/guest/src/lib.rs].

    [merkle_compute_root]: commitment tree verification using
    [Hash2_merkle] (BLAKE2s with [mrklSP__] personalized IV).  The
    refinement theorem connects it to [Spec.Merkle.merkle_root] by
    [reflexivity].  The LMS auth-tree walk lives in [Impl.Lms]
    ([lms_root_from_leaf]).
*)

From Stdlib Require Import List Bool.
From Common Require Import Felt.
From Spec Require Merkle.

(* ---------------------------------------------------------------- *)
(** ** Commitment tree (uniform hash)                                *)
(* ---------------------------------------------------------------- *)

(** Personalized 2-input hash for commitment Merkle tree.
    Extraction will realize as BLAKE2s with [mrklSP__] IV. *)
Parameter Hash2_merkle : Felt -> Felt -> Felt.

Definition merkle_compute_root (bits : list bool) (siblings : list Felt)
    (leaf : Felt) : Felt :=
  Merkle.merkle_root Hash2_merkle bits siblings leaf.

Theorem merkle_refines_spec : forall bits siblings leaf,
  merkle_compute_root bits siblings leaf =
  Merkle.merkle_root Hash2_merkle bits siblings leaf.
Proof. reflexivity. Qed.
