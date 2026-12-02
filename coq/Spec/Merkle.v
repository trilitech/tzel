(** * Spec.Merkle — abstract Merkle path verification

    Source: whitepaper notes on the commitment tree (depth 48) and
    the LMS auth tree (height 15, RFC 8554 §5); standard binary
    hash-tree mechanics.

    Two variants:

    - [merkle_root]: uniform hash at every level.  Models the
      commitment tree where each internal node is [H(left, right)]
      with a fixed personalized IV.

    - [auth_root]: node-number-indexed hash.  Models the LMS auth
      tree (RFC 8554 §5.3), where the interior node with heap number
      [r] (root [r = 1], children [2r] and [2r + 1], leaves
      [2^h .. 2^(h+1) − 1]) is [H(I || u32str(r) || D_INTR || left ||
      right)].

    Key structural lemma: [merkle_root_app] — path composition.
    Walking two sub-paths in sequence equals walking their
    concatenation, the Merkle analogue of [Spec.Lmots.iter_compose].
*)

From Stdlib Require Import List Bool Arith Lia.
From Common Require Import Felt.
From Spec Require Import Hashes.

(* ================================================================ *)
(** ** Uniform-hash Merkle path (commitment tree)                    *)
(* ================================================================ *)

Section MerkleVerify.

  (** Abstract 2-input hash for internal nodes. *)
  Variable H : Felt -> Felt -> Felt.

  (** One level of path verification.  [bit = false] means the
      current node is the left child; [bit = true] means right. *)
  Definition merkle_step (bit : bool) (current sibling : Felt) : Felt :=
    if bit then H sibling current else H current sibling.

  (** Walk the full authentication path from leaf to root.
      [bits] is the leaf position in LSB-first bit order;
      [siblings] is the authentication path (one sibling per level).
      When [length bits = length siblings = depth], this computes the
      Merkle root of the tree containing [leaf] at the position
      encoded by [bits]. *)
  Fixpoint merkle_root (bits : list bool) (siblings : list Felt)
                        (leaf : Felt) : Felt :=
    match bits, siblings with
    | b :: bs, s :: ss => merkle_root bs ss (merkle_step b leaf s)
    | _, _ => leaf
    end.

  (** Base case: empty path returns the leaf unchanged. *)
  Lemma merkle_root_nil (leaf : Felt) :
    merkle_root nil nil leaf = leaf.
  Proof. reflexivity. Qed.

  (** One-step unfolding. *)
  Lemma merkle_root_cons (b : bool) (bs : list bool)
        (s : Felt) (ss : list Felt) (leaf : Felt) :
    merkle_root (b :: bs) (s :: ss) leaf =
    merkle_root bs ss (merkle_step b leaf s).
  Proof. reflexivity. Qed.

  (** Path composition: walking two sub-paths in sequence equals
      walking their concatenation.  Proof by induction on the first
      path, analogous to [Spec.Lmots.iter_compose]. *)
  Lemma merkle_root_app
        (bits1 bits2 : list bool) (sibs1 sibs2 : list Felt)
        (leaf : Felt) :
    length bits1 = length sibs1 ->
    merkle_root (bits1 ++ bits2) (sibs1 ++ sibs2) leaf =
    merkle_root bits2 sibs2 (merkle_root bits1 sibs1 leaf).
  Proof.
    revert sibs1 leaf.
    induction bits1 as [| b bs IH]; intros sibs1 leaf Hlen.
    - destruct sibs1 as [| s ss]; [reflexivity | discriminate].
    - destruct sibs1 as [| s ss]; [discriminate |].
      simpl. apply IH. simpl in Hlen. congruence.
  Qed.

  (** Extending the path by one level at the root end.  Corollary of
      [merkle_root_app]. *)
  Lemma merkle_root_snoc
        (bits : list bool) (b : bool)
        (siblings : list Felt) (s : Felt) (leaf : Felt) :
    length bits = length siblings ->
    merkle_root (bits ++ b :: nil) (siblings ++ s :: nil) leaf =
    merkle_step b (merkle_root bits siblings leaf) s.
  Proof.
    intros Hlen.
    rewrite merkle_root_app; [| exact Hlen].
    reflexivity.
  Qed.

End MerkleVerify.

(* ================================================================ *)
(** ** Node-number-indexed Merkle path (LMS auth tree)               *)
(* ================================================================ *)

Section AuthTree.

  (** Interior-node hash parameterized by the parent's node number.
      In the protocol: [H_node r left right = H(I || u32str(r) ||
      u16str(D_INTR) || left || right)], with the identifier [I]
      baked in by partial application. *)
  Variable H_node : nat -> Felt -> Felt -> Felt.

  (** Walk the LMS authentication path (RFC 8554 Algorithm 6a step
      4).  [node_num] is the current node's heap number (a leaf
      starts at [2^h + q]); at each level the bit says whether the
      current node is a right child ([node_num] odd), the parent is
      node [node_num / 2]. *)
  Fixpoint auth_root (bits : list bool) (siblings : list Felt)
                      (current : Felt) (node_num : nat) : Felt :=
    match bits, siblings with
    | b :: bs, s :: ss =>
        auth_root bs ss
          (if b then H_node (node_num / 2) s current
                else H_node (node_num / 2) current s)
          (node_num / 2)
    | _, _ => current
    end.

  Lemma auth_root_nil (leaf : Felt) (node_num : nat) :
    auth_root nil nil leaf node_num = leaf.
  Proof. reflexivity. Qed.

  Lemma auth_root_cons (b : bool) (bs : list bool)
        (s : Felt) (ss : list Felt) (leaf : Felt) (node_num : nat) :
    auth_root (b :: bs) (s :: ss) leaf node_num =
    auth_root bs ss
      (if b then H_node (node_num / 2) s leaf
            else H_node (node_num / 2) leaf s)
      (node_num / 2).
  Proof. reflexivity. Qed.

End AuthTree.

(* ================================================================ *)
(** ** Connection between uniform and indexed variants                *)
(* ================================================================ *)

(** When the node hash ignores its node-number argument,
    [auth_root] degenerates to [merkle_root].  This connects the
    LMS auth tree specification to the simpler commitment tree
    specification, and lets proofs about [merkle_root] (like path
    composition) transfer to [auth_root] in the uniform-hash
    special case. *)
Theorem auth_merkle_uniform
    (H : Felt -> Felt -> Felt)
    (bits : list bool) (siblings : list Felt)
    (leaf : Felt) (node_num : nat) :
  auth_root (fun _ => H) bits siblings leaf node_num =
  merkle_root H bits siblings leaf.
Proof.
  revert siblings leaf node_num.
  induction bits as [| b bs IH]; intros siblings leaf node_num.
  - destruct siblings; reflexivity.
  - destruct siblings as [| s ss]; [reflexivity |].
    change (auth_root (fun _ => H) bs ss
      (if b then H s leaf else H leaf s) (node_num / 2) =
      merkle_root H bs ss (if b then H s leaf else H leaf s)).
    apply IH.
Qed.

(* ================================================================ *)
(** ** Merkle binding (soundness under collision resistance)          *)
(* ================================================================ *)

(** If two Merkle path computations produce the same root using the
    same position bits, then the leaves and all siblings must be
    equal — under collision resistance of the hash.

    This is the key soundness lemma for Merkle inclusion proofs:
    it means a verified path uniquely determines the leaf at the
    claimed position.  A cheating prover who submits a different
    leaf would need to find a hash collision. *)

Section MerkleBinding.

  Variable H : Felt -> Felt -> Felt.
  Hypothesis H_inj : injective_2 H.

  Theorem merkle_binding
      (bits : list bool)
      (sibs1 sibs2 : list Felt)
      (leaf1 leaf2 : Felt) :
    length bits = length sibs1 ->
    length bits = length sibs2 ->
    merkle_root H bits sibs1 leaf1 = merkle_root H bits sibs2 leaf2 ->
    leaf1 = leaf2 /\ sibs1 = sibs2.
  Proof.
    revert sibs1 sibs2 leaf1 leaf2.
    induction bits as [| b bs IH];
      intros sibs1 sibs2 leaf1 leaf2 Hlen1 Hlen2 Heq.
    - (* Empty path: leaves are directly equal *)
      destruct sibs1; [| discriminate].
      destruct sibs2; [| discriminate].
      simpl in Heq. split; [exact Heq | reflexivity].
    - (* Inductive step *)
      destruct sibs1 as [| s1 ss1]; [discriminate |].
      destruct sibs2 as [| s2 ss2]; [discriminate |].
      simpl in Heq, Hlen1, Hlen2.
      assert (Hlen1' : length bs = length ss1) by congruence.
      assert (Hlen2' : length bs = length ss2) by congruence.
      (* IH gives us: merkle_step values match, tails match *)
      destruct (IH ss1 ss2 (merkle_step H b leaf1 s1)
                   (merkle_step H b leaf2 s2)
                   Hlen1' Hlen2' Heq) as [Hstep Hss].
      (* Crack open merkle_step with CR *)
      unfold merkle_step in Hstep; destruct b.
      + (* right child: H s1 leaf1 = H s2 leaf2 *)
        destruct (H_inj _ _ _ _ Hstep) as [Hs Hl].
        split; [exact Hl | congruence].
      + (* left child: H leaf1 s1 = H leaf2 s2 *)
        destruct (H_inj _ _ _ _ Hstep) as [Hl Hs].
        split; [exact Hl | congruence].
  Qed.

End MerkleBinding.

(** Auth-tree binding: same result from the same starting node
    number implies same leaf and siblings, under per-node
    injectivity of the interior hash. *)

Section AuthBinding.

  Variable H_node : nat -> Felt -> Felt -> Felt.
  Hypothesis H_node_inj : node_injective H_node.

  Theorem auth_binding
      (bits : list bool)
      (sibs1 sibs2 : list Felt)
      (leaf1 leaf2 : Felt)
      (node_num : nat) :
    length bits = length sibs1 ->
    length bits = length sibs2 ->
    auth_root H_node bits sibs1 leaf1 node_num =
    auth_root H_node bits sibs2 leaf2 node_num ->
    leaf1 = leaf2 /\ sibs1 = sibs2.
  Proof.
    revert sibs1 sibs2 leaf1 leaf2 node_num.
    induction bits as [| b bs IH];
      intros sibs1 sibs2 leaf1 leaf2 node_num Hlen1 Hlen2 Heq.
    - destruct sibs1; [| discriminate].
      destruct sibs2; [| discriminate].
      simpl in Heq. split; [exact Heq | reflexivity].
    - destruct sibs1 as [| s1 ss1]; [discriminate |].
      destruct sibs2 as [| s2 ss2]; [discriminate |].
      simpl in Heq, Hlen1, Hlen2.
      assert (Hlen1' : length bs = length ss1) by congruence.
      assert (Hlen2' : length bs = length ss2) by congruence.
      set (v1 := if b then H_node (node_num / 2) s1 leaf1
                       else H_node (node_num / 2) leaf1 s1) in *.
      set (v2 := if b then H_node (node_num / 2) s2 leaf2
                       else H_node (node_num / 2) leaf2 s2) in *.
      destruct (IH ss1 ss2 v1 v2 (node_num / 2)
                   Hlen1' Hlen2' Heq) as [Hstep Hss].
      subst v1 v2; destruct b.
      + destruct (H_node_inj _ _ _ _ _ Hstep) as [Hs Hl].
        split; [exact Hl | congruence].
      + destruct (H_node_inj _ _ _ _ _ Hstep) as [Hl Hs].
        split; [exact Hl | congruence].
  Qed.

End AuthBinding.

(* ================================================================ *)
(** ** Index bit decomposition and integer-loop walks                 *)
(* ================================================================ *)

(** Decompose a natural number into [n] LSB-first bits — the
    [idx & 1] / [idx /= 2] loop pattern of the circuit. *)
Fixpoint nat_to_bits (n idx : nat) : list bool :=
  match n with
  | O => nil
  | S k => Nat.odd idx :: nat_to_bits k (idx / 2)
  end.

Lemma nat_to_bits_length (n idx : nat) :
  length (nat_to_bits n idx) = n.
Proof.
  revert idx.
  induction n as [| k IH]; intros idx; simpl.
  - reflexivity.
  - f_equal. apply IH.
Qed.

(** Adding a multiple of [2^n] does not change the low [n] bits.  In
    particular the parity sequence of the leaf node number
    [2^h + q] over [h] levels is exactly the bit sequence of [q]. *)
Lemma nat_to_bits_add_pow (n q k : nat) :
  nat_to_bits n (q + 2 ^ n * k) = nat_to_bits n q.
Proof.
  revert q k.
  induction n as [| n IH]; intros q k; [reflexivity |].
  cbn [nat_to_bits].
  assert (E : q + 2 ^ S n * k = q + (2 ^ n * k) * 2).
  { rewrite Nat.pow_succ_r'. ring. }
  rewrite E. f_equal.
  - rewrite Nat.mul_comm, Nat.odd_add_mul_2. reflexivity.
  - rewrite Nat.div_add by discriminate. apply IH.
Qed.

Corollary nat_to_bits_leaf_node (h q : nat) :
  nat_to_bits h (2 ^ h + q) = nat_to_bits h q.
Proof.
  rewrite Nat.add_comm, <- (Nat.mul_1_r (2 ^ h)) at 1.
  apply nat_to_bits_add_pow.
Qed.

Section AuthWalk.

  Variable H_node : nat -> Felt -> Felt -> Felt.

  (** Integer-loop auth walk mirroring the circuit's
      [lms_root_from_leaf]: test [node_num & 1], hash with parent
      number [node_num / 2], then halve. *)
  Fixpoint auth_walk (n : nat) (siblings : list Felt)
      (current : Felt) (node_num : nat) : Felt :=
    match n, siblings with
    | S k, s :: ss =>
        auth_walk k ss
          (if Nat.odd node_num
           then H_node (node_num / 2) s current
           else H_node (node_num / 2) current s)
          (node_num / 2)
    | _, _ => current
    end.

  (** [auth_walk] equals [auth_root] with the bits derived from the
      node number via [nat_to_bits]. *)
  Theorem auth_walk_bits (n : nat) (siblings : list Felt)
      (current : Felt) (node_num : nat) :
    length siblings = n ->
    auth_walk n siblings current node_num =
    auth_root H_node (nat_to_bits n node_num) siblings current node_num.
  Proof.
    revert siblings current node_num.
    induction n as [| k IH]; intros siblings current node_num Hlen.
    - destruct siblings; [reflexivity | discriminate].
    - destruct siblings as [| s ss]; [discriminate |].
      simpl. apply IH. simpl in Hlen. congruence.
  Qed.

End AuthWalk.

(** After dividing [idx] by 2 a total of [n] times the result is
    zero iff [idx < 2^n] — the content of the circuit's range check
    on a path index / key index. *)
Lemma idx_zero_iff_in_range (idx n : nat) :
  idx / 2 ^ n = 0 <-> idx < 2 ^ n.
Proof.
  assert (Hpos : 2 ^ n <> 0) by (apply Nat.pow_nonzero; discriminate).
  split.
  - intro Hdiv.
    pose proof (Nat.div_mod idx (2 ^ n) Hpos) as Heq.
    rewrite Hdiv, Nat.mul_0_r, Nat.add_0_l in Heq.
    rewrite Heq. apply Nat.mod_upper_bound. exact Hpos.
  - apply Nat.div_small.
Qed.

(* ================================================================ *)
(** ** Commitment-tree verification matching the circuit              *)
(* ================================================================ *)

Section CommitmentVerify.

  Variable H_merkle : Felt -> Felt -> Felt.

  (** Commitment-tree Merkle verification ([merkle_verify] in the
      guest): sibling count [= TREE_DEPTH], [path_indices <
      2^TREE_DEPTH], and the recomputed root equals [root]. *)
  Definition merkle_verify
      (leaf root : Felt) (siblings : list Felt)
      (path_indices : nat) : Prop :=
    length siblings = tree_depth /\
    path_indices < 2 ^ tree_depth /\
    merkle_root H_merkle (nat_to_bits tree_depth path_indices)
                siblings leaf = root.

End CommitmentVerify.
