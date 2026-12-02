(** * Spec.Lms — abstract LMS signature verification

    Source: RFC 8554 §4–§5 (LM-OTS Algorithm 4b, LMS Algorithm 6a)
    with [H] = BLAKE2s-256, as instantiated by TzEL (parameters in
    [Spec.Hashes]; chains, digits and checksum in [Spec.Lmots]), plus
    the TzEL conventions:

    - the 16-byte identifier [I] travels in the 32-byte
      [auth_pub_seed] field as [I || 0^16]; verifiers reject a field
      whose upper half is non-zero.  We model the identifier by the
      padded felt itself (the embedding [I ↦ I || 0^16] is injective)
      and the padding check by an abstract predicate [id_canonical];
    - a signature is [C] followed by [y_0 .. y_132] (134 felts);
    - verifiers additionally require the chain work [sum_i (3 − a_i)]
      to equal [lmots_target_sum = 180].

    Structure of verification (no L-tree, unlike XMSS): the
    recovered chain ends are hashed ONCE into the one-time public key
    hash [K = H(I || q || D_PBLC || z_0 .. z_132)], the leaf is
    [H(I || u32str(2^h + q) || D_LEAF || K)], and the auth path is
    walked with interior nodes [H(I || u32str(r) || D_INTR || l || r)]
    at heap node numbers [r].

    Headline results:
    - [lms_completeness]: honestly generated signatures verify.
    - [lms_verify_unique_leaf] / [lms_soundness_reduces_to_lmots]:
      two signatures verifying at the same key index against the
      same root recover the same leaf and the same LM-OTS chain ends
      (under collision resistance modeled as injectivity).
    - [tzel_lms_verify_implies_rfc]: every signature the TzEL
      verifier accepts is a valid RFC 8554 signature.
    - [tzel_lms_no_forward_forgery]: given an accepted signature, any
      other accepted signature for the same key whose digits dominate
      it pointwise has the same digits and the same chain values —
      i.e. forward-chaining a seen signature yields nothing new.
*)

From Stdlib Require Import List Arith Lia.
From Common Require Import Felt.
From Spec Require Import Hashes.
From Spec Require Import Lmots.
From Spec Require Import Merkle.
Import ListNotations.

(* ================================================================ *)
(** ** LM-OTS chain-end recovery                                      *)
(* ================================================================ *)

Section LmotsRecover.

  Variable F : Felt -> nat -> nat -> nat -> Felt -> Felt.
  Variable I : Felt.
  Variable q : nat.

  (** Algorithm 4b step 3: [z_i = chain_i(y_i, a_i .. 2^w − 1)]. *)
  Definition recover_endpoint (i a : nat) (y : Felt) : Felt :=
    Lmots.iter F (lmots_chain_len - a) y I q i a.

  Fixpoint recover_all (start : nat) (digits : list nat) (ys : list Felt)
      : list Felt :=
    match digits, ys with
    | d :: ds, y :: ys' => recover_endpoint start d y :: recover_all (S start) ds ys'
    | _, _ => nil
    end.

  Theorem recover_endpoint_correct (i a : nat) (x : Felt) :
    a <= lmots_chain_len ->
    recover_endpoint i a (Lmots.iter F a x I q i 0) =
    Lmots.iter F lmots_chain_len x I q i 0.
  Proof. intro Hle. unfold recover_endpoint. now apply Lmots.recover_correct. Qed.

  (** Public chain ends from private elements [x_i]. *)
  Fixpoint gen_pk (start : nat) (xs : list Felt) : list Felt :=
    match xs with
    | x :: rest => Lmots.iter F lmots_chain_len x I q start 0 :: gen_pk (S start) rest
    | nil => nil
    end.

  (** Signature body [y_i = chain_i(x_i, 0 .. a_i)]. *)
  Fixpoint sign (start : nat) (digits : list nat) (xs : list Felt) : list Felt :=
    match digits, xs with
    | d :: ds, x :: rest => Lmots.iter F d x I q start 0 :: sign (S start) ds rest
    | _, _ => nil
    end.

  Theorem recover_all_correct (start : nat) (digits : list nat) (xs : list Felt) :
    length digits = length xs ->
    Forall (fun d => d <= lmots_chain_len) digits ->
    recover_all start digits (sign start digits xs) = gen_pk start xs.
  Proof.
    revert start xs.
    induction digits as [| d ds IH]; intros start xs Hlen Hdigits.
    - destruct xs; [reflexivity | discriminate].
    - destruct xs as [| x rest]; [discriminate |].
      simpl. f_equal.
      + apply recover_endpoint_correct. inversion Hdigits; assumption.
      + apply IH.
        * simpl in Hlen. congruence.
        * inversion Hdigits; assumption.
  Qed.

  (** Per-chain binding for a fixed digit. *)
  Theorem recover_endpoint_binding (H_F_inj : chain_injective F)
      (i a : nat) (y1 y2 : Felt) :
    recover_endpoint i a y1 = recover_endpoint i a y2 -> y1 = y2.
  Proof.
    unfold recover_endpoint. apply Lmots.iter_injective. exact H_F_inj.
  Qed.

  (** Whole-signature binding for fixed digits. *)
  Theorem recover_all_binding (H_F_inj : chain_injective F) :
    forall start digits ys1 ys2,
      length digits = length ys1 ->
      length digits = length ys2 ->
      recover_all start digits ys1 = recover_all start digits ys2 ->
      ys1 = ys2.
  Proof.
    intros start digits. revert start.
    induction digits as [| d ds IH]; intros start [| y1 r1] [| y2 r2] L1 L2 Heq;
      try discriminate; [reflexivity |].
    simpl in Heq. injection Heq as Hh Ht.
    f_equal.
    - exact (recover_endpoint_binding H_F_inj _ _ _ _ Hh).
    - apply (IH (S start)); [simpl in L1 | simpl in L2 |]; congruence.
  Qed.

  Lemma recover_all_length : forall start digits ys,
    length digits = length ys ->
    length (recover_all start digits ys) = length digits.
  Proof.
    intros start digits. revert start.
    induction digits as [| d ds IH]; intros start ys Hlen.
    - reflexivity.
    - destruct ys as [| y ys']; [discriminate |].
      simpl. f_equal. apply IH. simpl in Hlen. congruence.
  Qed.

End LmotsRecover.

(* ================================================================ *)
(** ** LMS verification (digits given)                                *)
(* ================================================================ *)

(** Heap node number of leaf [q]. *)
Definition leaf_node (q : nat) : nat := 2 ^ auth_depth + q.

Section LmsVerify.

  Variable F : Felt -> nat -> nat -> nat -> Felt -> Felt.
  Variable H_pblc : Felt -> nat -> list Felt -> Felt.
  Variable H_leaf : Felt -> nat -> Felt -> Felt.
  Variable H_intr : Felt -> nat -> Felt -> Felt -> Felt.

  (** Leaf [T[2^h + q] = H(I || u32str(2^h + q) || D_LEAF || K)]. *)
  Definition lms_leaf (I : Felt) (q : nat) (K : Felt) : Felt :=
    H_leaf I (leaf_node q) K.

  (** Candidate leaf from digits and signature body: recover the chain
      ends, hash them into [Kc], hash [Kc] into the leaf. *)
  Definition candidate_leaf (I : Felt) (q : nat) (digits : list nat)
      (ys : list Felt) : Felt :=
    lms_leaf I q (H_pblc I q (recover_all F I q 0 digits ys)).

  Definition lms_verify (I : Felt) (q : nat) (digits : list nat)
      (ys : list Felt) (auth_bits : list bool) (siblings : list Felt)
      (root : Felt) : Prop :=
    auth_root (H_intr I) auth_bits siblings (candidate_leaf I q digits ys)
              (leaf_node q) = root.

  Theorem lms_completeness (I : Felt) (q : nat) (digits : list nat)
      (xs : list Felt) (auth_bits : list bool) (siblings : list Felt)
      (root : Felt) :
    length digits = length xs ->
    Forall (fun d => d <= lmots_chain_len) digits ->
    auth_root (H_intr I) auth_bits siblings
              (lms_leaf I q (H_pblc I q (gen_pk F I q 0 xs))) (leaf_node q) = root ->
    lms_verify I q digits (sign F I q 0 digits xs) auth_bits siblings root.
  Proof.
    intros Hlen Hd Hauth. unfold lms_verify, candidate_leaf.
    rewrite (recover_all_correct F I q 0 digits xs Hlen Hd). exact Hauth.
  Qed.

  Theorem lms_verify_unique_leaf (I : Felt) (q : nat)
      (digits1 digits2 : list nat) (ys1 ys2 : list Felt)
      (auth_bits : list bool) (sibs1 sibs2 : list Felt) (root : Felt) :
    node_injective (H_intr I) ->
    length auth_bits = length sibs1 ->
    length auth_bits = length sibs2 ->
    lms_verify I q digits1 ys1 auth_bits sibs1 root ->
    lms_verify I q digits2 ys2 auth_bits sibs2 root ->
    candidate_leaf I q digits1 ys1 = candidate_leaf I q digits2 ys2.
  Proof.
    intros Hinj L1 L2 Hv1 Hv2. unfold lms_verify in *.
    exact (proj1 (auth_binding (H_intr I) Hinj auth_bits sibs1 sibs2
                    _ _ (leaf_node q) L1 L2 (eq_trans Hv1 (eq_sym Hv2)))).
  Qed.

  (** Two signatures verifying at the same index against the same
      root recover the same LM-OTS chain ends.  The remaining step —
      "same chain ends for different digests requires inverting the
      chain hash" — is the LM-OTS one-time security argument, whose
      combinatorial core is [Lmots.lmots_no_dominance] /
      [Lmots.target_sum_no_dominance]. *)
  Theorem lms_soundness_reduces_to_lmots (I : Felt) (q : nat)
      (digits1 digits2 : list nat) (ys1 ys2 : list Felt)
      (auth_bits : list bool) (sibs1 sibs2 : list Felt) (root : Felt) :
    node_injective (H_intr I) ->
    leaf_injective H_leaf ->
    pblc_injective H_pblc ->
    length auth_bits = length sibs1 ->
    length auth_bits = length sibs2 ->
    lms_verify I q digits1 ys1 auth_bits sibs1 root ->
    lms_verify I q digits2 ys2 auth_bits sibs2 root ->
    recover_all F I q 0 digits1 ys1 = recover_all F I q 0 digits2 ys2.
  Proof.
    intros Hinj Hleaf Hpblc L1 L2 Hv1 Hv2.
    pose proof (lms_verify_unique_leaf I q _ _ _ _ _ _ _ _ Hinj L1 L2 Hv1 Hv2) as Hl.
    unfold candidate_leaf, lms_leaf in Hl.
    exact (Hpblc _ _ _ _ (Hleaf _ _ _ _ Hl)).
  Qed.

  (** With the same digits, the signature bodies themselves coincide. *)
  Theorem lms_same_digits_same_sig (I : Felt) (q : nat)
      (digits : list nat) (ys1 ys2 : list Felt)
      (auth_bits : list bool) (sibs1 sibs2 : list Felt) (root : Felt) :
    chain_injective F ->
    node_injective (H_intr I) ->
    leaf_injective H_leaf ->
    pblc_injective H_pblc ->
    length digits = length ys1 ->
    length digits = length ys2 ->
    length auth_bits = length sibs1 ->
    length auth_bits = length sibs2 ->
    lms_verify I q digits ys1 auth_bits sibs1 root ->
    lms_verify I q digits ys2 auth_bits sibs2 root ->
    ys1 = ys2.
  Proof.
    intros HF Hinj Hleaf Hpblc Ly1 Ly2 L1 L2 Hv1 Hv2.
    apply (recover_all_binding F I q HF 0 digits); try assumption.
    exact (lms_soundness_reduces_to_lmots I q _ _ _ _ _ _ _ _
             Hinj Hleaf Hpblc L1 L2 Hv1 Hv2).
  Qed.

End LmsVerify.

(* ================================================================ *)
(** ** Full verifiers: RFC 8554 and TzEL                              *)
(* ================================================================ *)

Section FullVerify.

  Variable F : Felt -> nat -> nat -> nat -> Felt -> Felt.
  Variable H_pblc : Felt -> nat -> list Felt -> Felt.
  Variable H_leaf : Felt -> nat -> Felt -> Felt.
  Variable H_intr : Felt -> nat -> Felt -> Felt -> Felt.
  (** [Q = H(I || u32str(q) || D_MESG || C || msg)]. *)
  Variable H_mesg : Felt -> nat -> Felt -> Felt -> Felt.
  (** [coef(Q, i, 2)] for [i = 0..127] (see [Spec.Lmots]). *)
  Variable coef_digits : Felt -> list nat.
  (** Upper 16 bytes of the [auth_pub_seed] felt are zero. *)
  Variable id_canonical : Felt -> bool.

  Definition lmots_digits (I : Felt) (q : nat) (C msg : Felt) : list nat :=
    lmots_digits_of coef_digits (H_mesg I q C msg).

  (** RFC 8554 Algorithm 6a for the TzEL parameter set: index in
      range, [p] chain values and [h] path nodes, the recomputed root
      equals the public key's root. *)
  Definition rfc_lms_verify (I : Felt) (q : nat) (msg : Felt)
      (sig siblings : list Felt) (root : Felt) : Prop :=
    q < 2 ^ auth_depth /\
    length siblings = auth_depth /\
    match sig with
    | C :: ys =>
        length ys = lmots_p /\
        lms_verify F H_pblc H_leaf H_intr I q (lmots_digits I q C msg) ys
                   (nat_to_bits auth_depth q) siblings root
    | nil => False
    end.

  (** The TzEL verifier, conjunct by conjunct as the circuit checks
      it: key index in range, canonical identifier, 134 signature
      felts, 15 siblings, target-sum digit work, and the integer-loop
      root walk from the recovered leaf. *)
  Definition tzel_lms_verify (auth_pub_seed : Felt) (q : nat) (msg : Felt)
      (sig siblings : list Felt) (root : Felt) : Prop :=
    q < 2 ^ auth_depth /\
    id_canonical auth_pub_seed = true /\
    length sig = auth_sig_felts /\
    length siblings = auth_depth /\
    match sig with
    | C :: ys =>
        let ds := lmots_digits auth_pub_seed q C msg in
        meets_target_sum ds /\
        auth_walk (H_intr auth_pub_seed) auth_depth siblings
          (candidate_leaf F H_pblc H_leaf auth_pub_seed q ds ys)
          (leaf_node q) = root
    | nil => False
    end.

  (** Every signature accepted by TzEL is a valid RFC 8554 signature:
      the TzEL checks are the RFC checks plus extra rejections. *)
  Theorem tzel_lms_verify_implies_rfc (auth_pub_seed : Felt) (q : nat)
      (msg : Felt) (sig siblings : list Felt) (root : Felt) :
    tzel_lms_verify auth_pub_seed q msg sig siblings root ->
    rfc_lms_verify auth_pub_seed q msg sig siblings root.
  Proof.
    unfold tzel_lms_verify, rfc_lms_verify.
    intros (Hq & _ & Hlen & Hsib & Hsig).
    split; [exact Hq | split; [exact Hsib |]].
    destruct sig as [| C ys]; [contradiction |].
    destruct Hsig as [_ Hroot].
    split; [simpl in Hlen; unfold auth_sig_felts in Hlen; lia |].
    unfold lms_verify.
    rewrite (auth_walk_bits _ auth_depth siblings _ _ Hsib) in Hroot.
    unfold leaf_node in Hroot at 1.
    rewrite nat_to_bits_leaf_node in Hroot. exact Hroot.
  Qed.

  (** Accepted signatures have constant verification work. *)
  Theorem tzel_lms_verify_target_sum (auth_pub_seed : Felt) (q : nat)
      (msg C : Felt) (ys siblings : list Felt) (root : Felt) :
    tzel_lms_verify auth_pub_seed q msg (C :: ys) siblings root ->
    verifier_steps (lmots_digits auth_pub_seed q C msg) = lmots_target_sum.
  Proof. intros (_ & _ & _ & _ & H & _). exact H. Qed.

  Hypothesis coef_digits_length :
    forall Q, length (coef_digits Q) = lmots_msg_digits.
  Hypothesis coef_digits_range :
    forall Q, Forall (fun d => d <= 3) (coef_digits Q).

  Lemma lmots_digits_range (I : Felt) (q : nat) (C msg : Felt) :
    Forall (fun d => d <= lmots_chain_len) (lmots_digits I q C msg).
  Proof.
    unfold lmots_digits, lmots_digits_of, cksm_digits.
    apply Forall_app; split.
    - apply coef_digits_range.
    - apply Forall_rev. apply base4_digits_range.
  Qed.

  Lemma lmots_digits_length (I : Felt) (q : nat) (C msg : Felt) :
    length (lmots_digits I q C msg) = lmots_p.
  Proof.
    unfold lmots_digits, lmots_digits_of, cksm_digits.
    rewrite length_app, length_rev, base4_digits_length, coef_digits_length.
    reflexivity.
  Qed.

  (** One-time binding against forward chaining.  Two TzEL-accepted
      signatures under the same identifier, key index and root, where
      the second one's digits dominate the first one's pointwise
      (which is exactly what an adversary can produce from the first
      signature by hashing forward without inverting the chain hash),
      have identical digits and identical chain values. *)
  Theorem tzel_lms_no_forward_forgery
      (auth_pub_seed : Felt) (q : nat) (msg1 msg2 C1 C2 : Felt)
      (ys1 ys2 sibs1 sibs2 : list Felt) (root : Felt) :
    chain_injective F ->
    node_injective (H_intr auth_pub_seed) ->
    leaf_injective H_leaf ->
    pblc_injective H_pblc ->
    tzel_lms_verify auth_pub_seed q msg1 (C1 :: ys1) sibs1 root ->
    tzel_lms_verify auth_pub_seed q msg2 (C2 :: ys2) sibs2 root ->
    Forall2 (fun d' d => d' >= d)
            (lmots_digits auth_pub_seed q C2 msg2)
            (lmots_digits auth_pub_seed q C1 msg1) ->
    lmots_digits auth_pub_seed q C2 msg2 = lmots_digits auth_pub_seed q C1 msg1 /\
    ys2 = ys1.
  Proof.
    intros HF Hinj Hleaf Hpblc Hv1 Hv2 Hdom.
    pose proof (tzel_lms_verify_implies_rfc _ _ _ _ _ _ Hv1) as (_ & L1 & Ly1 & Hr1).
    pose proof (tzel_lms_verify_implies_rfc _ _ _ _ _ _ Hv2) as (_ & L2 & Ly2 & Hr2).
    destruct Hv1 as (_ & _ & _ & _ & Ht1 & _).
    destruct Hv2 as (_ & _ & _ & _ & Ht2 & _).
    assert (Hd : lmots_digits auth_pub_seed q C2 msg2 =
                 lmots_digits auth_pub_seed q C1 msg1).
    { apply target_sum_no_dominance;
        [apply lmots_digits_range | apply lmots_digits_range
        | exact Ht1 | exact Ht2 | exact Hdom]. }
    split; [exact Hd |].
    rewrite Hd in Hr2.
    assert (Lb1 : length (nat_to_bits auth_depth q) = length sibs1)
      by (rewrite nat_to_bits_length; congruence).
    assert (Lb2 : length (nat_to_bits auth_depth q) = length sibs2)
      by (rewrite nat_to_bits_length; congruence).
    symmetry.
    apply (lms_same_digits_same_sig F H_pblc H_leaf H_intr auth_pub_seed q
             (lmots_digits auth_pub_seed q C1 msg1) ys1 ys2
             (nat_to_bits auth_depth q) sibs1 sibs2 root);
      try assumption; rewrite lmots_digits_length; congruence.
  Qed.

End FullVerify.
