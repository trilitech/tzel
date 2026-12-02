(** * Impl.Lms — LMS signature verification (guest refinement)

    Mirror of [lms_verify] and its helpers in
    [third_party/leanvm/programs/tzel/guest/src/lib.rs]:

      lms_verify(sighash, auth_root, auth_pub_seed, key_idx,
                 auth_sig: [Felt; 134], auth_siblings: [Felt; 15]):
        key_idx < 2^AUTH_DEPTH                         (AuthKeyIndexOutOfRange)
        id = lms_id(auth_pub_seed)                     (BadAuthPubSeed)
        digits = lmots_digits(id, q, auth_sig[0], sighash)
        lmots_verifier_steps(digits) == 180            (LmotsTargetSumMismatch)
        leaf = lms_leaf(id, q, lmots_public_key_hash(id, q, auth_sig[1..], digits))
        lms_root_from_leaf(id, q, leaf, auth_siblings) == auth_root
                                                       (AuthRootMismatch)

    The array lengths are type-level in Rust; here they are explicit
    length checks.  [lms_verify] returns [true] exactly when the guest
    returns [Ok(())].

    Refinement theorem [lms_verify_refines_spec]: [lms_verify = true]
    iff [Spec.Lms.tzel_lms_verify] holds for the concrete hashes, so
    every [Spec.Lms] theorem (RFC validity, binding, no forward
    forgery) applies to the guest-shaped verifier.
*)

From Stdlib Require Import List Arith Bool Lia.
From Common Require Import Felt.
From Impl Require Import Hashes.
From Impl Require Import Lmots.
From Spec Require Import Hashes.
From Spec Require Lmots Merkle Lms.
Import ListNotations.

Definition felt_eqb (a b : Felt) : bool :=
  if Felt_eq_dec a b then true else false.

Lemma felt_eqb_true (a b : Felt) : felt_eqb a b = true <-> a = b.
Proof. unfold felt_eqb. destruct (Felt_eq_dec a b); split; congruence. Qed.

Section Guest.

  Variable auth_pub_seed : Felt.

  (** [z_i = chain(q, i, y_i, a_i, 3)] for each chain. *)
  Fixpoint lmots_chain_ends (q i : nat) (ys : list Felt) (digits : list nat)
      : list Felt :=
    match ys, digits with
    | y :: ys', a :: ds =>
        lmots_chain auth_pub_seed q i y a 3 :: lmots_chain_ends q (S i) ys' ds
    | _, _ => nil
    end.

  (** [lmots_public_key_hash]. *)
  Definition lmots_public_key_hash (q : nat) (ys : list Felt) (digits : list nat) : Felt :=
    Lms_pblc_hash auth_pub_seed q (lmots_chain_ends q 0 ys digits).

  (** [lms_leaf]: node number [2^AUTH_DEPTH + q]. *)
  Definition lms_leaf (q : nat) (k : Felt) : Felt :=
    Lms_leaf_hash auth_pub_seed (2 ^ auth_depth + q) k.

  (** [lms_root_from_leaf]: the [node_num & 1] / [node_num / 2] loop
      over the [AUTH_DEPTH] siblings. *)
  Definition lms_root_from_leaf (q : nat) (leaf : Felt) (siblings : list Felt) : Felt :=
    Merkle.auth_walk (Lms_intr_hash auth_pub_seed) auth_depth siblings leaf
                     (2 ^ auth_depth + q).

  Lemma chain_ends_refines_spec : forall q i ys digits,
    lmots_chain_ends q i ys digits =
    Lms.recover_all Lms_chain_hash auth_pub_seed q i digits ys.
  Proof.
    intros q i ys. revert i.
    induction ys as [| y ys IH]; intros i [| a ds]; try reflexivity.
    cbn [lmots_chain_ends Lms.recover_all]. rewrite IH. f_equal.
  Qed.

End Guest.

Definition lms_verify (sighash auth_root auth_pub_seed : Felt) (key_idx : nat)
    (auth_sig auth_siblings : list Felt) : bool :=
  Nat.ltb key_idx (2 ^ auth_depth) &&
  Lms_id_canonical auth_pub_seed &&
  Nat.eqb (length auth_sig) auth_sig_felts &&
  Nat.eqb (length auth_siblings) auth_depth &&
  match auth_sig with
  | C :: ys =>
      let digits := lmots_digits auth_pub_seed key_idx C sighash in
      Nat.eqb (lmots_verifier_steps digits) lmots_target_sum &&
      felt_eqb
        (lms_root_from_leaf auth_pub_seed key_idx
           (lms_leaf auth_pub_seed key_idx
              (lmots_public_key_hash auth_pub_seed key_idx ys digits))
           auth_siblings)
        auth_root
  | nil => false
  end.

(** The two facts about [Lms_coef_digits] that hold by construction
    of [coef] on a 32-byte digest (128 digits, each two bits) are
    hypotheses of the refinement, not global axioms. *)
Theorem lms_verify_refines_spec
    (coef_len : forall Q, length (Lms_coef_digits Q) = lmots_msg_digits)
    (coef_rng : forall Q, Forall (fun d => d <= 3) (Lms_coef_digits Q))
    (sighash auth_root auth_pub_seed : Felt) (key_idx : nat)
    (auth_sig auth_siblings : list Felt) :
  lms_verify sighash auth_root auth_pub_seed key_idx auth_sig auth_siblings = true <->
  Lms.tzel_lms_verify Lms_chain_hash Lms_pblc_hash Lms_leaf_hash Lms_intr_hash
    Lms_mesg_hash Lms_coef_digits Lms_id_canonical
    auth_pub_seed key_idx sighash auth_sig auth_siblings auth_root.
Proof.
  unfold lms_verify, Lms.tzel_lms_verify.
  rewrite !andb_true_iff, Nat.ltb_lt, !Nat.eqb_eq.
  destruct auth_sig as [| C ys].
  - split; [intros (_ & H) ; discriminate | intros (_ & _ & _ & _ & [])].
  - rewrite andb_true_iff, Nat.eqb_eq, felt_eqb_true.
    rewrite (lmots_digits_refines_spec auth_pub_seed key_idx C sighash
               (coef_len _) (coef_rng _)).
    rewrite verifier_steps_refines_spec.
    unfold lms_root_from_leaf, lms_leaf, lmots_public_key_hash.
    rewrite chain_ends_refines_spec.
    unfold Lms.candidate_leaf, Lms.lms_leaf, Lms.leaf_node, Lmots.meets_target_sum.
    tauto.
Qed.

(** Corollary: what the guest accepts is a valid RFC 8554 signature. *)
Corollary lms_verify_rfc_valid
    (coef_len : forall Q, length (Lms_coef_digits Q) = lmots_msg_digits)
    (coef_rng : forall Q, Forall (fun d => d <= 3) (Lms_coef_digits Q))
    (sighash auth_root auth_pub_seed : Felt) (key_idx : nat)
    (auth_sig auth_siblings : list Felt) :
  lms_verify sighash auth_root auth_pub_seed key_idx auth_sig auth_siblings = true ->
  Lms.rfc_lms_verify Lms_chain_hash Lms_pblc_hash Lms_leaf_hash Lms_intr_hash
    Lms_mesg_hash Lms_coef_digits
    auth_pub_seed key_idx sighash auth_sig auth_siblings auth_root.
Proof.
  intro H. apply (Lms.tzel_lms_verify_implies_rfc _ _ _ _ _ _ Lms_id_canonical).
  now apply lms_verify_refines_spec.
Qed.
