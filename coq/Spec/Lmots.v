(** * Spec.Lmots — abstract LM-OTS chains, digits and checksum

    Source: RFC 8554 §4 (LM-OTS) as instantiated by TzEL: [n = 32],
    [w = 2] bits per digit, [p = 133] chains of length [2^w − 1 = 3],
    checksum left shift [ls = 6], hash [H] = BLAKE2s-256 instead of
    SHA-256.  Constants live in [Spec.Hashes].  This module transcribes
    the RFC algorithms; it does not look at the guest source (the
    [Impl] layer does).

    Contents:
    - The chain step [tmp ← H(I || u32str(q) || u16str(i) || u8str(j)
      || tmp)] abstracted as a function [F I q i j tmp], its iteration
      [iter], and the algebraic chain lemmas ([iter_succ],
      [iter_compose], [recover_correct], [iter_injective]).
    - RFC 8554 digit extraction: [coef] digits of [Q] (abstract — the
      byte structure of a digest is opaque here) followed by the 5
      checksum digits [coef(Cksm(Q), ·, 2)], which we prove are the
      5-digit base-4 MSB-first expansion of the checksum value.
    - The checksum no-dominance theorem (RFC 8554 security argument):
      a digit vector cannot be dominated pointwise by a different
      valid digit vector.
    - The TzEL target-sum restriction: verifiers accept only digit
      vectors whose verifier work [sum_i (3 − a_i)] is exactly
      [lmots_target_sum]; we prove that this restriction ALONE also
      rules out pointwise domination.
*)

From Stdlib Require Import List Arith Lia.
From Common Require Import Felt.
From Spec Require Import Hashes.
Import ListNotations.

(* ================================================================ *)
(** ** Chain step and iteration                                      *)
(* ================================================================ *)

Section ChainStep.

  (** Abstract chain hash.  [F I q i j tmp] models
      [H(I || u32str(q) || u16str(i) || u8str(j) || tmp)]: [I] is the
      LMS identifier (carried in [auth_pub_seed] as [I || 0^16]), [q]
      the one-time key index, [i] the chain index and [j] the step
      number. *)
  Variable F : Felt -> nat -> nat -> nat -> Felt -> Felt.

  (** One step of chain [i] of key [q] at step number [j]. *)
  Definition step (x I : Felt) (q i j : nat) : Felt := F I q i j x.

  (** [n]-step chain starting from [x] at step [start], the step
      number incrementing each iteration (RFC 8554 Algorithm 4b: the
      verifier runs [j] from [a] to [2^w − 2]). *)
  Fixpoint iter (n : nat) (x I : Felt) (q i start : nat) : Felt :=
    match n with
    | O => x
    | S k => iter k (step x I q i start) I q i (S start)
    end.

  (** Explicit one-step unfolding (see HANDOFF.md §6: Rocq 9's
      [simpl] unfolds too far for the IH to match). *)
  Lemma iter_S_unfold (n : nat) (x I : Felt) (q i start : nat) :
    iter (S n) x I q i start = iter n (step x I q i start) I q i (S start).
  Proof. reflexivity. Qed.

  (** Chain extension: an [n+1]-step chain is one more step applied
      to the [n]-step output, at step number [start + n]. *)
  Lemma iter_succ (n : nat) (x I : Felt) (q i start : nat) :
    iter (S n) x I q i start = step (iter n x I q i start) I q i (start + n).
  Proof.
    revert x start.
    induction n as [|k IH]; intros x start.
    - cbn [iter]. now rewrite Nat.add_0_r.
    - rewrite (iter_S_unfold (S k)).
      rewrite IH.
      rewrite (iter_S_unfold k).
      rewrite Nat.add_succ_r.
      reflexivity.
  Qed.

  (** Chain concatenation. *)
  Lemma iter_compose (n m : nat) (x I : Felt) (q i start : nat) :
    iter (n + m) x I q i start =
    iter m (iter n x I q i start) I q i (start + n).
  Proof.
    revert x start.
    induction n as [|k IH]; intros x start.
    - cbn [iter Nat.add]. now rewrite Nat.add_0_r.
    - rewrite (iter_S_unfold (k + m)).
      rewrite IH.
      rewrite (iter_S_unfold k).
      rewrite Nat.add_succ_r.
      reflexivity.
  Qed.

  (** LM-OTS chain recovery.  The signer publishes
      [y_i = iter a x_i I q i 0] (chain run from the private element
      for [a] steps); the verifier runs [total − a] more steps starting
      at step number [a] and lands on the public chain end
      [iter total x_i I q i 0].  In TzEL [total = 3], [a ∈ {0..3}]. *)
  Theorem recover_correct (total a : nat) (x I : Felt) (q i : nat) :
    a <= total ->
    iter (total - a) (iter a x I q i 0) I q i a = iter total x I q i 0.
  Proof.
    intros Hle.
    rewrite <- iter_compose.
    rewrite (Nat.add_comm a (total - a)).
    rewrite (Nat.sub_add a total Hle).
    reflexivity.
  Qed.

  (** Chain injectivity: equal outputs after the same steps imply
      equal starting values, under second-preimage resistance of the
      chain hash in its running value ([chain_injective]). *)
  Theorem iter_injective (H_F_inj : chain_injective F) :
    forall n (x1 x2 I : Felt) (q i start : nat),
      iter n x1 I q i start = iter n x2 I q i start -> x1 = x2.
  Proof.
    induction n as [| k IH]; intros x1 x2 I q i start Heq.
    - exact Heq.
    - rewrite (iter_S_unfold k x1 I q i start) in Heq.
      rewrite (iter_S_unfold k x2 I q i start) in Heq.
      apply IH in Heq.
      unfold step in Heq.
      exact (H_F_inj _ _ _ _ _ _ Heq).
  Qed.

End ChainStep.

(* ================================================================ *)
(** ** Sums, base-4 expansions                                        *)
(* ================================================================ *)

Fixpoint list_sum (xs : list nat) : nat :=
  match xs with
  | nil => 0
  | x :: rest => x + list_sum rest
  end.

(** Base-4 value of digits, least significant first. *)
Fixpoint base4_val (ds : list nat) : nat :=
  match ds with
  | nil => 0
  | d :: rest => d + 4 * base4_val rest
  end.

(** [n]-digit base-4 expansion, least significant first. *)
Fixpoint base4_digits (n s : nat) : list nat :=
  match n with
  | O => nil
  | S k => s mod 4 :: base4_digits k (s / 4)
  end.

Lemma base4_digits_length (n s : nat) : length (base4_digits n s) = n.
Proof.
  revert s; induction n as [| k IH]; intro s; simpl; [reflexivity | now rewrite IH].
Qed.

Lemma base4_digits_range (n s : nat) :
  Forall (fun d => d <= 3) (base4_digits n s).
Proof.
  revert s; induction n as [| k IH]; intro s; cbn [base4_digits]; constructor.
  - assert (s mod 4 < 4) by (apply Nat.mod_upper_bound; discriminate). lia.
  - apply IH.
Qed.

Lemma base4_digits_val (n s : nat) :
  s < 4 ^ n -> base4_val (base4_digits n s) = s.
Proof.
  revert s; induction n as [| k IH]; intros s Hs;
    cbn [base4_digits base4_val] in *.
  - rewrite Nat.pow_0_r in Hs. lia.
  - rewrite IH.
    + pose proof (Nat.div_mod s 4 ltac:(discriminate)). lia.
    + apply Nat.Div0.div_lt_upper_bound. rewrite Nat.pow_succ_r' in Hs. lia.
Qed.

(* ================================================================ *)
(** ** RFC 8554 checksum and digits                                   *)
(* ================================================================ *)

(** Verifier chain work for one digit, and for a digit vector:
    [sum_i (2^w − 1 − a_i)]. *)
Definition verifier_steps (ds : list nat) : nat :=
  list_sum (map (fun d => lmots_chain_len - d) ds).

(** [Cksm(Q)] before the shift: [sum_i (2^w − 1 − coef(Q, i, w))]
    over the 128 message digits.  Same expression as the verifier
    work, applied to the message digits only. *)
Definition checksum (msg : list nat) : nat := verifier_steps msg.

(** The RFC's checksum digits, transcribed literally: the 16-bit
    big-endian value [Cksm(Q) << ls] is read MSB-first in 2-bit
    digits, of which the first [p − 128 = 5] are used:
    [coef(Cksm, k, 2) = (Cksm << 6) / 4^(7 − k) mod 4]. *)
Definition cksm_digits_rfc (s : nat) : list nat :=
  map (fun k => ((s * 2 ^ lmots_ls) mod 2 ^ 16) / 4 ^ (7 - k) mod 4)
      (seq 0 lmots_cksm_digits).

(** The same five digits as a base-4 MSB-first expansion. *)
Definition cksm_digits (s : nat) : list nat := rev (base4_digits lmots_cksm_digits s).

(** For every possible checksum value ([s < 4^5]; the actual bound is
    [3 * 128 = 384]) the literal RFC reading coincides with the
    MSB-first base-4 expansion.  The [<< 6] shift is what aligns the
    10 significant checksum bits with the first five 2-bit digits. *)
Lemma cksm_digits_rfc_eq (s : nat) :
  s < 4 ^ lmots_cksm_digits -> cksm_digits_rfc s = cksm_digits s.
Proof.
  intro Hs. unfold cksm_digits_rfc, cksm_digits, lmots_cksm_digits, lmots_ls in *.
  assert (Hm : (s * 2 ^ 6) mod 2 ^ 16 = s * 4 ^ 3).
  { apply Nat.mod_small. simpl in *. lia. }
  rewrite Hm.
  assert (Hd : forall e, s * 4 ^ 3 / 4 ^ (3 + e) = s / 4 ^ e).
  { intro e. rewrite Nat.pow_add_r.
    rewrite (Nat.mul_comm s (4 ^ 3)).
    rewrite Nat.Div0.div_mul_cancel_l; [reflexivity | ].
    simpl; lia. }
  simpl seq; cbn [map rev base4_digits app].
  repeat rewrite Nat.Div0.div_div.
  replace (7 - 0) with (3 + 4) by reflexivity.
  replace (7 - 1) with (3 + 3) by reflexivity.
  replace (7 - 2) with (3 + 2) by reflexivity.
  replace (7 - 3) with (3 + 1) by reflexivity.
  replace (7 - 4) with (3 + 0) by reflexivity.
  rewrite !Hd. simpl (4 ^ _). rewrite Nat.div_1_r.
  reflexivity.
Qed.

Section Digits.

  (** [coef(Q, i, 2)] for [i = 0..127]: the 2-bit digits of a 32-byte
      digest, most significant first.  Abstract because [Felt] is
      opaque; the theorems below assume what the RFC guarantees
      (128 digits, each in [0..3]). *)
  Variable coef_digits : Felt -> list nat.

  (** Digits [a_0 .. a_132] of [Q || Cksm(Q)]. *)
  Definition lmots_digits_of (Q : Felt) : list nat :=
    let m := coef_digits Q in m ++ cksm_digits (checksum m).

End Digits.

(* ================================================================ *)
(** ** Checksum no-dominance                                          *)
(* ================================================================ *)

Lemma sub_le_implies_le (a b n : nat) :
  a <= n -> b <= n -> n - a <= n - b -> b <= a.
Proof. lia. Qed.

Lemma list_sum_forall2_ge (xs ys : list nat) :
  Forall2 (fun x y => x >= y) xs ys -> list_sum xs >= list_sum ys.
Proof. induction 1; simpl; lia. Qed.

Lemma list_sum_forall2_eq (xs ys : list nat) :
  Forall2 (fun x y => x >= y) xs ys ->
  list_sum xs = list_sum ys -> xs = ys.
Proof.
  induction 1 as [| x y xs ys Hge Hf2 IH]; intro Hsum.
  - reflexivity.
  - simpl in Hsum.
    pose proof (list_sum_forall2_ge _ _ Hf2).
    f_equal; [lia | apply IH; lia].
Qed.

Lemma base4_val_forall2_ge (xs ys : list nat) :
  Forall2 (fun x y => x >= y) xs ys -> base4_val xs >= base4_val ys.
Proof. induction 1; simpl; lia. Qed.

Lemma base4_val_forall2_eq (xs ys : list nat) :
  Forall2 (fun x y => x >= y) xs ys ->
  Forall (fun x => x <= 3) xs ->
  Forall (fun y => y <= 3) ys ->
  base4_val xs = base4_val ys -> xs = ys.
Proof.
  induction 1 as [| x y xs ys Hge Hf2 IH]; intros Hxr Hyr Hval.
  - reflexivity.
  - inversion Hxr as [| ? ? Hx Hxr']; subst.
    inversion Hyr as [| ? ? Hy Hyr']; subst.
    simpl in Hval.
    pose proof (base4_val_forall2_ge _ _ Hf2).
    assert (x = y) by lia.
    assert (base4_val xs = base4_val ys) by lia.
    f_equal; [assumption | apply IH; assumption].
Qed.

(** Pointwise [d' >= d] on in-range digits reverses the per-digit
    verifier work: [3 − d' <= 3 − d]. *)
Lemma work_forall2_le (ds' ds : list nat) :
  Forall2 (fun d' d => d' >= d) ds' ds ->
  Forall2 (fun x y => x >= y)
          (map (fun d => lmots_chain_len - d) ds)
          (map (fun d => lmots_chain_len - d) ds').
Proof.
  induction 1; cbn [map]; [constructor | constructor; [rewrite lmots_chain_len_val; lia | assumption]].
Qed.

(** If [ds'] dominates [ds] pointwise and both carry the same verifier
    work, they are equal (digits in range). *)
Lemma work_ge_eq (ds' ds : list nat) :
  Forall (fun d => d <= lmots_chain_len) ds ->
  Forall (fun d => d <= lmots_chain_len) ds' ->
  Forall2 (fun d' d => d' >= d) ds' ds ->
  verifier_steps ds' = verifier_steps ds ->
  ds' = ds.
Proof.
  intros Hr Hr' Hge Hw.
  pose proof (list_sum_forall2_eq _ _ (work_forall2_le _ _ Hge)
                (eq_sym Hw)) as Hmap.
  clear Hw.
  generalize dependent lmots_chain_len. intros c Hr Hr' Hmap.
  induction Hge as [| d' d xs' xs Hd Hf2 IH]; [reflexivity |].
  inversion Hr as [| ? ? Hdr Hr2]; inversion Hr' as [| ? ? Hdr' Hr2']; subst.
  cbn [map] in Hmap.
  pose proof (f_equal (@hd nat 0) Hmap) as Hh.
  pose proof (f_equal (@tl nat) Hmap) as Ht.
  cbn [hd tl] in Hh, Ht.
  f_equal; [lia | apply IH; assumption].
Qed.

Lemma checksum_anti_mono (msg msg' : list nat) :
  Forall2 (fun d' d => d' >= d) msg' msg ->
  checksum msg' <= checksum msg.
Proof.
  intro Hge. unfold checksum, verifier_steps.
  pose proof (list_sum_forall2_ge _ _ (work_forall2_le _ _ Hge)). lia.
Qed.

(** Core no-dominance on (message digits, LSB-first checksum digits). *)
Theorem lmots_no_dominance_base4 (msg msg' cs cs' : list nat) :
  Forall (fun d => d <= 3) msg ->
  Forall (fun d => d <= 3) msg' ->
  Forall (fun d => d <= 3) cs ->
  Forall (fun d => d <= 3) cs' ->
  base4_val cs = checksum msg ->
  base4_val cs' = checksum msg' ->
  Forall2 (fun d' d => d' >= d) msg' msg ->
  Forall2 (fun d' d => d' >= d) cs' cs ->
  msg' = msg /\ cs' = cs.
Proof.
  intros Hmr Hmr' Hcr Hcr' Hcs Hcs' Hmge Hcge.
  pose proof (checksum_anti_mono _ _ Hmge) as Hcsle.
  pose proof (base4_val_forall2_ge _ _ Hcge) as Hbge.
  assert (Hbeq : base4_val cs' = base4_val cs) by lia.
  split.
  - apply work_ge_eq; try assumption.
    unfold checksum in *. lia.
  - apply base4_val_forall2_eq; assumption.
Qed.

Lemma Forall2_rev_l {A B} (R : A -> B -> Prop) (l : list A) (l' : list B) :
  Forall2 R l l' -> Forall2 R (rev l) (rev l').
Proof.
  induction 1; cbn [rev]; [constructor |].
  apply Forall2_app; [assumption | repeat constructor; assumption].
Qed.

Lemma Forall2_rev_iff {A B} (R : A -> B -> Prop) (l : list A) (l' : list B) :
  Forall2 R (rev l) (rev l') -> Forall2 R l l'.
Proof.
  intro H. apply Forall2_rev_l in H. now rewrite !rev_involutive in H.
Qed.

Lemma app_inv_same_length {A} (l1 l2 l1' l2' : list A) :
  length l1 = length l1' -> l1 ++ l2 = l1' ++ l2' -> l1 = l1' /\ l2 = l2'.
Proof.
  revert l1'; induction l1 as [| x xs IH]; intros [| y ys] Hl Heq;
    try discriminate; cbn in *.
  - split; [reflexivity | exact Heq].
  - injection Heq as -> Heq. injection Hl as Hl.
    destruct (IH ys Hl Heq) as [-> ->]. split; reflexivity.
Qed.

Lemma checksum_bound (msg : list nat) :
  Forall (fun d => d <= 3) msg -> checksum msg <= 3 * length msg.
Proof.
  unfold checksum, verifier_steps. rewrite lmots_chain_len_val.
  induction 1 as [| x l Hx Hl IH]; cbn [map list_sum length]; lia.
Qed.

(** *** RFC 8554 no-dominance on full digit vectors

    Two message-digit vectors [msg], [msg'] (128 in-range digits
    each), extended with their checksum digits as the RFC prescribes:
    if every digit of [msg' ++ cksm(msg')] is [>=] the corresponding
    digit of [msg ++ cksm(msg)], the two vectors are equal.  So a
    forger who saw one signature must invert the chain hash on at
    least one chain to sign any other digest. *)
Theorem lmots_no_dominance (msg msg' : list nat) :
  length msg = lmots_msg_digits ->
  length msg' = lmots_msg_digits ->
  Forall (fun d => d <= 3) msg ->
  Forall (fun d => d <= 3) msg' ->
  Forall2 (fun d' d => d' >= d)
          (msg' ++ cksm_digits (checksum msg'))
          (msg ++ cksm_digits (checksum msg)) ->
  msg' = msg.
Proof.
  intros Hl Hl' Hr Hr' Hge.
  apply Forall2_app_inv_l in Hge as (la & lb & Hla & Hlb & Happ).
  assert (Hlen : length la = length msg).
  { rewrite <- (Forall2_length Hla). now rewrite Hl, Hl'. }
  pose proof (Forall2_length Hlb) as Hlb_len.
  apply app_inv_same_length in Happ; [| symmetry; exact Hlen].
  destruct Happ as [<- <-].
  assert (Hb : forall m, Forall (fun d => d <= 3) m -> length m = lmots_msg_digits ->
                         checksum m < 4 ^ lmots_cksm_digits).
  { intros m Hm Hml. pose proof (checksum_bound m Hm).
    rewrite Hml in *. unfold lmots_msg_digits, lmots_cksm_digits in *. simpl. lia. }
  unfold cksm_digits in Hlb.
  apply Forall2_rev_iff in Hlb.
  destruct (lmots_no_dominance_base4 msg msg'
              (base4_digits lmots_cksm_digits (checksum msg))
              (base4_digits lmots_cksm_digits (checksum msg'))
              Hr Hr' (base4_digits_range _ _) (base4_digits_range _ _)
              (base4_digits_val _ _ (Hb _ Hr Hl))
              (base4_digits_val _ _ (Hb _ Hr' Hl'))
              Hla Hlb) as [Heq _].
  exact Heq.
Qed.

(* ================================================================ *)
(** ** TzEL target-sum restriction                                    *)
(* ================================================================ *)

(** TzEL verifiers accept only digit vectors on which the verifier
    performs exactly [lmots_target_sum] chain steps. *)
Definition meets_target_sum (ds : list nat) : Prop :=
  verifier_steps ds = lmots_target_sum.

(** The restriction yields no-dominance on its own: two accepted
    digit vectors with [ds' >= ds] pointwise are equal (both have the
    same total verifier work, and domination can only lower it). *)
Theorem target_sum_no_dominance (ds ds' : list nat) :
  Forall (fun d => d <= lmots_chain_len) ds ->
  Forall (fun d => d <= lmots_chain_len) ds' ->
  meets_target_sum ds ->
  meets_target_sum ds' ->
  Forall2 (fun d' d => d' >= d) ds' ds ->
  ds' = ds.
Proof.
  intros Hr Hr' Ht Ht' Hge. apply work_ge_eq; try assumption.
  unfold meets_target_sum in *. congruence.
Qed.

(** Fixed verification cost: on an accepted digit vector, the total
    number of chain-hash invocations the verifier performs is the
    constant [lmots_target_sum], independent of the (private) digits. *)
Lemma accepted_work_constant (ds : list nat) :
  meets_target_sum ds -> verifier_steps ds = 180.
Proof. intro H. exact H. Qed.
