(** * Impl.Lmots — extractable LM-OTS chain step and digits

    Mirror of the LM-OTS part of
    [third_party/leanvm/programs/tzel/guest/src/lib.rs]:

    - [LmotsChainTemplate::chain(q, i, x, from, to)]: repeat
      [tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)] for
      [j = from .. to − 1];
    - [lmots_digits]: digits of [Q || Cksm(Q)], the checksum bytes
      [ck = ((sum << 6) as u16).to_be_bytes()] read as
      [ck0>>6, ck0>>4, ck0>>2, ck0, ck1>>6] (each [& 3]);
    - [lmots_verifier_steps]: [sum_i (3 − a_i)].

    Refinement theorems tie each to [Spec.Lmots].
*)

From Stdlib Require Import List Arith Lia.
From Common Require Import Felt.
From Impl Require Import Hashes.
From Spec Require Import Hashes.
From Spec Require Lmots Lms.
Import ListNotations.

(** One chain step (the body of the guest's [while j < to] loop).
    This is the function extracted to OCaml. *)
Definition lmots_chain_step (x auth_pub_seed : Felt) (q i j : nat) : Felt :=
  Lms_chain_hash auth_pub_seed q i j x.

Theorem chain_step_refines_spec :
  forall x auth_pub_seed q i j,
    lmots_chain_step x auth_pub_seed q i j =
    Lmots.step Lms_chain_hash x auth_pub_seed q i j.
Proof. reflexivity. Qed.

(** [n] iterations of the loop starting at step number [j]. *)
Fixpoint chain_loop (n : nat) (x auth_pub_seed : Felt) (q i j : nat) : Felt :=
  match n with
  | O => x
  | S k => chain_loop k (lmots_chain_step x auth_pub_seed q i j) auth_pub_seed q i (S j)
  end.

(** [chain(q, i, x, from, to)]: [to − from] steps starting at [from]. *)
Definition lmots_chain (auth_pub_seed : Felt) (q i : nat) (x : Felt)
    (from to : nat) : Felt :=
  chain_loop (to - from) x auth_pub_seed q i from.

Theorem chain_refines_spec :
  forall n x auth_pub_seed q i j,
    chain_loop n x auth_pub_seed q i j =
    Lmots.iter Lms_chain_hash n x auth_pub_seed q i j.
Proof.
  induction n as [| k IH]; intros; [reflexivity |].
  cbn [chain_loop]. rewrite IH. reflexivity.
Qed.

(** Guest checksum digits from the checksum value [sum]. *)
Definition cksm_digits_guest (sum : nat) : list nat :=
  let ck := (sum * 64) mod 2 ^ 16 in
  let ck0 := ck / 256 in
  let ck1 := ck mod 256 in
  [ (ck0 / 64) mod 4; (ck0 / 16) mod 4; (ck0 / 4) mod 4; ck0 mod 4;
    (ck1 / 64) mod 4 ].

(** The guest's byte-level checksum digits are the RFC's [coef]
    digits of [Cksm(Q)] (hence, by [Lmots.cksm_digits_rfc_eq], the
    base-4 expansion used in [Spec.Lmots]). *)
Theorem cksm_digits_guest_rfc (sum : nat) :
  cksm_digits_guest sum = Lmots.cksm_digits_rfc sum.
Proof.
  unfold cksm_digits_guest, Lmots.cksm_digits_rfc, lmots_cksm_digits, lmots_ls.
  set (v := (sum * 64) mod 2 ^ 16).
  replace ((sum * 2 ^ 6) mod 2 ^ 16) with v by reflexivity.
  cbn [seq map].
  replace (4 ^ (7 - 0)) with (256 * 64) by reflexivity.
  replace (4 ^ (7 - 1)) with (256 * 16) by reflexivity.
  replace (4 ^ (7 - 2)) with (256 * 4) by reflexivity.
  replace (4 ^ (7 - 3)) with 256 by reflexivity.
  replace (4 ^ (7 - 4)) with 64 by reflexivity.
  rewrite !Nat.Div0.div_div.
  f_equal. f_equal. f_equal. f_equal. f_equal.
  (* ((v mod 256) / 64) mod 4 = (v / 64) mod 4 *)
  replace 256 with (64 * 4) by reflexivity.
  rewrite Nat.Div0.mod_mul_r.
  rewrite Nat.mul_comm, Nat.div_add by discriminate.
  rewrite Nat.div_small by (apply Nat.mod_upper_bound; discriminate).
  rewrite Nat.add_0_l, Nat.Div0.mod_mod. reflexivity.
Qed.

(** Digits of [Q || Cksm(Q)], [Q = H(I || q || D_MESG || C || msg)]. *)
Definition lmots_digits (auth_pub_seed : Felt) (q : nat) (C msg : Felt) : list nat :=
  let m := Lms_coef_digits (Lms_mesg_hash auth_pub_seed q C msg) in
  m ++ cksm_digits_guest (Lmots.checksum m).

(** Refinement of the digit computation, given that the message
    digits are in range (128 two-bit digits ⇒ checksum ≤ 384 < 4^5). *)
Theorem lmots_digits_refines_spec (auth_pub_seed : Felt) (q : nat) (C msg : Felt) :
  length (Lms_coef_digits (Lms_mesg_hash auth_pub_seed q C msg)) = lmots_msg_digits ->
  Forall (fun d => d <= 3) (Lms_coef_digits (Lms_mesg_hash auth_pub_seed q C msg)) ->
  lmots_digits auth_pub_seed q C msg =
  Spec.Lms.lmots_digits Lms_mesg_hash Lms_coef_digits auth_pub_seed q C msg.
Proof.
  intros Hl Hr.
  unfold lmots_digits, Spec.Lms.lmots_digits, Lmots.lmots_digits_of.
  f_equal. rewrite cksm_digits_guest_rfc. apply Lmots.cksm_digits_rfc_eq.
  pose proof (Lmots.checksum_bound _ Hr). rewrite Hl in *.
  unfold lmots_msg_digits, lmots_cksm_digits in *. simpl. lia.
Qed.

(** [lmots_verifier_steps]. *)
Definition lmots_verifier_steps (digits : list nat) : nat :=
  fold_right (fun a acc => 3 - a + acc) 0 digits.

Theorem verifier_steps_refines_spec (digits : list nat) :
  lmots_verifier_steps digits = Lmots.verifier_steps digits.
Proof.
  induction digits as [| a ds IH]; [reflexivity |].
  cbn [lmots_verifier_steps fold_right map Lmots.list_sum] in *.
  unfold Lmots.verifier_steps in *. cbn [map Lmots.list_sum].
  fold (lmots_verifier_steps ds). rewrite IH. reflexivity.
Qed.
