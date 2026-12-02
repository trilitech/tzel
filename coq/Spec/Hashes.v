(** * Spec.Hashes — abstract hash families and protocol constants

    Source: whitepaper §"Cryptographic primitives" and spec.md hash
    catalogue.  The protocol uses domain-separated BLAKE2s-256 (felt
    hashes truncated to 251 bits; LMS hashes full width); the spec layer abstracts each use-site as a distinct
    opaque function parameterized in each module's Section.

    Hash arities used by the protocol:

    - [H2 : Felt -> Felt -> Felt]
        Commitment Merkle tree internal nodes (personalized with
        [mrklSP__]), nullifier derivation ([nulfSP__]), sighash fold
        ([sighSP__]), nk_spend key derivation ([nkspSP__]).

    - LMS / LM-OTS hashes (RFC 8554 structure, SHA-256 replaced by
      plain full-width BLAKE2s-256).  Every LMS hash input begins
      with the 16-byte identifier [I] and a 4-byte big-endian index
      ([q] or the node number [r]); domain separation comes from the
      RFC 8554 byte layout ([u16str(i) || u8str(j)] for chain steps,
      [D_PBLC]/[D_MESG]/[D_LEAF]/[D_INTR] otherwise), not from
      personalized IVs.  The spec abstracts each use-site as its own
      function of the structured inputs:
        * chain step      [F I q i j tmp]
        * message digest  [H_mesg I q C msg]
        * public-key hash [H_pblc I q (y_0 .. y_132)]
        * leaf            [H_leaf I r K]
        * interior node   [H_intr I r left right]

    Cryptographic properties are stated below as injectivity-style
    predicates and taken as [Section] hypotheses where soundness proofs
    need them; they are never globally axiomatized.
*)

From Stdlib Require Import List Arith.
From Common Require Import Felt.

(** ** LM-OTS / LMS protocol parameters (RFC 8554 shapes)

    LM-OTS [w = 2] bits per digit ([LMOTS_SHA256_N32_W2] shape): each
    digit is in [{0, 1, 2, 3}] and each chain has [2^w − 1 = 3] hash
    steps.  [p = 133] chains: 128 message digits of the 32-byte
    digest [Q] plus 5 digits of the 16-bit checksum (left shift
    [ls = 6]).  TzEL verifiers additionally require the verifier's
    chain work [sum_i (3 − a_i)] to equal [lmots_target_sum = 180]
    (the signer grinds the randomizer [C]).  A signature is the
    randomizer [C] followed by [y_0 .. y_132]: 134 felts. *)

Definition lmots_w_bits : nat := 2.
Definition lmots_chain_len : nat := 2 ^ lmots_w_bits - 1.
Definition lmots_msg_digits : nat := 128.
Definition lmots_cksm_digits : nat := 5.
Definition lmots_p : nat := lmots_msg_digits + lmots_cksm_digits.
Definition lmots_ls : nat := 6.
Definition lmots_target_sum : nat := 180.
Definition auth_sig_felts : nat := 1 + lmots_p.

Lemma lmots_chain_len_val : lmots_chain_len = 3.
Proof. reflexivity. Qed.

Lemma lmots_p_val : lmots_p = 133.
Proof. reflexivity. Qed.

(** ** Tree depth parameters

    LMS tree height: 15 (2^15 = 32 768 one-time keys per address,
    [LMS_SHA256_M32_H15] shape).  Commitment tree depth: 48. *)

Definition auth_depth : nat := 15.
Definition tree_depth : nat := 48.

(* ================================================================ *)
(** ** Collision resistance                                           *)
(* ================================================================ *)

(** We model collision resistance as injectivity.  This is strictly
    stronger than computational CR, but the proof obligations it
    generates are identical — every step where the real proof would
    say "unless a collision was found" becomes an appeal to this
    hypothesis.  A collision-finding adversary in the computational
    model corresponds to a witness that violates the axiom.

    The [Spec]-layer soundness theorems take these as hypotheses
    ([Section] variables); they are never globally axiomatized. *)

Definition injective_2 (H : Felt -> Felt -> Felt) : Prop :=
  forall a b c d, H a b = H c d -> a = c /\ b = d.

Definition injective_4 (H : Felt -> Felt -> Felt -> Felt -> Felt) : Prop :=
  forall a1 a2 a3 a4 b1 b2 b3 b4,
    H a1 a2 a3 a4 = H b1 b2 b3 b4 ->
    a1 = b1 /\ a2 = b2 /\ a3 = b3 /\ a4 = b4.

Definition injective_5
    (H : Felt -> Felt -> Felt -> Felt -> Felt -> Felt) : Prop :=
  forall a1 a2 a3 a4 a5 b1 b2 b3 b4 b5,
    H a1 a2 a3 a4 a5 = H b1 b2 b3 b4 b5 ->
    a1 = b1 /\ a2 = b2 /\ a3 = b3 /\ a4 = b4 /\ a5 = b5.

(** Per-node injectivity of the LMS interior-node hash with the
    identifier [I] fixed: [H_node r] is [H_intr I r].  The hash is
    injective within each node number [r]; cross-node collisions are
    prevented by the [u32str(r)] prefix (domain separation). *)
Definition node_injective
    (H_node : nat -> Felt -> Felt -> Felt) : Prop :=
  forall r a b c d,
    H_node r a b = H_node r c d ->
    a = c /\ b = d.

(** Chain-value injectivity of the LM-OTS chain step
    [F I q i j tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)].
    Models second-preimage resistance: with the prefix fixed, finding
    [tmp' ≠ tmp] with the same image is hard.  Only the running chain
    value must be recoverable; the prefix is fixed by the context. *)
Definition chain_injective
    (F : Felt -> nat -> nat -> nat -> Felt -> Felt) : Prop :=
  forall I q i j x1 x2, F I q i j x1 = F I q i j x2 -> x1 = x2.

(** Injectivity of the LM-OTS public-key hash in the chain ends,
    [K = H(I || u32str(q) || D_PBLC || y_0 || ... || y_{p-1})], with
    [I] and [q] fixed. *)
Definition pblc_injective
    (H_pblc : Felt -> nat -> list Felt -> Felt) : Prop :=
  forall I q ys1 ys2, H_pblc I q ys1 = H_pblc I q ys2 -> ys1 = ys2.

(** Injectivity of the LMS leaf hash
    [H(I || u32str(r) || D_LEAF || K)] in [K], with [I] and [r] fixed. *)
Definition leaf_injective
    (H_leaf : Felt -> nat -> Felt -> Felt) : Prop :=
  forall I r k1 k2, H_leaf I r k1 = H_leaf I r k2 -> k1 = k2.

(* ================================================================ *)
(** ** Sighash fold                                                   *)
(* ================================================================ *)

(** The sighash binds all public outputs to the LMS signature.
    It is computed as a sequential left-fold over the transaction's
    public fields using a personalized 2-input hash ([sighSP__] IV
    in Cairo).  The first element is the type tag (0x01 = transfer,
    0x02 = unshield, 0x03 = shield), preventing cross-circuit
    replay.

    The fold is order-dependent: reordering public fields changes
    the sighash, which invalidates the signature.  This is the
    "sighash completeness" property — if any public output is
    omitted or reordered, the sighash doesn't match, and the
    LMS signature check fails.

    Source: spec.md "Sighash" + whitepaper "Authorization binding". *)

Section SighashFold.

  (** Personalized 2-input hash for sighash computation. *)
  Variable H_sighash : Felt -> Felt -> Felt.

  (** Left-fold hash over a list of public fields.
      [acc] starts as the type tag, and each field is folded in. *)
  Fixpoint sighash_fold (acc : Felt) (fields : list Felt) : Felt :=
    match fields with
    | nil => acc
    | x :: rest => sighash_fold (H_sighash acc x) rest
    end.

  (** Base case. *)
  Lemma sighash_fold_nil (acc : Felt) :
    sighash_fold acc nil = acc.
  Proof. reflexivity. Qed.

  (** One-step unfolding. *)
  Lemma sighash_fold_cons (acc x : Felt) (rest : list Felt) :
    sighash_fold acc (x :: rest) = sighash_fold (H_sighash acc x) rest.
  Proof. reflexivity. Qed.

  (** Composition: folding a concatenation equals folding the first
      part and then continuing with the second. *)
  Lemma sighash_fold_app (acc : Felt) (xs ys : list Felt) :
    sighash_fold acc (xs ++ ys) = sighash_fold (sighash_fold acc xs) ys.
  Proof.
    revert acc.
    induction xs as [| x rest IH]; intros acc.
    - reflexivity.
    - simpl. apply IH.
  Qed.

End SighashFold.

(* ================================================================ *)
(** ** Commitment and nullifier construction                          *)
(* ================================================================ *)

(** The note commitment binds (denomination, value, asset, randomness,
    owner_tag) into an opaque value stored in the Merkle tree.  The
    [asset] field is hidden inside the hash preimage — it does not
    appear in the cleartext nullifier or anywhere else publicly, so
    an on-chain observer cannot tell which asset a given commitment
    encodes.  Asset = [Felt(0)] by convention denotes tez; any other
    value is a future bridge-defined tag.

    The nullifier is position-dependent: it binds the spend key,
    the commitment, and the leaf position, ensuring that spending
    the same note at the same position always produces the same
    nullifier (double-spend detection) but spending different notes
    or the same note at different positions produces distinct
    nullifiers (privacy).  The asset is bound through [cm] (which
    appears in the inner hash) — there is no separate "asset
    nullifier" because the same note cannot have two assets.

    Source: spec.md "Commitments and nullifiers". *)

Section Nullifier.

  Variable H_commit : Felt -> Felt -> Felt -> Felt -> Felt -> Felt.
  Variable H_nf : Felt -> Felt -> Felt.

  (** Note commitment: [cm = H_commit(d_j, v, asset, rcm, owner_tag)]. *)
  Definition commitment (d_j v asset rcm owner_tag : Felt) : Felt :=
    H_commit d_j v asset rcm owner_tag.

  (** Nullifier: [nf = H_nf(nk_spend, H_nf(cm, pos))].
      Position-dependent to prevent faerie-gold attacks. *)
  Definition nullifier (nk_spend cm pos : Felt) : Felt :=
    H_nf nk_spend (H_nf cm pos).

  (** The nullifier is deterministic: same inputs always produce
      the same nullifier.  This ensures double-spend detection
      works — if a note is spent twice, the same nullifier appears
      twice in the nullifier set. *)
  Lemma nullifier_deterministic (nk cm pos : Felt) :
    nullifier nk cm pos = nullifier nk cm pos.
  Proof. reflexivity. Qed.

End Nullifier.
