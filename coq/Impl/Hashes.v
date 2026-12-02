(** * Impl.Hashes

    Implementation-side hash declarations for the LMS / LM-OTS
    spend-authorization verifier in
    [third_party/leanvm/programs/tzel/guest/src/lib.rs].  All of them
    are plain (unkeyed, unpersonalized) full-width BLAKE2s-256 over the
    RFC 8554 byte layouts; [I] is the first 16 bytes of the
    [auth_pub_seed] felt (passed here as the whole felt).

    - [Lms_chain_hash I q i j tmp]
        [H(I || u32str(q) || u16str(i) || u8str(j) || tmp)]
        (guest: [LmotsChainTemplate::chain], one iteration).
        Realized at extraction by [Tzel.Lms.chain_step].
    - [Lms_mesg_hash I q C msg]
        [H(I || u32str(q) || D_MESG || C || msg)] (guest: in [lmots_digits]).
    - [Lms_pblc_hash I q zs]
        [H(I || u32str(q) || D_PBLC || z_0 || .. || z_132)]
        (guest: [lmots_public_key_hash]).
    - [Lms_leaf_hash I r K]   [H(I || u32str(r) || D_LEAF || K)] ([lms_leaf]).
    - [Lms_intr_hash I r l r'] [H(I || u32str(r) || D_INTR || l || r')] ([lms_interior]).
    - [Lms_coef_digits Q]     the 128 MSB-first 2-bit digits of [Q]
                              (guest: the [byte_of] loop in [lmots_digits]).
    - [Lms_id_canonical s]    upper 16 bytes of [s] are zero ([lms_id]).

    The [Spec] layer's hash parameters are abstract Section variables;
    these concrete parameters instantiate them.
*)

From Stdlib Require Import List.
From Common Require Import Felt.

Parameter Lms_chain_hash : Felt -> nat -> nat -> nat -> Felt -> Felt.
Parameter Lms_mesg_hash : Felt -> nat -> Felt -> Felt -> Felt.
Parameter Lms_pblc_hash : Felt -> nat -> list Felt -> Felt.
Parameter Lms_leaf_hash : Felt -> nat -> Felt -> Felt.
Parameter Lms_intr_hash : Felt -> nat -> Felt -> Felt -> Felt.
Parameter Lms_coef_digits : Felt -> list nat.
Parameter Lms_id_canonical : Felt -> bool.
