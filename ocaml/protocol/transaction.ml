(* Transaction types for TzEL — canonical (multiasset, post pubkey_hash
   redesign).

   Public-output shapes match the Rust kernel EXACTLY (see
   core::{shield,transfer,unshield}_public_outputs and
   core::{shield,transfer,unshield}_sighash in core/src/lib.rs):
   - Shield:   [auth_domain, pubkey_hash, v_pub, fee, producer_fee,
                cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash,
                asset_new]
   - Transfer: [auth_domain, root, nf_0..nf_{N-1}, fee,
                cm_1, cm_2, cm_3, cm_4,
                memo_ct_hash_1, memo_ct_hash_2, memo_ct_hash_3, memo_ct_hash_4]
     where slot 1 = recipient, 2 = change_1, 3 = change_2, 4 = producer-fee.
   - Unshield: [auth_domain, root, nf_0..nf_{N-1}, v_pub, asset_pub, fee,
                recipient_id, cm_change, memo_ct_hash_change,
                cm_change_2, memo_ct_hash_change_2, cm_fee, memo_ct_hash_fee]

   Multiasset: the asset fields carry real L2 asset_ids. A shield's
   [asset_new] is the asset of the recipient note (ASSET_TEZ for a tez
   shield, derive_asset_id(ticketer) for an FA2 shield); the producer
   note is always tez, which the statement fixes, so it has no field. An
   unshield's [asset_pub] is the asset being released to L1.

   Each sighash is ONE Keccak hash of the kind's public outputs, in the
   order above (circuit/HASHES.md, Hash.sighash): amounts are 16-byte
   fields (u64 little-endian, then zeros), and the trailer holds the kind
   (1 transfer, 2 unshield, 3 shield) and the input count. *)

(* Canonical tez asset tag (matches Cairo ASSET_TEZ / Rust ASSET_TEZ). *)
let asset_tez : Felt.t = Felt.zero

type shield_public = {
  auth_domain : Felt.t;
  pubkey_hash : Felt.t;
  v_pub : int64;
  fee : int64;
  producer_fee : int64;
  cm_new : Felt.t;
  cm_producer : Felt.t;
  memo_ct_hash : Felt.t;
  producer_memo_ct_hash : Felt.t;
  asset_new : Felt.t;
}

type transfer_public = {
  auth_domain : Felt.t;
  root : Felt.t;
  nullifiers : Felt.t list;
  fee : int64;
  cm_1 : Felt.t;
  cm_2 : Felt.t;
  cm_3 : Felt.t;
  cm_4 : Felt.t;
  memo_ct_hash_1 : Felt.t;
  memo_ct_hash_2 : Felt.t;
  memo_ct_hash_3 : Felt.t;
  memo_ct_hash_4 : Felt.t;
}

type unshield_public = {
  auth_domain : Felt.t;
  root : Felt.t;
  nullifiers : Felt.t list;
  v_pub : int64;
  asset_pub : Felt.t;
  fee : int64;
  recipient_id : Felt.t;
  cm_change : Felt.t;
  memo_ct_hash_change : Felt.t;
  cm_change_2 : Felt.t;
  memo_ct_hash_change_2 : Felt.t;
  cm_fee : Felt.t;
  memo_ct_hash_fee : Felt.t;
}

(* Per-input spend witness *)
type spend_input = {
  note : Note.t;
  pos : int;
  nk_spend : Felt.t;
  auth_root : Felt.t;
  auth_pub_seed : Felt.t;
  ask_j : Felt.t;
  key_idx : int;
  commitment_path : Felt.t array;
}

(* Per-output witness *)
type output_desc = {
  d_j : Felt.t;
  auth_root : Felt.t;
  auth_pub_seed : Felt.t;
  nk_tag : Felt.t;
  v : int64;
  rseed : Felt.t;
  memo_ct_hash : Felt.t;
}

(* The deposit pool's pubkey_hash, H(auth_domain || auth_root || I ||
   blind) (core::deposit_pubkey_hash). *)
let deposit_pubkey_hash ~auth_domain ~auth_root ~auth_pub_seed ~blind =
  Hash.pubkey_hash ~auth_domain ~auth_root ~auth_pub_seed ~blind

let u64 = Hash.u64_field

(* The shield sighash bound by the LM-OTS signature (core::shield_sighash):
   kind 3, no inputs, fields [auth_domain, pubkey_hash, v_pub, fee,
   producer_fee, cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash,
   asset_new]. *)
let shield_sighash ~auth_domain ~pubkey_hash ~(v_pub : int64) ~(fee : int64)
    ~(producer_fee : int64) ~cm_new ~cm_producer ~memo_ct_hash
    ~producer_memo_ct_hash ~asset_new =
  Hash.sighash ~kind:Hash.kind_shield ~n_inputs:0
    [
      auth_domain; pubkey_hash; u64 v_pub; u64 fee; u64 producer_fee;
      cm_new; cm_producer; memo_ct_hash; producer_memo_ct_hash; asset_new;
    ]

let shield_public_sighash (pub : shield_public) =
  shield_sighash ~auth_domain:pub.auth_domain ~pubkey_hash:pub.pubkey_hash
    ~v_pub:pub.v_pub ~fee:pub.fee ~producer_fee:pub.producer_fee
    ~cm_new:pub.cm_new ~cm_producer:pub.cm_producer
    ~memo_ct_hash:pub.memo_ct_hash
    ~producer_memo_ct_hash:pub.producer_memo_ct_hash ~asset_new:pub.asset_new

(* The transfer sighash (core::transfer_sighash): kind 1, N inputs. *)
let transfer_sighash (pub : transfer_public) =
  Hash.sighash ~kind:Hash.kind_transfer
    ~n_inputs:(List.length pub.nullifiers)
    ([pub.auth_domain; pub.root]
     @ pub.nullifiers
     @ [
         u64 pub.fee;
         pub.cm_1; pub.cm_2; pub.cm_3; pub.cm_4;
         pub.memo_ct_hash_1; pub.memo_ct_hash_2;
         pub.memo_ct_hash_3; pub.memo_ct_hash_4;
       ])

(* The unshield sighash (core::unshield_sighash): kind 2, N inputs. *)
let unshield_sighash (pub : unshield_public) =
  Hash.sighash ~kind:Hash.kind_unshield
    ~n_inputs:(List.length pub.nullifiers)
    ([pub.auth_domain; pub.root]
     @ pub.nullifiers
     @ [
         u64 pub.v_pub;
         pub.asset_pub;
         u64 pub.fee;
         pub.recipient_id;
         pub.cm_change; pub.memo_ct_hash_change;
         pub.cm_change_2; pub.memo_ct_hash_change_2;
         pub.cm_fee; pub.memo_ct_hash_fee;
       ])

(* Build a shield transaction. The pubkey_hash names the deposit-balance
   pool the shield drains; the recipient and producer notes are picked at
   shield time and bound by the in-circuit LM-OTS signature (not modeled in
   this OCaml mirror — it trusts that the corresponding STARK has already
   validated). *)
let build_shield ?(asset_new = asset_tez) ~auth_domain ~pubkey_hash
    ~(recipient : Keys.address)
    ~(v_pub : int64) ~(fee : int64) ~(producer_fee : int64)
    ~(rseed : Felt.t) ~memo_ct_hash
    ~(producer : Keys.address) ~(producer_rseed : Felt.t) ~producer_memo_ct_hash () =
  (* The recipient note carries the shielded asset; the producer-fee note
     is always tez (the producer fee is pinned to ASSET_TEZ). *)
  let note = Note.create ~asset:asset_new recipient v_pub rseed in
  let producer_note = Note.create producer producer_fee producer_rseed in
  let pub = {
    auth_domain;
    pubkey_hash;
    v_pub; fee; producer_fee;
    cm_new = note.cm; cm_producer = producer_note.cm;
    memo_ct_hash; producer_memo_ct_hash;
    asset_new;
  } in
  (pub, note, producer_note)

(* Build output notes for transfer. [asset] defaults to ASSET_TEZ; a
   transfer of an FA2 note passes the note's asset so the output cm binds
   the same asset as the spent inputs. *)
let build_output ?(asset = asset_tez) ~(d_j : Felt.t) ~(auth_root : Felt.t)
    ~(auth_pub_seed : Felt.t) ~(nk_tag : Felt.t)
    ~(v : int64) ~(rseed : Felt.t) () =
  Note.create_from_parts ~asset ~d_j ~auth_root ~auth_pub_seed ~nk_tag ~v ~rseed ()

(* Build transfer public outputs and sighash.
   [out1] = recipient (slot 1), [out2] = change_1 (slot 2),
   [out3] = change_2 (slot 3), [out4] = producer-fee (slot 4).
   Every slot carries a real note with a real encrypted note: Rust's
   apply_transfer appends all four and binds memo_ct_hash(enc_3), so a
   single-asset transfer fills slot 3 with a zero-value tez change note
   (what the Rust wallet emits), never with (cm = 0, mh = 0). Each note
   binds its own asset via its commitment. *)
let build_transfer_public ~auth_domain ~root ~nullifiers ~(fee : int64)
    ~(out1 : Note.t) ~(out2 : Note.t) ~(out3 : Note.t) ~(out4 : Note.t)
    ~memo_ct_hash_1 ~memo_ct_hash_2 ~memo_ct_hash_3 ~memo_ct_hash_4 =
  let pub = {
    auth_domain; root; nullifiers; fee;
    cm_1 = out1.cm; cm_2 = out2.cm; cm_3 = out3.cm; cm_4 = out4.cm;
    memo_ct_hash_1; memo_ct_hash_2; memo_ct_hash_3; memo_ct_hash_4;
  } in
  let sighash = transfer_sighash pub in
  (pub, sighash)

(* Build unshield public outputs and sighash. [asset_pub] is the asset
   released to L1 (ASSET_TEZ for a tez exit, an FA2 asset_id otherwise);
   the change note carries that same asset, while the fee note is tez. *)
let build_unshield_public ?(asset_pub = asset_tez) ~auth_domain ~root ~nullifiers
    ~(v_pub : int64) ~(fee : int64) ~recipient_string
    ~change_note ~memo_ct_hash_change
    ~(fee_note : Note.t) ~memo_ct_hash_fee () =
  let recipient_id = Hash.account_id recipient_string in
  let (cm_change, memo_ct_hash_change) = match change_note with
    | Some (n : Note.t) -> (n.cm, memo_ct_hash_change)
    | None -> (Felt.zero, Felt.zero) in
  let pub = {
    auth_domain; root; nullifiers;
    v_pub; asset_pub; fee; recipient_id;
    cm_change; memo_ct_hash_change;
    cm_change_2 = Felt.zero; memo_ct_hash_change_2 = Felt.zero;
    cm_fee = fee_note.cm; memo_ct_hash_fee;
  } in
  let sighash = unshield_sighash pub in
  (pub, sighash)

(* Sign all inputs with LM-OTS (one-time key [key_idx] of each input's
   LMS auth tree). Each signature is C || y[0..133]. *)
let sign_inputs (inputs : spend_input list) sighash =
  List.map (fun inp -> (inp, Lms.auth_sign inp.ask_j inp.key_idx sighash)) inputs

(* Verify a single LM-OTS input signature against the input's LMS leaf *)
let verify_input_sig (inp : spend_input) (sig_vals : Felt.t array) sighash =
  let leaf = Keys.auth_leaf_hash inp.ask_j inp.key_idx in
  Lms.verify_against_leaf ~auth_pub_seed:inp.auth_pub_seed ~key_idx:inp.key_idx
    sig_vals sighash leaf
