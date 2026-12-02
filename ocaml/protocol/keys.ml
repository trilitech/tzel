(* Key hierarchy for TzEL v2.
   Spend authorization uses an LMS tree of height 15 with LM-OTS (w = 2)
   one-time keys (RFC 8554 with BLAKE2s-256, see Lms). *)

let auth_depth = Lms.auth_depth
let auth_tree_size = Lms.auth_tree_size

type account_keys = {
  nk : Felt.t;
  ask_base : Felt.t;
  dsk : Felt.t;
  incoming_seed : Felt.t;
  outgoing_seed : Felt.t;
  view_root : Felt.t;
  detect_root : Felt.t;
}

type address = {
  index : int;
  d_j : Felt.t;
  auth_root : Felt.t;
  auth_pub_seed : Felt.t;
  nk_tag : Felt.t;
  nk_spend : Felt.t;
  ask_j : Felt.t;
  ek_v : Kem.encapsulation_key;
  dk_v : Kem.decapsulation_key;
  ek_d : Kem.encapsulation_key;
  dk_d : Kem.decapsulation_key;
}

type payment_address = {
  pa_d_j : Felt.t;
  pa_auth_root : Felt.t;
  pa_auth_pub_seed : Felt.t;
  pa_nk_tag : Felt.t;
  pa_ek_v : Kem.encapsulation_key;
  pa_ek_d : Kem.encapsulation_key;
}

let derive master_sk =
  let spend_seed = Hash.hash2 Hash.tag_spend master_sk in
  let incoming_seed = Hash.hash2 Hash.tag_incoming master_sk in
  let outgoing_seed = Hash.hash2 Hash.tag_outgoing master_sk in
  let nk = Hash.hash2 Hash.tag_nk spend_seed in
  let ask_base = Hash.hash2 Hash.tag_ask spend_seed in
  let dsk = Hash.hash2 Hash.tag_dsk incoming_seed in
  let view_root = Hash.hash2 Hash.tag_view incoming_seed in
  let detect_root = Hash.hash2 Hash.tag_detect view_root in
  { nk; ask_base; dsk; incoming_seed; outgoing_seed; view_root; detect_root }

let derive_diversifier keys j =
  Hash.hash2 keys.dsk (Felt.of_int j)

let derive_ask keys j =
  Hash.hash2 keys.ask_base (Felt.of_int j)

let derive_nk_spend keys d_j =
  Hash.hash_nk_spend keys.nk d_j

let derive_nk_tag nk_spend =
  Hash.hash_nk_tag nk_spend

(* LMS identifier field I || 0^16 (see Lms). *)
let derive_auth_pub_seed = Lms.derive_auth_pub_seed

let auth_leaf_hash = Lms.auth_leaf_hash
let build_auth_tree = Lms.build_auth_tree
let auth_tree_path = Lms.auth_tree_path
let auth_root_and_path = Lms.auth_root_and_path

let derive_address keys j =
  Lms.assert_full_auth_rebuild_allowed "derive_address" auth_depth;
  let d_j = derive_diversifier keys j in
  let ask_j = derive_ask keys j in
  let auth_pub_seed = derive_auth_pub_seed ask_j in
  let nk_spend = derive_nk_spend keys d_j in
  let nk_tag = derive_nk_tag nk_spend in
  let auth_root = build_auth_tree ask_j in
  let (ek_v, dk_v) = Kem.derive_view_keypair keys.view_root j in
  let (ek_d, dk_d) = Kem.derive_detect_keypair keys.detect_root j in
  { index = j; d_j; auth_root; auth_pub_seed; nk_tag; nk_spend; ask_j;
    ek_v; dk_v; ek_d; dk_d }

let to_payment_address addr =
  { pa_d_j = addr.d_j;
    pa_auth_root = addr.auth_root;
    pa_auth_pub_seed = addr.auth_pub_seed;
    pa_nk_tag = addr.nk_tag;
    pa_ek_v = addr.ek_v;
    pa_ek_d = addr.ek_d }

let owner_tag addr =
  Hash.hash_owner addr.auth_root addr.auth_pub_seed addr.nk_tag
