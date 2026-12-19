(* Spend-authorization signatures: LMS / LM-OTS (RFC 8554, NIST SP 800-208)
   over TzEL's Keccak-256 hash layer (circuit/HASHES.md). Mirrors
   core/src/lms.rs (the [Tzel] scheme) and hashes/src/lib.rs byte for byte.

   The structure (chains, checksum, digit extraction, node numbering, the
   verification algorithm) follows RFC 8554 exactly; each hash's input
   layout is HASHES.md's: the fields, then I, then a 16-byte trailer of the
   role's integers and its tag (Hash.keccak_tagged):
     Q       = H(C || msg || I || T_LMOM(q))
     chain   = H(tmp || I || T_LMOC(q | i << 32 | j << 48))
     K       = H(y[0] || ... || y[p-1] || I || T_LMOP(q))
     leaf    = H(K || I || T_LMSL(2^h + q))
     interior = H(left || right || I || T_LMSI(r))

   Parameters:
   - LM-OTS: n = 32, w = 2: p = 133 chains of length 2^w - 1 = 3,
     checksum left shift ls = 6. Digits are extracted with RFC 8554 [coef]
     (most significant bits first).
   - LMS: m = 32, h = 15: 32,768 one-time keys per address.
   - Private elements use the RFC 8554 Appendix A derivation
     x_q[i] = H(I || u32be(q) || u16be(i) || 0xff || SEED) with H plain
     BLAKE2s-256 (full 256-bit output): it is the signer's alone, never
     verified. The identifier and the secret SEED are BLAKE2s too.

   TzEL conventions on top of RFC 8554:
   - The 16-byte LMS identifier I travels in the 32-byte [auth_pub_seed]
     field of a payment address as I || 0^16. Verifiers reject a field
     whose upper 16 bytes are not zero.
   - A signature is [auth_sig_felts] = 1 + p 32-byte values: the
     randomizer C followed by y[0..p].
   - The signer derives C from its secret SEED, the key index, the message
     and an attempt counter (BLAKE2s personalized "lmsCSP__"), keeping the
     first C for which the verifier's chain work sum_i (3 - a_i) equals
     [target_sum]. Verifiers reject any other signature.
   - The signed message is the 32-byte TzEL sighash. *)

let w = 2
let p = 133
let ls = 6
let chain_len = (1 lsl w) - 1
let auth_depth = 15
let auth_tree_size = 1 lsl auth_depth
let auth_sig_felts = 1 + p
let i_bytes = 16
let target_sum = 180

(* ── Encoding helpers ── *)

let u32be v =
  let b = Bytes.create 4 in
  Bytes.set_int32_be b 0 (Int32.of_int v);
  b

let u16be v =
  let b = Bytes.create 2 in
  Bytes.set_uint16_be b 0 (v land 0xFFFF);
  b

(* Plain BLAKE2s-256 over the concatenation of [parts]: the signer's own
   derivations (identifier, SEED, private elements). *)
let digest parts = Blake2s.hash (Bytes.concat Bytes.empty parts)

(* ── Identifier and secret seed ── *)

(* [I] from an [auth_pub_seed] field, without checking the padding. *)
let id_of_pub_seed auth_pub_seed = Bytes.sub auth_pub_seed 0 i_bytes

(* [I] from an [auth_pub_seed] field, rejecting non-zero padding. *)
let auth_lms_id auth_pub_seed =
  if Bytes.length auth_pub_seed <> 32 then
    Error "auth_pub_seed must be 32 bytes"
  else if
    not (Bytes.equal (Bytes.sub auth_pub_seed i_bytes (32 - i_bytes))
           (Bytes.make (32 - i_bytes) '\x00'))
  then
    Error "auth_pub_seed must be a 16-byte LMS identifier padded with zeros"
  else Ok (id_of_pub_seed auth_pub_seed)

let auth_lms_id_exn auth_pub_seed =
  match auth_lms_id auth_pub_seed with
  | Ok id -> id
  | Error e -> invalid_arg e

(* auth_pub_seed = I || 0^16, I = BLAKE2s(felt_tag("lms-I") || ask_j)[0..16) *)
let derive_auth_pub_seed ask_j =
  let d = digest [Hash.tag_lms_i; ask_j] in
  let out = Bytes.make 32 '\x00' in
  Bytes.blit d 0 out 0 i_bytes;
  out

(* Secret SEED = BLAKE2s(felt_tag("lms-seed") || ask_j) (32 bytes). *)
let derive_auth_secret_seed ask_j = digest [Hash.tag_lms_seed; ask_j]

(* ── RFC 8554 primitives ── *)

(* coef(S, i, w) from RFC 8554 §3.1.3, most significant bits first. *)
let coef s i =
  let digits_per_byte = 8 / w in
  let byte = Bytes.get_uint8 s (i * w / 8) in
  let shift = 8 - ((w * (i mod digits_per_byte)) + w) in
  (byte lsr shift) land ((1 lsl w) - 1)

(* Cksm(Q) from RFC 8554 §4.4. *)
let checksum q_digest =
  let sum = ref 0 in
  for i = 0 to (32 * 8 / w) - 1 do
    sum := !sum + (chain_len - coef q_digest i)
  done;
  (!sum lsl ls) land 0xFFFF

(* Digits a_0..a_{p-1} of Q || Cksm(Q). *)
let digits_of q_digest =
  let buf = Bytes.cat q_digest (u16be (checksum q_digest)) in
  Array.init p (fun i -> coef buf i)

(* Chain steps a verifier performs: sum_i (3 - a_i). *)
let verifier_chain_steps digits =
  Array.fold_left (fun acc a -> acc + (chain_len - a)) 0 digits

(* Q = H(C || message || I || T_LMOM(q)). The message is the 32-byte
   sighash. *)
let message_digest id q c msg =
  Hash.keccak_tagged [c; msg; id] Hash.tag_lmots_mesg (Int64.of_int q)

(* x_q[i] = BLAKE2s(I || u32be(q) || u16be(i) || 0xff || SEED) *)
let ots_private_element id seed q i =
  digest [id; u32be q; u16be i; Bytes.make 1 '\xff'; seed]

(* One chain step: H(tmp || I || T_LMOC(q | i << 32 | j << 48)). *)
let chain_step_id id q i j tmp =
  Hash.keccak_tagged [tmp; id] Hash.tag_lmots_chain
    (Int64.of_int (q lor (i lsl 32) lor (j lsl 48)))

(* One chain step, where I is the first 16 bytes of [auth_pub_seed]. *)
let chain_step (auth_pub_seed : Felt.t) (q : int) (i : int) (j : int)
    (tmp : Felt.t) : Felt.t =
  chain_step_id (id_of_pub_seed auth_pub_seed) q i j tmp

(* Iterate chain [i] from step [from] up to (not including) step [to_]. *)
let chain id q i x from to_ =
  let r = ref x in
  for j = from to to_ - 1 do
    r := chain_step_id id q i j !r
  done;
  !r

(* K = H(y[0] || ... || y[p-1] || I || T_LMOP(q)) *)
let ots_public_key_hash_from_ends id q ends =
  Hash.keccak_tagged (Array.to_list ends @ [id]) Hash.tag_lmots_pblc
    (Int64.of_int q)

let ots_public_key_hash id seed q =
  let ends =
    Array.init p (fun i ->
      chain id q i (ots_private_element id seed q i) 0 chain_len)
  in
  ots_public_key_hash_from_ends id q ends

(* y[0..p] for a given randomizer C. *)
let ots_sign_with_c id seed q c msg =
  let digits = digits_of (message_digest id q c msg) in
  Array.mapi (fun i a -> chain id q i (ots_private_element id seed q i) 0 a)
    digits

(* Candidate K from a signature (RFC 8554 Algorithm 4b). *)
let ots_recover_public_key_hash id q c y msg =
  if Array.length y <> p then
    Error
      (Printf.sprintf "bad LM-OTS signature length: got %d chains, expected %d"
         (Array.length y) p)
  else
    let digits = digits_of (message_digest id q c msg) in
    let ends = Array.mapi (fun i a -> chain id q i y.(i) a chain_len) digits in
    Ok (ots_public_key_hash_from_ends id q ends)

(* T[r] = H(K || I || T_LMSL(r)), r = 2^h + q *)
let leaf_hash id q k =
  Hash.keccak_tagged [k; id] Hash.tag_lms_leaf
    (Int64.of_int (auth_tree_size + q))

(* T[r] = H(left || right || I || T_LMSI(r)) *)
let interior_hash id r left right =
  Hash.keccak_tagged [left; right; id] Hash.tag_lms_intr (Int64.of_int r)

(* Node number of the parent of a level-[level] pair whose parent has index
   [parent_idx] within level [level + 1] (leaves are level 0). *)
let parent_node_number level parent_idx =
  (1 lsl (auth_depth - level - 1)) + parent_idx

(* ── TzEL instantiation ── *)

(* LM-OTS public key hash K for one-time key [q] of address key [ask_j]. *)
let auth_ots_public_key_hash ask_j q =
  ots_public_key_hash
    (id_of_pub_seed (derive_auth_pub_seed ask_j))
    (derive_auth_secret_seed ask_j) q

(* LMS leaf for public key hash [k] at index [q]. *)
let auth_leaf_from_ots_pk_hash auth_pub_seed q k =
  Result.map (fun id -> leaf_hash id q k) (auth_lms_id auth_pub_seed)

(* LMS leaf [q] of the address's auth tree. *)
let auth_leaf_hash ask_j q =
  let id = id_of_pub_seed (derive_auth_pub_seed ask_j) in
  leaf_hash id q (ots_public_key_hash id (derive_auth_secret_seed ask_j) q)

(* Interior node of the auth tree. [level] is the children's level (leaves
   are level 0), [parent_idx] the parent's index within level [level + 1]. *)
let auth_tree_node_hash auth_pub_seed level parent_idx left right =
  interior_hash (auth_lms_id_exn auth_pub_seed)
    (parent_node_number level parent_idx) left right

let signing_randomizer seed q msg attempt =
  Blake2s.hash
    ~personal:(Hash.personal_of_string "lmsCSP__")
    (Bytes.concat Bytes.empty [seed; u32be q; msg; u32be attempt])

let meets_target_sum id q c msg =
  verifier_chain_steps (digits_of (message_digest id q c msg)) = target_sum

(* Signs the 32-byte [msg] with one-time key [q]; returns C || y[0..p]. *)
let auth_sign ask_j q msg =
  if q < 0 || q >= auth_tree_size then invalid_arg "LMS key index out of range";
  let id = id_of_pub_seed (derive_auth_pub_seed ask_j) in
  let seed = derive_auth_secret_seed ask_j in
  let rec find attempt =
    let c = signing_randomizer seed q msg attempt in
    if meets_target_sum id q c msg then c else find (attempt + 1)
  in
  let c = find 0 in
  Array.append [| c |] (ots_sign_with_c id seed q c msg)

(* Recovers the LMS leaf a signature C || y on [msg] commits to. *)
let auth_recover_leaf auth_pub_seed q msg (sig_vals : Felt.t array) =
  if q < 0 || q >= auth_tree_size then Error "LMS key index out of range"
  else if Array.length sig_vals <> auth_sig_felts then
    Error
      (Printf.sprintf "bad auth signature length: got %d, expected %d"
         (Array.length sig_vals) auth_sig_felts)
  else if not (Array.for_all (fun f -> Bytes.length f = 32) sig_vals) then
    Error "bad auth signature element: expected 32 bytes"
  else
    match auth_lms_id auth_pub_seed with
    | Error _ as e -> e
    | Ok id ->
      let c = sig_vals.(0) in
      if not (meets_target_sum id q c msg) then
        Error "LM-OTS signature does not meet the TzEL target sum"
      else
        Result.map (fun k -> leaf_hash id q k)
          (ots_recover_public_key_hash id q c (Array.sub sig_vals 1 p) msg)

(* Checks a signature against a known leaf. *)
let verify_against_leaf ~auth_pub_seed ~key_idx sig_vals msg leaf =
  match auth_recover_leaf auth_pub_seed key_idx msg sig_vals with
  | Ok l -> Felt.equal l leaf
  | Error _ -> false

(* Auth-tree root reached from leaf [q] and its authentication path. *)
let auth_root_from_leaf auth_pub_seed q leaf (path : Felt.t array) =
  match auth_lms_id auth_pub_seed with
  | Error _ as e -> e
  | Ok id ->
    if q < 0 || q >= auth_tree_size then Error "LMS key index out of range"
    else if Array.length path <> auth_depth then
      Error
        (Printf.sprintf "bad LMS auth path length: got %d, expected %d"
           (Array.length path) auth_depth)
    else begin
      let node = ref (auth_tree_size + q) in
      let tmp = ref leaf in
      Array.iter (fun sibling ->
        tmp :=
          if !node land 1 = 1 then interior_hash id (!node / 2) sibling !tmp
          else interior_hash id (!node / 2) !tmp sibling;
        node := !node / 2) path;
      Ok !tmp
    end

(* Full LMS verification of [sig_vals] on [msg] under [auth_root]. *)
let auth_verify ~auth_root ~auth_pub_seed ~key_idx sig_vals path msg =
  match auth_recover_leaf auth_pub_seed key_idx msg sig_vals with
  | Error _ as e -> e
  | Ok leaf ->
    (match auth_root_from_leaf auth_pub_seed key_idx leaf path with
     | Error _ as e -> e
     | Ok root ->
       if Felt.equal root auth_root then Ok ()
       else Error "LMS authentication root mismatch")

(* ── Tree building ── *)

(* CI sets TZEL_TRAP_FULL_XMSS_REBUILDS so default tests fail loudly if
   they rebuild a full auth tree; TZEL_ALLOW_FULL_XMSS_REBUILD opts out.
   The variable names predate the move to LMS and are kept for CI. *)
let assert_full_auth_rebuild_allowed op height =
  if
    height = auth_depth
    && Option.is_some (Sys.getenv_opt "TZEL_TRAP_FULL_XMSS_REBUILDS")
    && Option.is_none (Sys.getenv_opt "TZEL_ALLOW_FULL_XMSS_REBUILD")
  then
    failwith
      (Printf.sprintf
         "unexpected full depth-%d LMS auth-tree rebuild via %s — default \
          tests must use fixed fixtures or small-depth helpers"
         auth_depth op)

let rec subtree_root_id id seed start height =
  if height = 0 then leaf_hash id start (ots_public_key_hash id seed start)
  else
    let split = 1 lsl (height - 1) in
    let left = subtree_root_id id seed start (height - 1) in
    let right = subtree_root_id id seed (start + split) (height - 1) in
    interior_hash id
      ((1 lsl (auth_depth - height)) + (start lsr height)) left right

(* Root of the auth subtree of height [height] whose leftmost leaf is
   [start]. *)
let subtree_root ask_j start height =
  if start = 0 then assert_full_auth_rebuild_allowed "subtree_root" height;
  subtree_root_id
    (id_of_pub_seed (derive_auth_pub_seed ask_j))
    (derive_auth_secret_seed ask_j) start height

(* Root of the subtree of height [height] at [start], plus the
   authentication path of [target] within it (None if [target] is outside
   the subtree). *)
let root_and_path_inner ask_j start height target =
  if start = 0 then
    assert_full_auth_rebuild_allowed "root_and_path_inner" height;
  let id = id_of_pub_seed (derive_auth_pub_seed ask_j) in
  let seed = derive_auth_secret_seed ask_j in
  let rec go start height =
    if height = 0 then
      let leaf = leaf_hash id start (ots_public_key_hash id seed start) in
      (leaf, if start = target then Some [] else None)
    else
      let split = 1 lsl (height - 1) in
      let mid = start + split in
      let (left, left_path) =
        if target >= start && target < mid then go start (height - 1)
        else (subtree_root_id id seed start (height - 1), None)
      in
      let (right, right_path) =
        if target >= mid && target < mid + split then go mid (height - 1)
        else (subtree_root_id id seed mid (height - 1), None)
      in
      let root =
        interior_hash id
          ((1 lsl (auth_depth - height)) + (start lsr height)) left right
      in
      let path =
        match left_path, right_path with
        | Some pth, _ -> Some (pth @ [right])
        | None, Some pth -> Some (pth @ [left])
        | None, None -> None
      in
      (root, path)
  in
  go start height

(* Full auth tree root (the address's auth_root). *)
let build_auth_tree ask_j =
  assert_full_auth_rebuild_allowed "build_auth_tree" auth_depth;
  subtree_root ask_j 0 auth_depth

(* Root and authentication path for leaf [index] (full rebuild). *)
let auth_root_and_path ask_j index =
  assert_full_auth_rebuild_allowed "auth_root_and_path" auth_depth;
  if index < 0 || index >= auth_tree_size then
    invalid_arg "target leaf must be within auth tree";
  let (root, path) = root_and_path_inner ask_j 0 auth_depth index in
  (root, Array.of_list (Option.get path))

let auth_tree_path ask_j index =
  assert_full_auth_rebuild_allowed "auth_tree_path" auth_depth;
  snd (auth_root_and_path ask_j index)
