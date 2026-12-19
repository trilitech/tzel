(* Generate test vectors from the OCaml implementation.
   Run: dune exec test/gen_vectors.exe > ../specs/ocaml_vectors/protocol_v1_ocaml.json

   The Rust side can consume this to verify compatibility in the other direction.

   DESIGN NOTE on determinism:
   Everything here uses fixed inputs with no randomness. For operations that
   are normally randomized (KEM encaps, AEAD), we use deterministic
   variants (encaps_derand, fixed key). This lets both implementations
   produce byte-identical outputs for cross-validation.

   Things we CANNOT cross-check with static vectors:
   - STARK proofs (different runs produce different proofs; verify-only)
   - Randomized KEM encaps (by design; only the derand variant is testable)
   The proofs are checked via verify_proof, not vector comparison.
*)

let hex b =
  let buf = Buffer.create (Bytes.length b * 2) in
  Bytes.iter (fun c -> Buffer.add_string buf (Printf.sprintf "%02x" (Char.code c))) b;
  Buffer.contents buf

let jstr s = `String s
let jhex b = `String (hex b)
let jint n = `Int n

let master_sk = Tzel.Felt.of_u64 12345

(* ── BLAKE2s ── *)

let gen_blake2s () =
  let cases = [
    ("", "");
    ("abc", "");
    ("test", "mrklSP__");
    ("test", "nulfSP__");
    ("test", "cmmtSP__");
    ("test", "nkspSP__");
    ("test", "nktgSP__");
    ("test", "ownrSP__");
    ("test", "lmsCSP__");
    ("test", "sighSP__");
    ("test", "memoSP__");
    (* Multi-block input: crosses the 64-byte block boundary *)
    (String.make 200 'x', "");
    (String.make 200 'x', "mrklSP__");
  ] in
  `List (List.map (fun (input, personal) ->
    let input_bytes = Bytes.of_string input in
    let personal_bytes = if personal = "" then Bytes.empty
      else Bytes.of_string personal in
    let output = Tzel.Blake2s.hash ~personal:personal_bytes input_bytes in
    `Assoc [
      "input", jhex input_bytes;
      "personal", jstr personal;
      "output", jhex output;
    ]
  ) cases)

(* ── Key hierarchy ── *)

let gen_key_hierarchy () =
  let keys = Tzel.Keys.derive master_sk in
  `Assoc [
    "master_sk", jhex master_sk;
    "nk", jhex keys.nk;
    "ask_base", jhex keys.ask_base;
    "dsk", jhex keys.dsk;
    "incoming_seed", jhex keys.incoming_seed;
    "outgoing_seed", jhex keys.outgoing_seed;
    "view_root", jhex keys.view_root;
    "detect_root", jhex keys.detect_root;
  ]

(* ── Per-address keys (including auth_root and owner_tag) ── *)

let gen_addresses () =
  let keys = Tzel.Keys.derive master_sk in
  `List (List.map (fun j ->
    let addr = Tzel.Keys.derive_address keys j in
    let ot = Tzel.Keys.owner_tag addr in
    `Assoc [
      "j", jint j;
      "d_j", jhex addr.d_j;
      "nk_spend", jhex addr.nk_spend;
      "nk_tag", jhex addr.nk_tag;
      "auth_root", jhex addr.auth_root;
      "auth_pub_seed", jhex addr.auth_pub_seed;
      "owner_tag", jhex ot;
    ]
  ) [0; 1; 2])

(* ── KEM seed derivation ── *)

let gen_kem_seeds () =
  let keys = Tzel.Keys.derive master_sk in
  `List (List.concat_map (fun j -> [
    `Assoc [
      "kind", jstr "view";
      "root", jhex keys.view_root;
      "j", jint j;
      "seed", jhex (Tzel.Kem.derive_view_seed keys.view_root j);
    ];
    `Assoc [
      "kind", jstr "detect";
      "root", jhex keys.detect_root;
      "j", jint j;
      "seed", jhex (Tzel.Kem.derive_detect_seed keys.detect_root j);
    ];
  ]) [0; 1])

(* ── KEM deterministic keygen ──
   FrodoKEM-976-SHAKE key generation is deterministic in its 88-byte
   randomness: both implementations MUST produce byte-identical
   encapsulation keys from the same seed. *)

let gen_kem_keygen () =
  let keys = Tzel.Keys.derive master_sk in
  `List (List.map (fun j ->
    let view_seed = Tzel.Kem.derive_view_seed keys.view_root j in
    let (ek_v, _dk_v) = Tzel.Kem.keygen_det view_seed in
    let detect_seed = Tzel.Kem.derive_detect_seed keys.detect_root j in
    let (ek_d, _dk_d) = Tzel.Kem.keygen_det detect_seed in
    `Assoc [
      "j", jint j;
      "view_seed", jhex view_seed;
      "ek_v", jhex ek_v;
      "detect_seed", jhex detect_seed;
      "ek_d", jhex ek_d;
    ]
  ) [0; 1])

(* ── KEM deterministic encaps ──
   encaps_derand(ek, coins) is deterministic: same ek + same 32-byte
   ephemeral (expanded to mu || salt) must produce identical (ss, ct). This tests the KEM itself, not just
   seed derivation. *)

let gen_kem_encaps_derand () =
  let keys = Tzel.Keys.derive master_sk in
  let view_seed = Tzel.Kem.derive_view_seed keys.view_root 0 in
  let (ek, dk) = Tzel.Kem.keygen_det view_seed in
  let coins_list = [
    Bytes.make 32 '\x00';
    Bytes.make 32 '\xFF';
    Tzel.Blake2s.hash_string "encaps-coins";
  ] in
  `List (List.mapi (fun i coins ->
    let (ss, ct) = Tzel.Kem.encaps_derand ek coins in
    (* Also verify decaps produces the same ss *)
    let ss_dec = Result.get_ok (Tzel.Kem.decaps dk ct) in
    assert (Bytes.equal ss ss_dec);
    `Assoc [
      "ek", jhex ek;
      "coins", jhex coins;
      "ss", jhex ss;
      "ct", jhex ct;
      "case", jint i;
    ]
  ) coins_list)

(* ── ChaCha20-Poly1305 ──
   Deterministic given (key, plaintext) because the nonce is derived as
   H_mnon(key || plaintext)[0..12). We test with known key bytes derived
   from BLAKE2s so both impls can reproduce. *)

let gen_chacha20 () =
  let cases = [
    (* key derived from "key-0", plaintext = v:1000 || rseed:of_u64(42) || memo:zeros *)
    ("key-0", 1000L, Tzel.Felt.of_u64 42, Tzel.Detection.no_memo ());
    (* key derived from "key-1", zero value *)
    ("key-1", 0L, Tzel.Felt.zero, Tzel.Detection.text_memo "hello");
  ] in
  `List (List.mapi (fun i (key_tag, v, rseed, memo) ->
    let ss_v = Tzel.Blake2s.hash_string key_tag in
    let (nonce, encrypted_data) = Tzel.Detection.encrypt_memo ~ss_v ~v ~rseed ~memo in
    `Assoc [
      "case", jint i;
      "ss_v", jhex ss_v;
      "v", jstr (Int64.to_string v);
      "rseed", jhex rseed;
      "memo", jhex memo;
      "nonce", jhex nonce;
      "encrypted_data", jhex encrypted_data;
    ]
  ) cases)

(* ── Detection tag ──
   compute_tag is deterministic: H(ss_d) then extract 2 bytes. *)

let gen_detection_tags () =
  let shared_secrets = List.map Tzel.Blake2s.hash_string
    ["ss-0"; "ss-1"; "ss-2"; "all-zeros"] in
  `List (List.mapi (fun i ss ->
    let tag = Tzel.Detection.compute_tag ss in
    `Assoc [
      "case", jint i;
      "ss_d", jhex ss;
      "tag", jint tag;
    ]
  ) shared_secrets)

(* ── Memo hash (memo_ct_hash) ──
   H_memo(ct_d || tag_le || ct_v || nonce || encrypted_data || outgoing_ct) is deterministic. *)

let gen_memo_ct_hash () =
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.init Tzel.Encoding.kem_ct_size (fun i -> Char.chr (i mod 256));
    tag = 42;
    ct_v = Bytes.init Tzel.Encoding.kem_ct_size (fun i -> Char.chr ((i + 100) mod 256));
    nonce = Bytes.make 12 '\xCC';
    encrypted_data = Bytes.init 1080 (fun i -> Char.chr ((i + 200) mod 256));
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\xDD';
  } in
  let mch = Tzel.Encoding.compute_memo_ct_hash enc in
  `Assoc [
    "ct_d", jhex enc.ct_d;
    "tag", jint enc.tag;
    "ct_v", jhex enc.ct_v;
    "nonce", jhex enc.nonce;
    "encrypted_data", jhex enc.encrypted_data;
    "outgoing_ct", jhex enc.outgoing_ct;
    "memo_ct_hash", jhex mch;
  ]

(* ── Cross-implementation encrypt/decrypt ──
   Use derand encaps so the Rust side can reproduce the exact same
   (ss, ct) pair, then encrypt the memo, and both sides must produce
   identical ciphertext. The Rust side should also decrypt and recover
   the same plaintext. *)

let gen_cross_impl_encrypt () =
  let keys = Tzel.Keys.derive master_sk in
  let view_seed = Tzel.Kem.derive_view_seed keys.view_root 0 in
  let detect_seed = Tzel.Kem.derive_detect_seed keys.detect_root 0 in
  let (ek_v, _dk_v) = Tzel.Kem.keygen_det view_seed in
  let (ek_d, _dk_d) = Tzel.Kem.keygen_det detect_seed in
  let coins_v = Tzel.Blake2s.hash_string "view-encaps-coins" in
  let coins_d = Tzel.Blake2s.hash_string "detect-encaps-coins" in
  let (ss_v, ct_v) = Tzel.Kem.encaps_derand ek_v coins_v in
  let (ss_d, ct_d) = Tzel.Kem.encaps_derand ek_d coins_d in
  let v = 42000L in
  let rseed = Tzel.Felt.of_u64 777 in
  let memo = Tzel.Detection.text_memo "cross-impl test" in
  let (nonce, encrypted_data) = Tzel.Detection.encrypt_memo ~ss_v ~v ~rseed ~memo in
  let tag = Tzel.Detection.compute_tag ss_d in
  let outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\xEE' in
  let enc : Tzel.Encoding.encrypted_note = { ct_d; tag; ct_v; nonce; encrypted_data; outgoing_ct } in
  let mch = Tzel.Encoding.compute_memo_ct_hash enc in
  `Assoc [
    "master_sk", jhex master_sk;
    "view_seed", jhex view_seed;
    "detect_seed", jhex detect_seed;
    "ek_v", jhex ek_v;
    "ek_d", jhex ek_d;
    "coins_v", jhex coins_v;
    "coins_d", jhex coins_d;
    "ss_v", jhex ss_v;
    "ss_d", jhex ss_d;
    "ct_v", jhex ct_v;
    "ct_d", jhex ct_d;
    "v", jstr (Int64.to_string v);
    "rseed", jhex rseed;
    "memo", jhex memo;
    "nonce", jhex nonce;
    "encrypted_data", jhex encrypted_data;
    "outgoing_ct", jhex outgoing_ct;
    "tag", jint tag;
    "memo_ct_hash", jhex mch;
  ]

(* ── LMS / LM-OTS ── *)

let gen_lms () =
  let sighash = Tzel.Hash.hash_tag "test-sighash" in
  let left = Tzel.Hash.hash_tag "lms-left" in
  let right = Tzel.Hash.hash_tag "lms-right" in
  `List (List.map (fun (ask_value, key_idx) ->
    let ask_j = Tzel.Felt.of_u64 ask_value in
    let auth_pub_seed = Tzel.Lms.derive_auth_pub_seed ask_j in
    let ots_pk_hash = Tzel.Lms.auth_ots_public_key_hash ask_j key_idx in
    let signature = Tzel.Lms.auth_sign ask_j key_idx sighash in
    let level = 3 in
    let parent_idx = key_idx lsr 4 in
    `Assoc [
      "ask_j", jhex ask_j;
      "key_idx", jint key_idx;
      "secret_seed", jhex (Tzel.Lms.derive_auth_secret_seed ask_j);
      "auth_pub_seed", jhex auth_pub_seed;
      "ots_pk_hash", jhex ots_pk_hash;
      "leaf", jhex (Tzel.Lms.auth_leaf_hash ask_j key_idx);
      "sighash", jhex sighash;
      "signature", `List (Array.to_list (Array.map jhex signature));
      "interior", `Assoc [
        "level", jint level;
        "parent_idx", jint parent_idx;
        "left", jhex left;
        "right", jhex right;
        "node", jhex (Tzel.Lms.auth_tree_node_hash auth_pub_seed level parent_idx left right);
      ];
    ]
  ) [(42, 0); (100, 5); (999, Tzel.Lms.auth_tree_size - 1)])

(* ── Merkle ── *)

let gen_merkle () =
  let cases = [
    (3, [1;2;3;4]);
    (4, [10;20;30]);
    (3, [1]);
    (4, [1;2;3;4;5;6;7;8;9;10;11;12;13;14;15;16]);
    (* Empty tree *)
    (3, []);
  ] in
  `List (List.map (fun (depth, vals) ->
    let leaves = List.map Tzel.Felt.of_u64 vals in
    let root = Tzel.Merkle.root_of_leaves ~depth leaves in
    `Assoc [
      "depth", jint depth;
      "leaves", `List (List.map jhex leaves);
      "root", jhex root;
    ]
  ) cases)

(* ── Notes ── *)

let gen_notes () =
  let keys = Tzel.Keys.derive master_sk in
  let addr = Tzel.Keys.derive_address keys 0 in
  let cases = [
    (1000L, Tzel.Felt.of_u64 777, 0);
    (0L, Tzel.Felt.of_u64 1, 5);
    (999999L, Tzel.Felt.of_u64 42, 100);
  ] in
  `List (List.map (fun (v, rseed, pos) ->
    let note = Tzel.Note.create addr v rseed in
    let nf = Tzel.Note.nullifier addr.nk_spend note.cm pos in
    `Assoc [
      "d_j", jhex addr.d_j;
      "v", jstr (Int64.to_string v);
      "rseed", jhex rseed;
      "auth_root", jhex addr.auth_root;
      "auth_pub_seed", jhex addr.auth_pub_seed;
      "nk_tag", jhex addr.nk_tag;
      "rcm", jhex note.rcm;
      "owner_tag", jhex note.owner_tag;
      "cm", jhex note.cm;
      "nk_spend", jhex addr.nk_spend;
      "pos", jint pos;
      "nf", jhex nf;
    ]
  ) cases)

(* ── Sighash ── *)

(* One hash of the public outputs per kind (circuit/HASHES.md); the same
   cases as services/tzel/src/protocol_vectors.rs. *)
let gen_sighash () =
  let h = Tzel.Hash.hash_tag in
  let domain = h "domain" and root = h "root" and nf0 = h "nf0" in
  let cm1 = h "cm1" and cm2 = h "cm2" and bob = h "bob" in
  let pkh = h "pubkey_hash" in
  let z = Tzel.Felt.zero in
  let transfer : Tzel.Transaction.transfer_public = {
    auth_domain = domain; root; nullifiers = [nf0]; fee = 100_000L;
    cm_1 = cm1; cm_2 = cm2; cm_3 = z; cm_4 = z;
    memo_ct_hash_1 = z; memo_ct_hash_2 = z; memo_ct_hash_3 = z; memo_ct_hash_4 = z;
  } in
  let unshield : Tzel.Transaction.unshield_public = {
    auth_domain = domain; root; nullifiers = [nf0]; v_pub = 5000L;
    asset_pub = Tzel.Asset_registry.asset_tez; fee = 100_000L; recipient_id = bob;
    cm_change = cm1; memo_ct_hash_change = z;
    cm_change_2 = z; memo_ct_hash_change_2 = z;
    cm_fee = cm2; memo_ct_hash_fee = z;
  } in
  `List [
    `Assoc [
      "kind", jstr "transfer";
      "auth_domain", jhex domain;
      "root", jhex root;
      "nullifiers", `List [jhex nf0];
      "fee", jint 100_000;
      "cms", `List [jhex cm1; jhex cm2; jhex z; jhex z];
      "memo_ct_hashes", `List [jhex z; jhex z; jhex z; jhex z];
      "result", jhex (Tzel.Transaction.transfer_sighash transfer);
    ];
    `Assoc [
      "kind", jstr "unshield";
      "auth_domain", jhex domain;
      "root", jhex root;
      "nullifiers", `List [jhex nf0];
      "v_pub", jint 5000;
      "asset_pub", jhex unshield.asset_pub;
      "fee", jint 100_000;
      "recipient", jhex bob;
      "cm_change", jhex cm1;
      "memo_ct_hash_change", jhex z;
      "cm_change_2", jhex z;
      "memo_ct_hash_change_2", jhex z;
      "cm_fee", jhex cm2;
      "memo_ct_hash_fee", jhex z;
      "result", jhex (Tzel.Transaction.unshield_sighash unshield);
    ];
    `Assoc [
      "kind", jstr "shield";
      "auth_domain", jhex domain;
      "pubkey_hash", jhex pkh;
      "v_note", jint 7000;
      "fee", jint 100_000;
      "producer_fee", jint 1;
      "cm_note", jhex cm1;
      "cm_producer", jhex cm2;
      "memo_ct_hash_note", jhex z;
      "memo_ct_hash_producer", jhex z;
      "asset_new", jhex Tzel.Asset_registry.asset_tez;
      "result", jhex (Tzel.Transaction.shield_sighash ~auth_domain:domain
                        ~pubkey_hash:pkh ~v_pub:7000L ~fee:100_000L
                        ~producer_fee:1L ~cm_new:cm1 ~cm_producer:cm2
                        ~memo_ct_hash:z ~producer_memo_ct_hash:z
                        ~asset_new:Tzel.Asset_registry.asset_tez);
    ];
  ]

(* ── Account IDs ── *)

let gen_account_ids () =
  `List (List.map (fun s ->
    `Assoc [
      "string", jstr s;
      "id", jhex (Tzel.Hash.account_id s);
    ]
  ) ["alice"; "bob"; ""; "a]very+long/identifier\x00with\nnulls"])

(* ── Canonical wire encoding ──
   Byte-exact serialization of PaymentAddress and EncryptedNote. *)

let gen_wire_encoding () =
  let keys = Tzel.Keys.derive master_sk in
  let addr = Tzel.Keys.derive_address keys 0 in
  let pa_wire : Tzel.Encoding.payment_address_wire = {
    d_j = addr.d_j; auth_root = addr.auth_root; auth_pub_seed = addr.auth_pub_seed; nk_tag = addr.nk_tag;
    ek_v = addr.ek_v; ek_d = addr.ek_d;
  } in
  let pa_bytes = Tzel.Encoding.encode_payment_address pa_wire in
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.init Tzel.Encoding.kem_ct_size (fun i -> Char.chr (i mod 256));
    tag = 42;
    ct_v = Bytes.init Tzel.Encoding.kem_ct_size (fun i -> Char.chr ((i + 50) mod 256));
    nonce = Bytes.make 12 '\xAA';
    encrypted_data = Bytes.init 1080 (fun i -> Char.chr ((i + 100) mod 256));
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\xBB';
  } in
  let enc_bytes = Tzel.Encoding.encode_encrypted_note enc in
  let cm = Tzel.Hash.hash_tag "wire-test-cm" in
  let pn = { Tzel.Encoding.pn_cm = cm; pn_enc = enc } in
  let pn_bytes = Tzel.Encoding.encode_published_note pn in
  let nm = { Tzel.Encoding.nm_index = 42L; nm_cm = cm; nm_enc = enc } in
  let nm_bytes = Tzel.Encoding.encode_note_memo nm in
  `Assoc [
    "payment_address", jhex pa_bytes;
    "encrypted_note", jhex enc_bytes;
    "published_note", jhex pn_bytes;
    "note_memo", jhex nm_bytes;
  ]

(* ── Entry point ── *)

let () =
  let json = `Assoc [
    "blake2s", gen_blake2s ();
    "key_hierarchy", gen_key_hierarchy ();
    "addresses", gen_addresses ();
    "kem_seeds", gen_kem_seeds ();
    "kem_keygen", gen_kem_keygen ();
    "kem_encaps_derand", gen_kem_encaps_derand ();
    "chacha20", gen_chacha20 ();
    "detection_tags", gen_detection_tags ();
    "memo_ct_hash", gen_memo_ct_hash ();
    "cross_impl_encrypt", gen_cross_impl_encrypt ();
    "lms", gen_lms ();
    "merkle", gen_merkle ();
    "notes", gen_notes ();
    "sighash", gen_sighash ();
    "account_ids", gen_account_ids ();
    "wire_encoding", gen_wire_encoding ();
  ] in
  print_string (Yojson.Basic.pretty_to_string json);
  print_newline ()
