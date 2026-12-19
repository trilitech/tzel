(* Domain-separated hash functions for the TzEL protocol.

   Key derivation, memo hashes and account ids use BLAKE2s-256, truncated
   to 251 bits (felt252). The statements' hashes (commitments, nullifiers,
   owner and nullifier tags, rcm, the Merkle tree, sighashes, the deposit
   pubkey_hash) use Keccak-256 with a tag trailer, full 256-bit
   (circuit/HASHES.md, hashes/src/lib.rs).

   Domain tags are FIXED felt252 constants with ASCII bytes packed into
   the low bytes — NOT hashed strings. See spec § Domain Tag Constants. *)

let personal_of_string s =
  let b = Bytes.make 8 '\x00' in
  let len = min (String.length s) 8 in
  Bytes.blit_string s 0 b 0 len;
  b

(* Encode a label string as a felt252 domain tag constant.
   Per spec: interpret UTF8(label) as a big-endian unsigned integer,
   then encode as 32-byte little-endian felt252.
   This means the ASCII bytes appear reversed in the felt.
   E.g. felt_tag("spend") = [0x64,0x6e,0x65,0x70,0x73, 0x00...0x00]
        (that's "d","n","e","p","s" — "spend" reversed) *)
let felt_tag s =
  let len = String.length s in
  assert (len <= 31);  (* must fit in felt252 *)
  let b = Bytes.make 32 '\x00' in
  for i = 0 to len - 1 do
    Bytes.set b (len - 1 - i) (String.get s i)
  done;
  b

(* ── Fixed domain tag constants ── *)

let tag_spend    = felt_tag "spend"
let tag_nk       = felt_tag "nk"
let tag_ask      = felt_tag "ask"
let tag_incoming = felt_tag "incoming"
let tag_outgoing = felt_tag "outgoing"
let tag_dsk      = felt_tag "dsk"
let tag_view     = felt_tag "view"
let tag_detect   = felt_tag "detect"
let tag_frodo_v  = felt_tag "frodo-v"
let tag_frodo_d  = felt_tag "frodo-d"
let tag_lms_i    = felt_tag "lms-I"
let tag_lms_seed = felt_tag "lms-seed"

(* ── Core hash primitives ── *)

(* Unpersonalized BLAKE2s, truncated to 251 bits *)
let hash_bytes data = Felt.of_bytes (Blake2s.hash data)

(* H(a): single felt input, unpersonalized *)
let hash1 a = hash_bytes a

(* H(a, b): two felt inputs concatenated, unpersonalized *)
let hash2 a b =
  let buf = Bytes.create 64 in
  Bytes.blit a 0 buf 0 32;
  Bytes.blit b 0 buf 32 32;
  hash_bytes buf

let hash3 a b c =
  let buf = Bytes.create 96 in
  Bytes.blit a 0 buf 0 32;
  Bytes.blit b 0 buf 32 32;
  Bytes.blit c 0 buf 64 32;
  hash_bytes buf

let hash4 a b c d =
  let buf = Bytes.create 128 in
  Bytes.blit a 0 buf 0 32;
  Bytes.blit b 0 buf 32 32;
  Bytes.blit c 0 buf 64 32;
  Bytes.blit d 0 buf 96 32;
  hash_bytes buf

(* Personalized BLAKE2s of data, truncated to 251 bits *)
let hash_personalized personal data =
  Felt.of_bytes (Blake2s.hash ~personal:(personal_of_string personal) data)

(* ── BLAKE2s helpers that are not statement hashes ── *)

(* H_nksp(nk, d_j): Per-address nullifier spend key *)
let hash_nk_spend nk d_j =
  let buf = Bytes.create 64 in
  Bytes.blit nk 0 buf 0 32;
  Bytes.blit d_j 0 buf 32 32;
  hash_personalized "nkspSP__" buf

(* Memo hash: H_memo(data) *)
let hash_memo data =
  hash_personalized "memoSP__" data

(* ── The statements' hashes: Keccak-256 with a tag trailer ──

   Mirrors the Rust [tzel-hashes] crate (hashes/src/lib.rs) and
   circuit/HASHES.md. Every hash is
     keccak256(v_1 || ... || v_n || trailer)
   over fixed-width fields, then one 16-byte trailer whose low eight bytes
   hold the role's small integers (little-endian) and whose high eight
   bytes spell its tag. Full 256-bit digests: no 251-bit truncation. *)

let tag_merkle = "tzelMRKL"
let tag_nullifier = "tzelNULF"
let tag_commitment = "tzelCMMT"
let tag_owner = "tzelOWNR"
let tag_nk_tag = "tzelNKTG"
let tag_rcm = "tzelRCM_"
let tag_sighash = "tzelSIGH"
let tag_pubkey_hash = "tzelPKH_"
let tag_lmots_chain = "tzelLMOC"
let tag_lmots_mesg = "tzelLMOM"
let tag_lmots_pblc = "tzelLMOP"
let tag_lms_leaf = "tzelLMSL"
let tag_lms_intr = "tzelLMSI"

(* Transaction kinds: the sighash trailer's byte 0. *)
let kind_transfer = 1
let kind_unshield = 2
let kind_shield = 3

(* The trailer of [tag] and [low] (a u64, as the raw bits of an int64). *)
let trailer tag (low : int64) =
  assert (String.length tag = 8);
  let t = Bytes.create 16 in
  Bytes.set_int64_le t 0 low;
  Bytes.blit_string tag 0 t 8 8;
  t

(* A u64 (raw int64 bits) as a 16-byte field: little-endian, then eight
   zero bytes. *)
let u64_field (v : int64) =
  let b = Bytes.make 16 '\x00' in
  Bytes.set_int64_le b 0 v;
  b

(* keccak256(fields || trailer(tag, low)). Uses digestif's native
   Keccak-256 for speed (an LMS auth tree is millions of these); the
   pure-OCaml Keccak.keccak256 is checked against it in the unit tests. *)
let keccak_tagged fields tag (low : int64) =
  let len = List.fold_left (fun n f -> n + Bytes.length f) 16 fields in
  let buf = Bytes.create len in
  let off =
    List.fold_left (fun off f ->
        Bytes.blit f 0 buf off (Bytes.length f);
        off + Bytes.length f) 0 fields in
  assert (String.length tag = 8);
  Bytes.set_int64_le buf off low;
  Bytes.blit_string tag 0 buf (off + 8) 8;
  Bytes.unsafe_of_string
    (Digestif.KECCAK_256.to_raw_string (Digestif.KECCAK_256.digest_bytes buf))

(* The 16-byte LMS identifier I an [auth_pub_seed] holds: its first 16
   bytes (Rust [lms_id_of]). *)
let lms_id_of auth_pub_seed = Bytes.sub auth_pub_seed 0 16

(* A commitment-tree node at [level] (0 for the parent of two leaves). *)
let hash_merkle level a b =
  keccak_tagged [a; b] tag_merkle (Int64.of_int level)

(* H(nk_spend || cm || T(pos)) *)
let nullifier nk_spend cm pos =
  keccak_tagged [nk_spend; cm] tag_nullifier (Int64.of_int pos)

(* The note commitment H(d_j || asset || rcm || otag || T(v)), [v] a u64
   given as the raw bits of an int64. *)
let hash_commit d_j (v : int64) asset rcm owner_tag =
  keccak_tagged [d_j; asset; rcm; owner_tag] tag_commitment v

(* H_nktg(nk_spend): per-address nullifier tag *)
let hash_nk_tag nk_spend = keccak_tagged [nk_spend] tag_nk_tag 0L

(* H(auth_root || nk_tag || I), I the identifier [auth_pub_seed] holds. *)
let hash_owner auth_root auth_pub_seed nk_tag =
  keccak_tagged [auth_root; nk_tag; lms_id_of auth_pub_seed] tag_owner 0L

(* rcm = H(rseed || T) *)
let derive_rcm rseed = keccak_tagged [rseed] tag_rcm 0L

(* The deposit pool's pubkey_hash, H(auth_domain || auth_root || I || blind). *)
let pubkey_hash ~auth_domain ~auth_root ~auth_pub_seed ~blind =
  keccak_tagged [auth_domain; auth_root; lms_id_of auth_pub_seed; blind]
    tag_pubkey_hash 0L

(* The sighash of a transaction: its public fields in order, then the
   trailer of its kind and input count. *)
let sighash ~kind ~n_inputs fields =
  keccak_tagged fields tag_sighash (Int64.of_int (kind lor (n_inputs lsl 8)))

(* Hash a raw UTF-8 string: H(UTF8(s)). Used for account_id and as a test
   utility to create arbitrary felts. NOT for domain tag derivation —
   use the tag_* constants for that. *)
let hash_tag s = hash_bytes (Bytes.of_string s)

(* Account ID: H(UTF8(account_string)), unpersonalized *)
let account_id s = hash_bytes (Bytes.of_string s)
