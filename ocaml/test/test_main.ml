let hex_of_bytes b =
  let buf = Buffer.create (Bytes.length b * 2) in
  Bytes.iter (fun c -> Buffer.add_string buf (Printf.sprintf "%02x" (Char.code c))) b;
  Buffer.contents buf

let bytes_of_hex h = Bytes.of_string (Hex.to_string (`Hex h))

let credit_deposit_ok ledger ?asset_id ~pubkey_hash ~amount () =
  match Tzel.Ledger.credit_deposit ledger ?asset_id ~pubkey_hash ~amount () with
  | Ok () -> ()
  | Error e -> Alcotest.failf "credit_deposit: %s" e

let withdrawal_list =
  Alcotest.(list (pair string int64))

let check_error_contains what substr = function
  | Ok _ -> Alcotest.failf "%s: expected an error containing %S, got Ok" what substr
  | Error e ->
    let n = String.length substr and m = String.length e in
    let rec go i = i + n <= m && (String.sub e i n = substr || go (i + 1)) in
    if not (go 0) then
      Alcotest.failf "%s: expected an error containing %S, got %S" what substr e

let test_l1_recipient = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx"
let test_alt_l1_recipient = "tz1gjaF81ZRRvdzjobyfVNsAeSC6PScjfQwN"
let test_bad_checksum_l1_recipient = "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSy"

(* ══════════════════════════════════════════════════════════════════════
   BLAKE2s
   ══════════════════════════════════════════════════════════════════════ *)

let test_blake2s_empty () =
  let h = Tzel.Blake2s.hash (Bytes.empty) in
  let expected = "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9" in
  Alcotest.(check string) "blake2s empty" expected (hex_of_bytes h)

let test_blake2s_abc () =
  let h = Tzel.Blake2s.hash_string "abc" in
  let expected = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982" in
  Alcotest.(check string) "blake2s abc" expected (hex_of_bytes h)

let test_blake2s_personal () =
  let h1 = Tzel.Blake2s.hash_string "test" in
  let h2 = Tzel.Blake2s.hash_string ~personal:"mrklSP__" "test" in
  Alcotest.(check bool) "personalization differs" true
    (hex_of_bytes h1 <> hex_of_bytes h2)

let test_blake2s_empty_personal () =
  let h1 = Tzel.Blake2s.hash_string "test" in
  let h2 = Tzel.Blake2s.hash_string ~personal:"" "test" in
  Alcotest.(check string) "empty personal = no personal" (hex_of_bytes h1) (hex_of_bytes h2)

let test_blake2s_long_input () =
  let data = Bytes.make 1000 '\xAB' in
  let h = Tzel.Blake2s.hash data in
  Alcotest.(check int) "output size" 32 (Bytes.length h)

let test_blake2s_deterministic () =
  let h1 = Tzel.Blake2s.hash_string "determinism" in
  let h2 = Tzel.Blake2s.hash_string "determinism" in
  Alcotest.(check string) "deterministic" (hex_of_bytes h1) (hex_of_bytes h2)

let test_blake2s_all_personalizations () =
  let personals = ["mrklSP__"; "nulfSP__"; "cmmtSP__"; "nkspSP__";
                    "nktgSP__"; "ownrSP__"; "lmsCSP__";
                    "sighSP__"; "memoSP__"] in
  let hashes = List.map (fun p ->
    hex_of_bytes (Tzel.Blake2s.hash_string ~personal:p "same")) personals in
  (* All must be distinct *)
  let unique = List.sort_uniq String.compare hashes in
  Alcotest.(check int) "all personalizations distinct" (List.length personals) (List.length unique)

(* ══════════════════════════════════════════════════════════════════════
   Felt252
   ══════════════════════════════════════════════════════════════════════ *)

let test_felt_truncation () =
  let h = Tzel.Blake2s.hash_string "test" in
  let f = Tzel.Felt.of_bytes h in
  let last = Bytes.get_uint8 f 31 in
  Alcotest.(check bool) "top 5 bits cleared" true (last land 0xF8 = 0)

let test_felt_zero () =
  let z = Tzel.Felt.zero in
  Alcotest.(check int) "zero length" 32 (Bytes.length z);
  Alcotest.(check bool) "is_zero" true (Tzel.Felt.is_zero z);
  for i = 0 to 31 do
    Alcotest.(check int) (Printf.sprintf "byte %d" i) 0 (Bytes.get_uint8 z i)
  done

let test_felt_of_u64 () =
  let f = Tzel.Felt.of_u64 0x0102030405060708 in
  Alcotest.(check int) "byte 0" 0x08 (Bytes.get_uint8 f 0);
  Alcotest.(check int) "byte 1" 0x07 (Bytes.get_uint8 f 1);
  Alcotest.(check int) "byte 7" 0x01 (Bytes.get_uint8 f 7);
  Alcotest.(check int) "byte 8" 0 (Bytes.get_uint8 f 8);
  Alcotest.(check bool) "not zero" false (Tzel.Felt.is_zero f)

let test_felt_of_u32 () =
  let f = Tzel.Felt.of_u32 0xDEADBEEF in
  Alcotest.(check int) "byte 0" 0xEF (Bytes.get_uint8 f 0);
  Alcotest.(check int) "byte 3" 0xDE (Bytes.get_uint8 f 3)

let test_felt_of_int () =
  let f1 = Tzel.Felt.of_int 42 in
  let f2 = Tzel.Felt.of_u64 42 in
  Alcotest.(check bool) "of_int = of_u64" true (Tzel.Felt.equal f1 f2)

let test_felt_of_bytes_raw () =
  let b = Bytes.make 32 '\xFF' in
  let f = Tzel.Felt.of_bytes_raw b in
  Alcotest.(check int) "byte 31 preserved" 0xFF (Bytes.get_uint8 f 31)

let test_felt_to_bytes () =
  let f = Tzel.Felt.of_u64 42 in
  let b = Tzel.Felt.to_bytes f in
  Alcotest.(check bool) "copy not alias" true (b != f);
  Alcotest.(check bool) "equal" true (Bytes.equal b f)

let test_felt_hex_roundtrip () =
  let f = Tzel.Felt.of_u64 0xCAFEBABE in
  let hex = Tzel.Felt.to_hex f in
  Alcotest.(check int) "hex length" 64 (String.length hex);
  let f2 = Tzel.Felt.of_hex hex in
  Alcotest.(check bool) "hex roundtrip" true (Tzel.Felt.equal f f2)

let test_felt_compare () =
  let a = Tzel.Felt.of_u64 1 in
  let b = Tzel.Felt.of_u64 2 in
  Alcotest.(check bool) "1 < 2" true (Tzel.Felt.compare a b < 0);
  Alcotest.(check bool) "2 > 1" true (Tzel.Felt.compare b a > 0);
  Alcotest.(check bool) "1 = 1" true (Tzel.Felt.compare a a = 0)

let test_felt_equal () =
  let a = Tzel.Felt.of_u64 999 in
  let b = Tzel.Felt.of_u64 999 in
  let c = Tzel.Felt.of_u64 1000 in
  Alcotest.(check bool) "equal" true (Tzel.Felt.equal a b);
  Alcotest.(check bool) "not equal" false (Tzel.Felt.equal a c)

(* ══════════════════════════════════════════════════════════════════════
   Hash (domain-separated)
   ══════════════════════════════════════════════════════════════════════ *)

let test_hash_tag () =
  let h1 = Tzel.Hash.hash_tag "foo" in
  let h2 = Tzel.Hash.hash_tag "bar" in
  Alcotest.(check bool) "different tags" false (Tzel.Felt.equal h1 h2);
  Alcotest.(check bool) "truncated" true (Bytes.get_uint8 h1 31 land 0xF8 = 0)

(* Verify felt_tag matches the spec's Domain Tag Constants table.
   Encoding: interpret UTF8(label) as big-endian integer, store as LE felt.
   This reverses the ASCII byte order in the felt. *)
let test_felt_tag_constants () =
  let check name expected_hex =
    let tag = Tzel.Hash.felt_tag name in
    Alcotest.(check string) name expected_hex (hex_of_bytes tag) in
  check "spend"    "646e657073000000000000000000000000000000000000000000000000000000";
  check "nk"       "6b6e000000000000000000000000000000000000000000000000000000000000";
  check "ask"      "6b73610000000000000000000000000000000000000000000000000000000000";
  check "incoming" "676e696d6f636e69000000000000000000000000000000000000000000000000";
  check "dsk"      "6b73640000000000000000000000000000000000000000000000000000000000";
  check "view"     "7765697600000000000000000000000000000000000000000000000000000000";
  check "detect"   "7463657465640000000000000000000000000000000000000000000000000000";
  check "rcm"      "6d63720000000000000000000000000000000000000000000000000000000000";
  check "frodo-v"  "762d6f646f726600000000000000000000000000000000000000000000000000";
  check "frodo-d"  "642d6f646f726600000000000000000000000000000000000000000000000000";
  check "lms-I"    "492d736d6c000000000000000000000000000000000000000000000000000000";
  check "lms-seed" "646565732d736d6c000000000000000000000000000000000000000000000000"

let test_hash1 () =
  let f = Tzel.Felt.of_u64 42 in
  let h = Tzel.Hash.hash1 f in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero h));
  Alcotest.(check bool) "truncated" true (Bytes.get_uint8 h 31 land 0xF8 = 0)

let test_hash2 () =
  let a = Tzel.Felt.of_u64 1 in
  let b = Tzel.Felt.of_u64 2 in
  let h = Tzel.Hash.hash2 a b in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero h));
  (* Order matters *)
  let h2 = Tzel.Hash.hash2 b a in
  Alcotest.(check bool) "non-commutative" false (Tzel.Felt.equal h h2)

let test_hash_personalized_distinct () =
  let data = Bytes.make 32 '\x01' in
  let h1 = Tzel.Hash.hash_bytes data in
  let h2 = Tzel.Hash.hash_merkle 0 data data in  (* Keccak, tagged *)
  Alcotest.(check bool) "statement hash differs from BLAKE2s" false
    (Tzel.Felt.equal h1 h2)

let test_hash_nk_spend () =
  let nk = Tzel.Felt.of_u64 100 in
  let d1 = Tzel.Felt.of_u64 1 in
  let d2 = Tzel.Felt.of_u64 2 in
  let ns1 = Tzel.Hash.hash_nk_spend nk d1 in
  let ns2 = Tzel.Hash.hash_nk_spend nk d2 in
  Alcotest.(check bool) "different d -> different nk_spend" false (Tzel.Felt.equal ns1 ns2)

let test_hash_nk_tag () =
  let nk_spend = Tzel.Felt.of_u64 100 in
  let tag = Tzel.Hash.hash_nk_tag nk_spend in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero tag))

let test_hash_owner () =
  let ar = Tzel.Felt.of_u64 1 in
  let ps = Tzel.Felt.of_u64 2 in
  let nt = Tzel.Felt.of_u64 2 in
  let ot = Tzel.Hash.hash_owner ar ps nt in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero ot))

let test_hash_sighash () =
  let a = Tzel.Felt.of_u64 1 in
  let b = Tzel.Felt.of_u64 2 in
  let h = Tzel.Hash.sighash ~kind:Tzel.Hash.kind_transfer ~n_inputs:1 [a; b] in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero h));
  (* The kind and the input count are bound by the trailer. *)
  Alcotest.(check bool) "kind bound" false
    (Tzel.Felt.equal h
       (Tzel.Hash.sighash ~kind:Tzel.Hash.kind_unshield ~n_inputs:1 [a; b]));
  Alcotest.(check bool) "input count bound" false
    (Tzel.Felt.equal h
       (Tzel.Hash.sighash ~kind:Tzel.Hash.kind_transfer ~n_inputs:2 [a; b]))

(* Keccak-256 known answers (the original Keccak padding, as Ethereum and
   the Rust side's sha3::Keccak256; not FIPS 202 SHA3-256). *)
let test_keccak256_known_answers () =
  let check name input expected =
    Alcotest.(check string) name expected
      (hex_of_bytes (Tzel.Keccak.keccak256 (Bytes.of_string input))) in
  check "empty" "" "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
  check "abc" "abc" "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45";
  (* The pure-OCaml sponge agrees with digestif's Keccak-256 (which the
     statement hashes use) across the rate-block boundaries. *)
  List.iter (fun n ->
    let input = Bytes.init n (fun i -> Char.chr ((i * 7 + 3) land 0xFF)) in
    Alcotest.(check string) (Printf.sprintf "len %d vs digestif" n)
      (Digestif.KECCAK_256.(to_hex (digest_bytes input)))
      (hex_of_bytes (Tzel.Keccak.keccak256 input)))
    [0; 1; 64; 135; 136; 137; 271; 272; 273; 1000]

(* The statement-hash layout of circuit/HASHES.md: fields, then a 16-byte
   trailer, the role's integers little-endian then its 8-byte tag. *)
let test_statement_hash_layout () =
  let a = Tzel.Hash.hash_tag "layout-a" and b = Tzel.Hash.hash_tag "layout-b" in
  let trailer low tag =
    let t = Bytes.create 16 in
    Bytes.set_int64_le t 0 low;
    Bytes.blit_string tag 0 t 8 8;
    t in
  let k parts = Tzel.Keccak.keccak256 (Bytes.concat Bytes.empty parts) in
  Alcotest.(check string) "merkle level 7"
    (hex_of_bytes (k [a; b; trailer 7L "tzelMRKL"]))
    (hex_of_bytes (Tzel.Hash.hash_merkle 7 a b));
  Alcotest.(check string) "nullifier"
    (hex_of_bytes (k [a; b; trailer 99L "tzelNULF"]))
    (hex_of_bytes (Tzel.Hash.nullifier a b 99));
  Alcotest.(check string) "rcm"
    (hex_of_bytes (k [a; trailer 0L "tzelRCM_"]))
    (hex_of_bytes (Tzel.Hash.derive_rcm a));
  Alcotest.(check string) "owner tag reads I only"
    (hex_of_bytes (k [a; b; Bytes.sub a 0 16; trailer 0L "tzelOWNR"]))
    (hex_of_bytes (Tzel.Hash.hash_owner a a b));
  Alcotest.(check string) "u64 field"
    "efcdab89674523010000000000000000"
    (hex_of_bytes (Tzel.Hash.u64_field 0x0123456789abcdefL))

let test_hash_memo () =
  let data = Bytes.make 100 '\xAA' in
  let h = Tzel.Hash.hash_memo data in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero h))

let test_derive_rcm () =
  let rseed = Tzel.Felt.of_u64 42 in
  let rcm = Tzel.Hash.derive_rcm rseed in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero rcm));
  (* Deterministic *)
  let rcm2 = Tzel.Hash.derive_rcm rseed in
  Alcotest.(check bool) "deterministic" true (Tzel.Felt.equal rcm rcm2)

let test_hash_commit () =
  let d = Tzel.Felt.of_u64 1 in
  let rcm = Tzel.Felt.of_u64 42 in
  let ot = Tzel.Felt.of_u64 99 in
  let cm = Tzel.Hash.hash_commit d 1000L Tzel.Felt.zero rcm ot in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero cm))

let test_hash_commit_layout () =
  let d = Tzel.Felt.of_u64 1 in
  let rcm = Tzel.Felt.of_u64 42 in
  let ot = Tzel.Felt.of_u64 99 in
  let asset = Tzel.Hash.hash_tag "layout-asset" in
  let v = 0xA7A6A5A4A3A2A1A0L in
  (* H(d_j || asset || rcm || otag || T(v)): v sits in the trailer's low
     eight bytes, little-endian, then the tag. *)
  let trailer = Bytes.create 16 in
  Bytes.set_int64_le trailer 0 v;
  Bytes.blit_string "tzelCMMT" 0 trailer 8 8;
  let expected =
    Tzel.Keccak.keccak256 (Bytes.concat Bytes.empty [d; asset; rcm; ot; trailer]) in
  Alcotest.(check string) "matches the HASHES.md layout"
    (hex_of_bytes expected)
    (hex_of_bytes (Tzel.Hash.hash_commit d v asset rcm ot));
  Alcotest.(check bool) "asset bound" false
    (Bytes.equal expected (Tzel.Hash.hash_commit d v Tzel.Felt.zero rcm ot))

let rec find_upwards_for_path start_dir relative remaining =
  let candidate = Filename.concat start_dir relative in
  if Sys.file_exists candidate then Some candidate
  else if remaining = 0 then None
  else
    let parent = Filename.dirname start_dir in
    if parent = start_dir then None
    else find_upwards_for_path parent relative (remaining - 1)

let resolve_fixture_path relative =
  let starts = [
    Sys.getcwd ();
    Filename.dirname Sys.executable_name;
    Filename.concat (Filename.dirname Sys.executable_name) "..";
    Filename.concat (Filename.dirname Sys.executable_name) "../..";
  ] in
  let rec try_starts = function
    | [] -> relative
    | start :: rest ->
      match find_upwards_for_path start relative 8 with
      | Some path -> path
      | None -> try_starts rest
  in
  try_starts starts

let commitment_u64_max_fixture_path =
  resolve_fixture_path "specs/test_vectors/commitment_u64_max_v1.json"

let load_commitment_u64_max_fixture () =
  let open Yojson.Basic.Util in
  let json = Yojson.Basic.from_file commitment_u64_max_fixture_path in
  let get_felt field = json |> member field |> to_string |> Tzel.Felt.of_hex in
  ( get_felt "d_j",
    get_felt "rcm",
    get_felt "owner_tag",
    get_felt "value_felt",
    get_felt "cm" )

let test_hash_commit_u64_max_cross_impl_fixture () =
  let (d_j, rcm, owner_tag, value_felt, expected_cm) =
    load_commitment_u64_max_fixture ()
  in
  let expected_v = Bytes.make 32 '\x00' in
  for i = 0 to 7 do
    Bytes.set_uint8 expected_v i 0xFF
  done;
  Alcotest.(check bool) "fixture value layout" true
    (Bytes.equal value_felt expected_v);
  (* asset = Felt.zero (ASSET_TEZ), mirroring the Rust fixture test
     which passes &ASSET_TEZ explicitly. *)
  let v = Bytes.get_int64_le value_felt 0 in
  Alcotest.(check int64) "fixture value is u64::MAX" (-1L) v;
  let actual = Tzel.Hash.hash_commit d_j v Tzel.Felt.zero rcm owner_tag in
  Alcotest.(check bool) "u64::MAX commitment matches shared fixture" true
    (Bytes.equal actual expected_cm)

let test_account_id () =
  let id1 = Tzel.Hash.account_id "alice" in
  let id2 = Tzel.Hash.account_id "alice" in
  let id3 = Tzel.Hash.account_id "bob" in
  Alcotest.(check bool) "same" true (Tzel.Felt.equal id1 id2);
  Alcotest.(check bool) "different" false (Tzel.Felt.equal id1 id3)

(* ══════════════════════════════════════════════════════════════════════
   LMS / LM-OTS (RFC 8554 over the Keccak hash layer), mirroring core/src/lms.rs
   ══════════════════════════════════════════════════════════════════════ *)

let lms_ask n = Tzel.Felt.of_u64 n

let flip_bit (f : Tzel.Felt.t) byte =
  let g = Bytes.copy f in
  Bytes.set_uint8 g byte (Bytes.get_uint8 g byte lxor 1);
  g

let test_lms_parameters () =
  Alcotest.(check int) "p" 133 Tzel.Lms.p;
  Alcotest.(check int) "chain_len" 3 Tzel.Lms.chain_len;
  Alcotest.(check int) "auth_depth" 15 Tzel.Lms.auth_depth;
  Alcotest.(check int) "keys depth" Tzel.Lms.auth_depth Tzel.Keys.auth_depth;
  Alcotest.(check int) "sig felts" 134 Tzel.Lms.auth_sig_felts;
  (* p = ceil(256/w) + ceil((floor(log2(3*128)) + 1)/w); ls = 16 - v*w *)
  let u = 256 / Tzel.Lms.w in
  let max_sum = Tzel.Lms.chain_len * u in
  let rec bits n = if n = 0 then 0 else 1 + bits (n lsr 1) in
  let v = (bits max_sum + Tzel.Lms.w - 1) / Tzel.Lms.w in
  Alcotest.(check int) "p consistent" Tzel.Lms.p (u + v);
  Alcotest.(check int) "ls consistent" Tzel.Lms.ls (16 - (v * Tzel.Lms.w));
  Alcotest.(check int) "target sum reachable" 0 (Tzel.Lms.target_sum mod 3)

let test_lms_coef_is_msb_first () =
  let s = Bytes.of_string "\x12" in
  Alcotest.(check (list int)) "w=2 digits" [0; 1; 0; 2]
    (List.init 4 (fun i -> Tzel.Lms.coef s i))

let test_lms_checksum_digits () =
  (* All-zero Q: checksum 384 << 6 -> trailing digits 1,2,0,0,0 *)
  let d = Tzel.Lms.digits_of (Bytes.make 32 '\x00') in
  Alcotest.(check bool) "zero msg digits" true
    (Array.for_all (( = ) 0) (Array.sub d 0 128));
  Alcotest.(check (list int)) "zero checksum digits" [1; 2; 0; 0; 0]
    (Array.to_list (Array.sub d 128 5));
  let d = Tzel.Lms.digits_of (Bytes.make 32 '\xff') in
  Alcotest.(check bool) "max msg digits" true
    (Array.for_all (( = ) 3) (Array.sub d 0 128));
  Alcotest.(check (list int)) "max checksum digits" [0; 0; 0; 0; 0]
    (Array.to_list (Array.sub d 128 5))

let test_lms_pub_seed_shape () =
  let ps = Tzel.Lms.derive_auth_pub_seed (lms_ask 7) in
  Alcotest.(check string) "upper 16 bytes zero"
    (String.make 32 '0') (hex_of_bytes (Bytes.sub ps 16 16));
  Alcotest.(check bool) "I non-zero" false
    (Bytes.equal (Bytes.sub ps 0 16) (Bytes.make 16 '\x00'));
  Alcotest.(check bool) "secret seed differs from pub seed" false
    (Bytes.equal ps (Tzel.Lms.derive_auth_secret_seed (lms_ask 7)))

let test_lms_chain_step_layout () =
  (* chain_step pub_seed q i j tmp
       = Keccak(tmp || I || u64le(q | i << 32 | j << 48) || "tzelLMOC") *)
  let ps = Tzel.Lms.derive_auth_pub_seed (lms_ask 3) in
  let tmp = Tzel.Hash.hash_tag "chain-tmp" in
  let buf = Buffer.create 64 in
  Buffer.add_bytes buf tmp;
  Buffer.add_bytes buf (Bytes.sub ps 0 16);
  Buffer.add_string buf "\x03\x02\x01\x00\x84\x00\x02\x00";
  Buffer.add_string buf "tzelLMOC";
  let expected = Tzel.Keccak.keccak256 (Buffer.to_bytes buf) in
  Alcotest.(check string) "chain_step"
    (hex_of_bytes expected)
    (hex_of_bytes (Tzel.Lms.chain_step ps 0x010203 132 2 tmp));
  Alcotest.(check int) "full 256-bit output" 32
    (Bytes.length (Tzel.Lms.chain_step ps 0 0 0 tmp))

let test_lms_sign_verify_roundtrip_and_binding () =
  let ask_j = lms_ask 7 in
  let pub_seed = Tzel.Lms.derive_auth_pub_seed ask_j in
  let msg = Tzel.Hash.hash_tag "lms roundtrip" in
  List.iter (fun q ->
    let sig_vals = Tzel.Lms.auth_sign ask_j q msg in
    let leaf = Tzel.Lms.auth_leaf_hash ask_j q in
    Alcotest.(check int) "sig length" Tzel.Lms.auth_sig_felts (Array.length sig_vals);
    (match Tzel.Lms.auth_recover_leaf pub_seed q msg sig_vals with
     | Ok l -> Alcotest.(check string) "recovered leaf" (hex_of_bytes leaf) (hex_of_bytes l)
     | Error e -> Alcotest.fail e);
    Alcotest.(check bool) "verify" true
      (Tzel.Lms.verify_against_leaf ~auth_pub_seed:pub_seed ~key_idx:q sig_vals msg leaf);
    let other_q = q lxor 1 in
    Alcotest.(check bool) "wrong index" false
      (Tzel.Lms.verify_against_leaf ~auth_pub_seed:pub_seed ~key_idx:other_q sig_vals msg
         (Tzel.Lms.auth_leaf_hash ask_j other_q));
    Alcotest.(check bool) "wrong message" false
      (Tzel.Lms.verify_against_leaf ~auth_pub_seed:pub_seed ~key_idx:q sig_vals
         (flip_bit msg 5) leaf);
    List.iter (fun idx ->
      let bad = Array.copy sig_vals in
      bad.(idx) <- flip_bit bad.(idx) 0;
      Alcotest.(check bool) (Printf.sprintf "tampered sig[%d]" idx) false
        (Tzel.Lms.verify_against_leaf ~auth_pub_seed:pub_seed ~key_idx:q bad msg leaf)
    ) [0; 1; Tzel.Lms.p];
    let other_seed = Tzel.Lms.derive_auth_pub_seed (lms_ask 8) in
    Alcotest.(check bool) "wrong identifier" false
      (Tzel.Lms.verify_against_leaf ~auth_pub_seed:other_seed ~key_idx:q sig_vals msg leaf)
  ) [0; 1; 255; Tzel.Lms.auth_tree_size - 1]

let test_lms_rejects_malformed_inputs () =
  let ask_j = lms_ask 9 in
  let pub_seed = Tzel.Lms.derive_auth_pub_seed ask_j in
  let msg = Tzel.Hash.hash_tag "malformed" in
  let sig_vals = Tzel.Lms.auth_sign ask_j 3 msg in
  let is_error = function Ok _ -> false | Error _ -> true in
  let padded = Bytes.copy pub_seed in
  Bytes.set_uint8 padded 31 1;
  Alcotest.(check bool) "non-zero padding" true
    (is_error (Tzel.Lms.auth_recover_leaf padded 3 msg sig_vals));
  Alcotest.(check bool) "index out of range" true
    (is_error (Tzel.Lms.auth_recover_leaf pub_seed Tzel.Lms.auth_tree_size msg sig_vals));
  Alcotest.(check bool) "short signature" true
    (is_error (Tzel.Lms.auth_recover_leaf pub_seed 3 msg
                 (Array.sub sig_vals 0 (Tzel.Lms.auth_sig_felts - 1))));
  let short_elem = Array.copy sig_vals in
  short_elem.(1) <- Bytes.sub short_elem.(1) 0 31;
  Alcotest.(check bool) "31-byte signature element" true
    (is_error (Tzel.Lms.auth_recover_leaf pub_seed 3 msg short_elem));
  let long_elem = Array.copy sig_vals in
  long_elem.(0) <- Bytes.cat long_elem.(0) (Bytes.make 1 '\x00');
  Alcotest.(check bool) "33-byte signature element" true
    (is_error (Tzel.Lms.auth_recover_leaf pub_seed 3 msg long_elem));
  let leaf = Tzel.Lms.auth_leaf_hash ask_j 3 in
  Alcotest.(check bool) "short path" true
    (is_error (Tzel.Lms.auth_root_from_leaf pub_seed 3 leaf
                 (Array.make (Tzel.Lms.auth_depth - 1) Tzel.Felt.zero)))

let test_lms_target_sum () =
  let ask_j = lms_ask 17 in
  let pub_seed = Tzel.Lms.derive_auth_pub_seed ask_j in
  let id = Bytes.sub pub_seed 0 16 in
  let seed = Tzel.Lms.derive_auth_secret_seed ask_j in
  let msg = Tzel.Hash.hash_tag "target sum" in
  let q = 4 in
  let sig_vals = Tzel.Lms.auth_sign ask_j q msg in
  let digits = Tzel.Lms.digits_of (Tzel.Lms.message_digest id q sig_vals.(0) msg) in
  Alcotest.(check int) "chain work" Tzel.Lms.target_sum
    (Tzel.Lms.verifier_chain_steps digits);
  (* A valid RFC 8554 signature off the target sum recovers the right leaf
     generically but is rejected by the TzEL verifier. *)
  let rec find a =
    let c = Tzel.Lms.signing_randomizer seed q msg a in
    if Tzel.Lms.meets_target_sum id q c msg then find (a + 1) else c in
  let c = find 0 in
  let y = Tzel.Lms.ots_sign_with_c id seed q c msg in
  (match Tzel.Lms.ots_recover_public_key_hash id q c y msg with
   | Ok k ->
     Alcotest.(check string) "generic leaf"
       (hex_of_bytes (Tzel.Lms.auth_leaf_hash ask_j q))
       (hex_of_bytes (Tzel.Lms.leaf_hash id q k))
   | Error e -> Alcotest.fail e);
  Alcotest.(check bool) "off-target rejected" true
    (match Tzel.Lms.auth_recover_leaf pub_seed q msg (Array.append [| c |] y) with
     | Ok _ -> false | Error _ -> true);
  (* The target is hit roughly 1 time in 23. *)
  let hits = ref 0 in
  for a = 0 to 1999 do
    if Tzel.Lms.meets_target_sum id 0 (Tzel.Lms.signing_randomizer seed 0 msg a) msg
    then incr hits
  done;
  Alcotest.(check bool) (Printf.sprintf "hits = %d" !hits) true
    (!hits >= 40 && !hits < 200)

let test_lms_deterministic_signing () =
  let ask_j = lms_ask 13 in
  let msg = Tzel.Hash.hash_tag "stable" in
  let s1 = Tzel.Lms.auth_sign ask_j 2 msg in
  let s2 = Tzel.Lms.auth_sign ask_j 2 msg in
  Alcotest.(check bool) "same" true (Array.for_all2 Tzel.Felt.equal s1 s2);
  Alcotest.(check bool) "different key index -> different C" false
    (Tzel.Felt.equal s1.(0) (Tzel.Lms.auth_sign ask_j 3 msg).(0))

let test_lms_signature_binds_to_auth_leaf () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 123) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let key_idx = 7 in
  let pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let sighash = Tzel.Hash.hash_tag "bind-lms-auth-leaf" in
  let sig_vals = Tzel.Lms.auth_sign ask_j key_idx sighash in
  let recovered_leaf =
    match Tzel.Lms.auth_recover_leaf pub_seed key_idx sighash sig_vals with
    | Ok l -> l | Error e -> Alcotest.fail e in
  Alcotest.(check bool) "recovered leaf matches expected leaf" true
    (Tzel.Felt.equal recovered_leaf (Tzel.Keys.auth_leaf_hash ask_j key_idx));
  Alcotest.(check bool) "matches leaf from K" true
    (Tzel.Lms.auth_leaf_from_ots_pk_hash pub_seed key_idx
       (Tzel.Lms.auth_ots_public_key_hash ask_j key_idx) = Ok recovered_leaf);
  let wrong_leaf = Tzel.Keys.auth_leaf_hash ask_j (key_idx + 1) in
  Alcotest.(check bool) "wrong leaf rejected" false
    (Tzel.Felt.equal wrong_leaf recovered_leaf)

(* ══════════════════════════════════════════════════════════════════════
   Merkle
   ══════════════════════════════════════════════════════════════════════ *)

let test_merkle_zero_root () =
  let t = Tzel.Merkle.create ~depth:4 in
  let r = Tzel.Merkle.root t in
  Alcotest.(check bool) "non-trivial root" true (not (Tzel.Felt.is_zero r))

let test_merkle_path () =
  let leaves = List.init 4 (fun i -> Tzel.Felt.of_u64 (i + 1)) in
  let depth = 3 in
  let root = Tzel.Merkle.root_of_leaves ~depth leaves in
  for pos = 0 to 3 do
    let path = Tzel.Merkle.auth_path ~depth leaves pos in
    Alcotest.(check bool) (Printf.sprintf "path %d verifies" pos) true
      (Tzel.Merkle.verify_path ~depth (List.nth leaves pos) pos path root)
  done

let test_merkle_single_leaf () =
  let depth = 4 in
  let leaf = Tzel.Hash.hash_tag "leaf0" in
  let root = Tzel.Merkle.root_of_leaves ~depth [leaf] in
  let path = Tzel.Merkle.auth_path ~depth [leaf] 0 in
  Alcotest.(check bool) "single leaf path verifies" true
    (Tzel.Merkle.verify_path ~depth leaf 0 path root)

let test_merkle_root_from_path () =
  let leaves = List.init 8 (fun i -> Tzel.Felt.of_u64 (i + 1)) in
  let depth = 3 in
  let root = Tzel.Merkle.root_of_leaves ~depth leaves in
  let path = Tzel.Merkle.auth_path ~depth leaves 5 in
  let computed = Tzel.Merkle.root_from_path ~depth (List.nth leaves 5) 5 path in
  Alcotest.(check bool) "root_from_path matches" true (Tzel.Felt.equal root computed)

let test_merkle_wrong_leaf () =
  let leaves = List.init 4 (fun i -> Tzel.Felt.of_u64 (i + 1)) in
  let depth = 3 in
  let root = Tzel.Merkle.root_of_leaves ~depth leaves in
  let path = Tzel.Merkle.auth_path ~depth leaves 0 in
  let wrong = Tzel.Felt.of_u64 999 in
  Alcotest.(check bool) "wrong leaf rejects" false
    (Tzel.Merkle.verify_path ~depth wrong 0 path root)

let test_merkle_append_tree () =
  let t = Tzel.Merkle.create ~depth:4 in
  let r0 = Tzel.Merkle.root t in
  let _ = Tzel.Merkle.append t (Tzel.Felt.of_u64 1) in
  let r1 = Tzel.Merkle.root t in
  Alcotest.(check bool) "root changes after append" false (Tzel.Felt.equal r0 r1);
  let _ = Tzel.Merkle.append t (Tzel.Felt.of_u64 2) in
  let r2 = Tzel.Merkle.root t in
  Alcotest.(check bool) "root changes again" false (Tzel.Felt.equal r1 r2)

let test_merkle_tree_full () =
  let t = Tzel.Merkle.create ~depth:2 in
  for i = 0 to 3 do
    ignore (Tzel.Merkle.append t (Tzel.Felt.of_u64 (i + 1)))
  done;
  let raised = ref false in
  (try ignore (Tzel.Merkle.append t (Tzel.Felt.of_u64 5))
   with Failure _ -> raised := true);
  Alcotest.(check bool) "tree full raises" true !raised

let test_merkle_with_leaves_path () =
  let t = Tzel.Merkle.create_with_leaves ~depth:4 in
  let leaves = List.init 5 (fun i -> Tzel.Felt.of_u64 (i + 1)) in
  List.iter (fun l -> ignore (Tzel.Merkle.append_with_leaves t l)) leaves;
  let root = Tzel.Merkle.root_with_leaves t in
  Alcotest.(check int) "size" 5 (Tzel.Merkle.size_with_leaves t);
  for pos = 0 to 4 do
    let path = Tzel.Merkle.path_with_leaves t pos in
    Alcotest.(check bool) (Printf.sprintf "path %d" pos) true
      (Tzel.Merkle.verify_path ~depth:4 (List.nth leaves pos) pos path root)
  done

let test_merkle_path_out_of_range () =
  let t = Tzel.Merkle.create_with_leaves ~depth:4 in
  ignore (Tzel.Merkle.append_with_leaves t (Tzel.Felt.of_u64 1));
  let raised = ref false in
  (try ignore (Tzel.Merkle.path_with_leaves t 5)
   with Failure _ -> raised := true);
  Alcotest.(check bool) "out of range raises" true !raised

let test_merkle_get_leaves () =
  let t = Tzel.Merkle.create_with_leaves ~depth:4 in
  let expected = [Tzel.Felt.of_u64 10; Tzel.Felt.of_u64 20; Tzel.Felt.of_u64 30] in
  List.iter (fun l -> ignore (Tzel.Merkle.append_with_leaves t l)) expected;
  let got = Tzel.Merkle.get_leaves t in
  Alcotest.(check int) "leaf count" 3 (List.length got);
  List.iter2 (fun e g ->
    Alcotest.(check bool) "leaf match" true (Tzel.Felt.equal e g)
  ) expected got

let test_merkle_incremental_matches_materialized () =
  let depth = 4 in
  let leaves = List.init 7 (fun i -> Tzel.Felt.of_u64 (i + 1)) in
  let materialized_root = Tzel.Merkle.root_of_leaves ~depth leaves in
  let t = Tzel.Merkle.create_with_leaves ~depth in
  List.iter (fun l -> ignore (Tzel.Merkle.append_with_leaves t l)) leaves;
  let incremental_root = Tzel.Merkle.root_with_leaves t in
  Alcotest.(check bool) "incremental matches materialized" true
    (Tzel.Felt.equal materialized_root incremental_root)

(* ══════════════════════════════════════════════════════════════════════
   Keys
   ══════════════════════════════════════════════════════════════════════ *)

let test_key_hierarchy () =
  let master_sk = Tzel.Felt.of_u64 12345 in
  let keys = Tzel.Keys.derive master_sk in
  Alcotest.(check bool) "nk non-zero" true (not (Tzel.Felt.is_zero keys.nk));
  Alcotest.(check bool) "ask_base non-zero" true (not (Tzel.Felt.is_zero keys.ask_base));
  Alcotest.(check bool) "dsk non-zero" true (not (Tzel.Felt.is_zero keys.dsk));
  Alcotest.(check bool) "view_root non-zero" true (not (Tzel.Felt.is_zero keys.view_root));
  Alcotest.(check bool) "detect_root non-zero" true (not (Tzel.Felt.is_zero keys.detect_root));
  (* All distinct *)
  let all = [keys.nk; keys.ask_base; keys.dsk; keys.view_root; keys.detect_root] in
  let n = List.length all in
  for i = 0 to n - 2 do
    for j = i + 1 to n - 1 do
      Alcotest.(check bool) (Printf.sprintf "distinct %d %d" i j) false
        (Tzel.Felt.equal (List.nth all i) (List.nth all j))
    done
  done

let test_key_determinism () =
  let master_sk = Tzel.Felt.of_u64 42 in
  let k1 = Tzel.Keys.derive master_sk in
  let k2 = Tzel.Keys.derive master_sk in
  Alcotest.(check bool) "nk" true (Tzel.Felt.equal k1.nk k2.nk);
  Alcotest.(check bool) "ask_base" true (Tzel.Felt.equal k1.ask_base k2.ask_base);
  Alcotest.(check bool) "dsk" true (Tzel.Felt.equal k1.dsk k2.dsk)

let test_key_derive_diversifier () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let d0 = Tzel.Keys.derive_diversifier keys 0 in
  let d1 = Tzel.Keys.derive_diversifier keys 1 in
  let d2 = Tzel.Keys.derive_diversifier keys 2 in
  Alcotest.(check bool) "d0 != d1" false (Tzel.Felt.equal d0 d1);
  Alcotest.(check bool) "d1 != d2" false (Tzel.Felt.equal d1 d2)

let test_key_derive_ask () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let a0 = Tzel.Keys.derive_ask keys 0 in
  let a1 = Tzel.Keys.derive_ask keys 1 in
  Alcotest.(check bool) "different j -> different ask" false (Tzel.Felt.equal a0 a1)

let test_key_derive_nk_spend_tag () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let d0 = Tzel.Keys.derive_diversifier keys 0 in
  let d1 = Tzel.Keys.derive_diversifier keys 1 in
  let ns0 = Tzel.Keys.derive_nk_spend keys d0 in
  let ns1 = Tzel.Keys.derive_nk_spend keys d1 in
  Alcotest.(check bool) "different d -> different nk_spend" false (Tzel.Felt.equal ns0 ns1);
  let nt0 = Tzel.Keys.derive_nk_tag ns0 in
  let nt1 = Tzel.Keys.derive_nk_tag ns1 in
  Alcotest.(check bool) "different nk_spend -> different nk_tag" false (Tzel.Felt.equal nt0 nt1)

let test_key_auth_pub_seeds_differ () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 3) in
  let pub_seed0 = Tzel.Keys.derive_auth_pub_seed (Tzel.Keys.derive_ask keys 0) in
  let pub_seed1 = Tzel.Keys.derive_auth_pub_seed (Tzel.Keys.derive_ask keys 1) in
  Alcotest.(check bool) "pub seeds differ across addresses" false
    (Tzel.Felt.equal pub_seed0 pub_seed1)

let test_auth_root d_j auth_pub_seed =
  Tzel.Hash.hash2 (Tzel.Hash.felt_tag "test-auth-root")
    (Tzel.Hash.hash2 d_j auth_pub_seed)

let string_contains haystack needle =
  let hay_len = String.length haystack in
  let needle_len = String.length needle in
  let rec loop i =
    if i + needle_len > hay_len then false
    else if String.sub haystack i needle_len = needle then true
    else loop (i + 1)
  in
  needle_len = 0 || loop 0

let expect_failure_contains label needle f =
  try
    let _ = f () in
    Alcotest.failf "%s: expected Failure containing %S" label needle
  with
  | Failure msg ->
    Alcotest.(check bool) label true (string_contains msg needle)

let enable_full_auth_rebuild_trap () =
  match Sys.getenv_opt "TZEL_ALLOW_FULL_XMSS_REBUILD" with
  | Some _ ->
    Alcotest.fail
      "TZEL_ALLOW_FULL_XMSS_REBUILD must be unset for default unit tests"
  | None -> Unix.putenv "TZEL_TRAP_FULL_XMSS_REBUILDS" "1"

let derive_test_address keys j =
  let d_j = Tzel.Keys.derive_diversifier keys j in
  let ask_j = Tzel.Keys.derive_ask keys j in
  let auth_pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let nk_spend = Tzel.Keys.derive_nk_spend keys d_j in
  let nk_tag = Tzel.Keys.derive_nk_tag nk_spend in
  let auth_root = test_auth_root d_j auth_pub_seed in
  let (ek_v, dk_v) = Tzel.Kem.derive_view_keypair keys.view_root j in
  let (ek_d, dk_d) = Tzel.Kem.derive_detect_keypair keys.detect_root j in
  { Tzel.Keys.index = j; d_j; auth_root; auth_pub_seed; nk_tag; nk_spend; ask_j;
    ek_v; dk_v; ek_d; dk_d }

let test_key_auth_leaf_small_merkle () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let depth = 3 in
  let leaves = List.init (1 lsl depth) (fun i -> Tzel.Keys.auth_leaf_hash ask_j i) in
  let root = Tzel.Merkle.root_of_leaves ~depth leaves in
  let leaf = List.nth leaves 5 in
  let path = Tzel.Merkle.auth_path ~depth leaves 5 in
  Alcotest.(check bool) "root non-zero" true (not (Tzel.Felt.is_zero root));
  Alcotest.(check bool) "auth path verifies" true
    (Tzel.Merkle.verify_path ~depth leaf 5 path root)

let rec reduce_auth_tree pub_seed level start leaves =
  match leaves with
  | [leaf] -> leaf
  | _ ->
    let rec pair node_idx acc = function
      | [] -> List.rev acc
      | [left] -> List.rev (left :: acc)
      | left :: right :: rest ->
        let node =
          Tzel.Lms.auth_tree_node_hash pub_seed level
            ((start lsr (level + 1)) + node_idx)
            left right
        in
        pair (node_idx + 1) (node :: acc) rest
    in
    reduce_auth_tree pub_seed (level + 1) start (pair 0 [] leaves)

let recompute_auth_root_from_path pub_seed key_idx leaf path =
  let rec go level idx current = function
    | [] -> current
    | sibling :: rest ->
      let node_idx = idx lsr 1 in
      let parent =
        if idx land 1 = 0 then
          Tzel.Lms.auth_tree_node_hash pub_seed level node_idx current sibling
        else
          Tzel.Lms.auth_tree_node_hash pub_seed level node_idx sibling current
      in
      go (level + 1) (idx lsr 1) parent rest
  in
  go 0 key_idx leaf path

let test_key_lms_subtree_root_small_depth () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 17) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let depth = 4 in
  let leaves = List.init (1 lsl depth) (fun i -> Tzel.Keys.auth_leaf_hash ask_j i) in
  let manual_root = reduce_auth_tree pub_seed 0 0 leaves in
  let subtree_root = Tzel.Lms.subtree_root ask_j 0 depth in
  Alcotest.(check bool) "small lms root matches manual reduction" true
    (Tzel.Felt.equal manual_root subtree_root)

let test_key_lms_subtree_root_height_zero_is_leaf () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 18) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let key_idx = 7 in
  let leaf = Tzel.Keys.auth_leaf_hash ask_j key_idx in
  let subtree_root = Tzel.Lms.subtree_root ask_j key_idx 0 in
  Alcotest.(check bool) "height-0 subtree root is the auth leaf" true
    (Tzel.Felt.equal leaf subtree_root)

let test_key_lms_root_and_path_inner_small_depth () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 19) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let depth = 4 in
  for idx = 0 to (1 lsl depth) - 1 do
    let (root, path) = Tzel.Lms.root_and_path_inner ask_j 0 depth idx in
    let leaf = Tzel.Keys.auth_leaf_hash ask_j idx in
    let path = Option.get path in
    let recomputed = recompute_auth_root_from_path pub_seed idx leaf path in
    Alcotest.(check bool) (Printf.sprintf "lms path %d" idx) true
      (Tzel.Felt.equal root recomputed)
  done

let test_key_lms_root_and_path_inner_nonzero_start () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 21) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let start = 8 in
  let depth = 3 in
  for idx = start to start + (1 lsl depth) - 1 do
    let (root, path) = Tzel.Lms.root_and_path_inner ask_j start depth idx in
    let leaf = Tzel.Keys.auth_leaf_hash ask_j idx in
    let path = Option.get path in
    let recomputed = recompute_auth_root_from_path pub_seed idx leaf path in
    Alcotest.(check bool) (Printf.sprintf "offset lms path %d" idx) true
      (Tzel.Felt.equal root recomputed)
  done

let test_key_lms_root_and_path_inner_outside_subtree_returns_none () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 23) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let start = 8 in
  let depth = 3 in
  let target = 3 in
  let (root, path) = Tzel.Lms.root_and_path_inner ask_j start depth target in
  let subtree_root = Tzel.Lms.subtree_root ask_j start depth in
  Alcotest.(check bool) "outside-subtree query returns no path" true
    (Option.is_none path);
  Alcotest.(check bool) "outside-subtree root still matches subtree root" true
    (Tzel.Felt.equal root subtree_root)

let test_key_lms_subtree_root_nonzero_start () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 25) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let start = 8 in
  let depth = 3 in
  let leaves =
    List.init (1 lsl depth) (fun i -> Tzel.Keys.auth_leaf_hash ask_j (start + i))
  in
  let manual_root = reduce_auth_tree pub_seed 0 start leaves in
  let subtree_root = Tzel.Lms.subtree_root ask_j start depth in
  Alcotest.(check bool) "offset lms subtree root matches manual reduction" true
    (Tzel.Felt.equal manual_root subtree_root)

let test_key_lms_node_hash_domain_separation () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 29) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let other_seed = Tzel.Keys.derive_auth_pub_seed (Tzel.Keys.derive_ask keys 1) in
  let left = Tzel.Keys.auth_leaf_hash ask_j 0 in
  let right = Tzel.Keys.auth_leaf_hash ask_j 1 in
  let base = Tzel.Lms.auth_tree_node_hash pub_seed 0 0 left right in
  let diff_level = Tzel.Lms.auth_tree_node_hash pub_seed 1 0 left right in
  let diff_node = Tzel.Lms.auth_tree_node_hash pub_seed 0 1 left right in
  let diff_id = Tzel.Lms.auth_tree_node_hash other_seed 0 0 left right in
  let swapped = Tzel.Lms.auth_tree_node_hash pub_seed 0 0 right left in
  Alcotest.(check bool) "level participates" false (Tzel.Felt.equal base diff_level);
  Alcotest.(check bool) "node index participates" false (Tzel.Felt.equal base diff_node);
  Alcotest.(check bool) "identifier participates" false (Tzel.Felt.equal base diff_id);
  Alcotest.(check bool) "child order participates" false (Tzel.Felt.equal base swapped)

let test_key_lms_root_from_leaf_matches_small_subtree () =
  (* Climbing 3 levels from leaf 5 with auth_root_from_leaf's node
     numbering reaches the height-3 subtree root. *)
  let ask_j = Tzel.Felt.of_u64 11 in
  let pub_seed = Tzel.Keys.derive_auth_pub_seed ask_j in
  let id = Bytes.sub pub_seed 0 16 in
  let leaves = Array.init 8 (fun i -> Tzel.Keys.auth_leaf_hash ask_j i) in
  let l1 = Array.init 4 (fun i ->
    Tzel.Lms.auth_tree_node_hash pub_seed 0 i leaves.(2 * i) leaves.(2 * i + 1)) in
  let l2 = Array.init 2 (fun i ->
    Tzel.Lms.auth_tree_node_hash pub_seed 1 i l1.(2 * i) l1.(2 * i + 1)) in
  let l3 = Tzel.Lms.auth_tree_node_hash pub_seed 2 0 l2.(0) l2.(1) in
  Alcotest.(check bool) "subtree root" true
    (Tzel.Felt.equal l3 (Tzel.Lms.subtree_root ask_j 0 3));
  let node = ref (Tzel.Lms.auth_tree_size + 5) in
  let tmp = ref leaves.(5) in
  List.iter (fun sib ->
    tmp :=
      if !node land 1 = 1 then Tzel.Lms.interior_hash id (!node / 2) sib !tmp
      else Tzel.Lms.interior_hash id (!node / 2) !tmp sib;
    node := !node / 2) [leaves.(4); l1.(3); l2.(0)];
  Alcotest.(check bool) "heap numbering" true (Tzel.Felt.equal !tmp l3)

let test_owner_tag_binding () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr0 = derive_test_address keys 0 in
  let addr1 = derive_test_address keys 1 in
  let ot0 = Tzel.Keys.owner_tag addr0 in
  let ot1 = Tzel.Keys.owner_tag addr1 in
  Alcotest.(check bool) "different addresses -> different tags" false (Tzel.Felt.equal ot0 ot1)

let test_owner_tag_binds_root_and_pub_seed () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 101) in
  let addr = derive_test_address keys 0 in
  let base = Tzel.Keys.owner_tag addr in
  let diff_root =
    Tzel.Keys.owner_tag { addr with auth_root = Tzel.Hash.hash_tag "other-root" }
  in
  let diff_seed =
    Tzel.Keys.owner_tag
      { addr with auth_pub_seed = Tzel.Hash.hash_tag "other-auth-pub-seed" }
  in
  Alcotest.(check bool) "auth_root participates" false (Tzel.Felt.equal base diff_root);
  Alcotest.(check bool) "auth_pub_seed participates" false
    (Tzel.Felt.equal base diff_seed)

let test_key_full_depth_wrappers_trap () =
  enable_full_auth_rebuild_trap ();
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 303) in
  let ask_j = Tzel.Keys.derive_ask keys 0 in
  let check op f =
    expect_failure_contains op
      (Printf.sprintf "unexpected full depth-15 LMS auth-tree rebuild via %s" op)
      f
  in
  check "build_auth_tree" (fun () -> ignore (Tzel.Keys.build_auth_tree ask_j));
  check "auth_tree_path" (fun () -> ignore (Tzel.Keys.auth_tree_path ask_j 0));
  check "auth_root_and_path" (fun () -> ignore (Tzel.Keys.auth_root_and_path ask_j 0));
  check "derive_address" (fun () -> ignore (Tzel.Keys.derive_address keys 0))

let test_key_to_payment_address () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let addr = derive_test_address keys 0 in
  let pa = Tzel.Keys.to_payment_address addr in
  Alcotest.(check bool) "d_j" true (Tzel.Felt.equal addr.d_j pa.pa_d_j);
  Alcotest.(check bool) "auth_root" true (Tzel.Felt.equal addr.auth_root pa.pa_auth_root);
  Alcotest.(check bool) "auth_pub_seed" true (Tzel.Felt.equal addr.auth_pub_seed pa.pa_auth_pub_seed);
  Alcotest.(check bool) "nk_tag" true (Tzel.Felt.equal addr.nk_tag pa.pa_nk_tag);
  Alcotest.(check bool) "ek_v" true (Bytes.equal addr.ek_v pa.pa_ek_v);
  Alcotest.(check bool) "ek_d" true (Bytes.equal addr.ek_d pa.pa_ek_d)

let test_key_address_multiple_indices () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 7) in
  let addr0 = derive_test_address keys 0 in
  let addr1 = derive_test_address keys 1 in
  Alcotest.(check bool) "different d_j" false (Tzel.Felt.equal addr0.d_j addr1.d_j);
  Alcotest.(check bool) "different auth_root" false
    (Tzel.Felt.equal addr0.auth_root addr1.auth_root);
  Alcotest.(check bool) "different nk_tag" false (Tzel.Felt.equal addr0.nk_tag addr1.nk_tag)

(* ══════════════════════════════════════════════════════════════════════
   Note
   ══════════════════════════════════════════════════════════════════════ *)

let test_note_commitment () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let rseed = Tzel.Felt.of_u64 777 in
  let note = Tzel.Note.create addr 1000L rseed in
  Alcotest.(check bool) "cm non-zero" true (not (Tzel.Felt.is_zero note.cm))

let test_note_determinism () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let rseed = Tzel.Felt.of_u64 777 in
  let owner_tag1 = Tzel.Keys.owner_tag addr in
  let owner_tag2 = Tzel.Keys.owner_tag addr in
  Alcotest.(check bool) "owner_tag deterministic" true
    (Tzel.Felt.equal owner_tag1 owner_tag2);
  let expected_rcm = Tzel.Hash.derive_rcm rseed in
  let n1 = Tzel.Note.create addr 1000L rseed in
  Alcotest.(check bool) "note stores rcm" true
    (Tzel.Felt.equal expected_rcm n1.rcm);
  Alcotest.(check bool) "note stores owner_tag" true
    (Tzel.Felt.equal owner_tag1 n1.owner_tag);
  let trailer = Bytes.create 16 in
  Bytes.set_int64_le trailer 0 1000L;
  Bytes.blit_string "tzelCMMT" 0 trailer 8 8;
  let explicit_cm =
    Tzel.Keccak.keccak256
      (Bytes.concat Bytes.empty
         [addr.d_j; Tzel.Felt.zero (* ASSET_TEZ *); n1.rcm; owner_tag1; trailer]) in
  Alcotest.(check bool) "explicit current-layout cm matches note" true
    (Tzel.Felt.equal explicit_cm n1.cm);
  let manual_cm =
    Tzel.Hash.hash_commit addr.d_j 1000L Tzel.Felt.zero n1.rcm owner_tag1
  in
  Alcotest.(check bool) "manual cm matches note" true
    (Tzel.Felt.equal manual_cm n1.cm);
  let n2 = Tzel.Note.create addr 1000L rseed in
  Alcotest.(check bool) "cm deterministic" true (Tzel.Felt.equal n1.cm n2.cm);
  Alcotest.(check bool) "rcm deterministic" true (Tzel.Felt.equal n1.rcm n2.rcm)

let test_note_nullifier () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let rseed = Tzel.Felt.of_u64 777 in
  let note = Tzel.Note.create addr 1000L rseed in
  let nf0 = Tzel.Note.nullifier addr.nk_spend note.cm 0 in
  let nf1 = Tzel.Note.nullifier addr.nk_spend note.cm 1 in
  Alcotest.(check bool) "nf non-zero" true (not (Tzel.Felt.is_zero nf0));
  Alcotest.(check bool) "different pos -> different nf" false (Tzel.Felt.equal nf0 nf1)

let test_note_create_from_parts () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let rseed = Tzel.Felt.of_u64 777 in
  let n1 = Tzel.Note.create addr 1000L rseed in
  let n2 = Tzel.Note.create_from_parts
    ~d_j:addr.d_j ~auth_root:addr.auth_root ~auth_pub_seed:addr.auth_pub_seed ~nk_tag:addr.nk_tag
    ~v:1000L ~rseed () in
  Alcotest.(check bool) "create matches create_from_parts" true
    (Tzel.Felt.equal n1.cm n2.cm)

let test_note_different_values () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let rseed = Tzel.Felt.of_u64 777 in
  let n1 = Tzel.Note.create addr 1000L rseed in
  let n2 = Tzel.Note.create addr 2000L rseed in
  Alcotest.(check bool) "different v -> different cm" false (Tzel.Felt.equal n1.cm n2.cm)

let test_note_different_rseed () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let n1 = Tzel.Note.create addr 1000L (Tzel.Felt.of_u64 1) in
  let n2 = Tzel.Note.create addr 1000L (Tzel.Felt.of_u64 2) in
  Alcotest.(check bool) "different rseed -> different cm" false (Tzel.Felt.equal n1.cm n2.cm)

let test_note_zero_value () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let note = Tzel.Note.create addr 0L (Tzel.Felt.of_u64 1) in
  Alcotest.(check bool) "zero value note has cm" true (not (Tzel.Felt.is_zero note.cm))

let test_note_nullifier_different_nk_spend () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 99) in
  let addr = derive_test_address keys 0 in
  let note = Tzel.Note.create addr 1000L (Tzel.Felt.of_u64 1) in
  let nf1 = Tzel.Note.nullifier addr.nk_spend note.cm 0 in
  let fake_nk = Tzel.Felt.of_u64 999 in
  let nf2 = Tzel.Note.nullifier fake_nk note.cm 0 in
  Alcotest.(check bool) "different nk_spend -> different nf" false (Tzel.Felt.equal nf1 nf2)

(* ══════════════════════════════════════════════════════════════════════
   Transaction
   ══════════════════════════════════════════════════════════════════════ *)

let test_sighash_transfer () =
  let pub : Tzel.Transaction.transfer_public = {
    cm_4 = Tzel.Felt.zero; memo_ct_hash_4 = Tzel.Felt.zero;
    auth_domain = Tzel.Felt.of_u64 1;
    root = Tzel.Hash.hash_tag "root";
    nullifiers = [Tzel.Hash.hash_tag "nf0"];
    fee = 100L;
    cm_1 = Tzel.Hash.hash_tag "cm1";
    cm_2 = Tzel.Hash.hash_tag "cm2";
    cm_3 = Tzel.Hash.hash_tag "cm3";
    memo_ct_hash_1 = Tzel.Hash.hash_tag "mh1";
    memo_ct_hash_2 = Tzel.Hash.hash_tag "mh2";
    memo_ct_hash_3 = Tzel.Hash.hash_tag "mh3";
  } in
  let sh = Tzel.Transaction.transfer_sighash pub in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero sh))

let test_sighash_unshield () =
  let pub : Tzel.Transaction.unshield_public = {
    asset_pub = Tzel.Felt.zero; cm_change_2 = Tzel.Felt.zero; memo_ct_hash_change_2 = Tzel.Felt.zero;
    auth_domain = Tzel.Felt.of_u64 1;
    root = Tzel.Hash.hash_tag "root";
    nullifiers = [Tzel.Hash.hash_tag "nf0"];
    v_pub = 5000L;
    fee = 100L;
    recipient_id = Tzel.Hash.account_id "bob";
    cm_change = Tzel.Hash.hash_tag "cm_c";
    memo_ct_hash_change = Tzel.Hash.hash_tag "mh_c";
    cm_fee = Tzel.Hash.hash_tag "cm_f";
    memo_ct_hash_fee = Tzel.Hash.hash_tag "mh_f";
  } in
  let sh = Tzel.Transaction.unshield_sighash pub in
  Alcotest.(check bool) "non-zero" true (not (Tzel.Felt.is_zero sh))

let test_sighash_transfer_unshield_distinct () =
  let common_root = Tzel.Hash.hash_tag "root" in
  let common_nf = [Tzel.Hash.hash_tag "nf0"] in
  let tpub : Tzel.Transaction.transfer_public = {
    cm_4 = Tzel.Felt.zero; memo_ct_hash_4 = Tzel.Felt.zero;
    auth_domain = Tzel.Felt.of_u64 1;
    root = common_root; nullifiers = common_nf;
    fee = 0L;
    cm_1 = Tzel.Felt.zero; cm_2 = Tzel.Felt.zero; cm_3 = Tzel.Felt.zero;
    memo_ct_hash_1 = Tzel.Felt.zero;
    memo_ct_hash_2 = Tzel.Felt.zero;
    memo_ct_hash_3 = Tzel.Felt.zero;
  } in
  let upub : Tzel.Transaction.unshield_public = {
    asset_pub = Tzel.Felt.zero; cm_change_2 = Tzel.Felt.zero; memo_ct_hash_change_2 = Tzel.Felt.zero;
    auth_domain = Tzel.Felt.of_u64 1;
    root = common_root; nullifiers = common_nf;
    v_pub = 0L; fee = 0L; recipient_id = Tzel.Felt.zero;
    cm_change = Tzel.Felt.zero; memo_ct_hash_change = Tzel.Felt.zero;
    cm_fee = Tzel.Felt.zero; memo_ct_hash_fee = Tzel.Felt.zero;
  } in
  let sh_t = Tzel.Transaction.transfer_sighash tpub in
  let sh_u = Tzel.Transaction.unshield_sighash upub in
  Alcotest.(check bool) "transfer != unshield sighash (type tag)" false
    (Tzel.Felt.equal sh_t sh_u)

(* Cross-impl conformance: the OCaml port's per-flow sighashes must be
   byte-identical to the Rust kernel's core::{shield,transfer,unshield}_sighash.
   These golden constants are the SAME ones asserted in
   services/tzel/src/interop_scenario.rs::test_sighash_golden_matches_core
   (computed from the Rust, over the Keccak hash layer of
   circuit/HASHES.md). A dropped or reordered field on the OCaml side
   changes the hash and fails here. (The accounting-only cross-impl interop cannot catch a
   sighash field-set drift, which is why this dedicated test exists.) *)
let test_sighash_matches_rust_core_golden () =
  let f n = Tzel.Felt.of_u64 n in
  let sh = Tzel.Transaction.shield_sighash
    ~auth_domain:(f 1) ~pubkey_hash:(f 2) ~v_pub:10L ~fee:3L ~producer_fee:4L
    ~cm_new:(f 5) ~cm_producer:(f 6)
    ~memo_ct_hash:(f 7) ~producer_memo_ct_hash:(f 8) ~asset_new:(f 0) in
  Alcotest.(check string) "shield sighash == Rust core golden"
    "2d94dbd7cd99d7135304f62ae79989f346dc4a4cd64bc9020b55a7e9573425fc"
    (Tzel.Felt.to_hex sh);
  let tr = Tzel.Transaction.transfer_sighash {
    auth_domain = f 1; root = f 2; nullifiers = [f 3]; fee = 4L;
    cm_1 = f 5; cm_2 = f 6; cm_3 = f 0; cm_4 = f 7;
    memo_ct_hash_1 = f 8; memo_ct_hash_2 = f 9;
    memo_ct_hash_3 = f 0; memo_ct_hash_4 = f 10;
  } in
  Alcotest.(check string) "transfer sighash == Rust core golden"
    "68a1b766f86ca4dea8677ff5b222767af02fe8ed3b555608553670cef57d6456"
    (Tzel.Felt.to_hex tr);
  let un = Tzel.Transaction.unshield_sighash {
    auth_domain = f 1; root = f 2; nullifiers = [f 3]; v_pub = 10L;
    asset_pub = f 0; fee = 4L; recipient_id = f 5;
    cm_change = f 6; memo_ct_hash_change = f 7;
    cm_change_2 = f 0; memo_ct_hash_change_2 = f 0;
    cm_fee = f 8; memo_ct_hash_fee = f 9;
  } in
  Alcotest.(check string) "unshield sighash == Rust core golden"
    "ab1f2f0af32e116b96b770e012bfe4bfd08da634e2eb3e3db1a211da40304c47"
    (Tzel.Felt.to_hex un);
  (* Multiasset: a shield whose recipient note carries a real FA2 asset_id
     (the producer's note is always tez). Pins the nonzero asset_new so
     the FA2 shield sighash is byte-identical to Rust core. *)
  let fa2 = Tzel.Asset_registry.derive_asset_id "KT1BuEZtb68c1Q4yjtckcNjGELqWt56Xyesc" in
  let sh_fa2 = Tzel.Transaction.shield_sighash
    ~auth_domain:(f 1) ~pubkey_hash:(f 2) ~v_pub:10L ~fee:3L ~producer_fee:4L
    ~cm_new:(f 5) ~cm_producer:(f 6)
    ~memo_ct_hash:(f 7) ~producer_memo_ct_hash:(f 8) ~asset_new:fa2 in
  Alcotest.(check string) "FA2 shield sighash == Rust core golden"
    "0a227610b232c287bd8f57ac92e2daf853cd4fde718e091ee81693b0d4295148"
    (Tzel.Felt.to_hex sh_fa2);
  (* A note commitment binding a nonzero FA2 asset tag. The tez protocol
     vectors only cover asset = ASSET_TEZ (zero); this pins the FA2
     commitment so hash_commit is verified byte-identical for FA2 notes. *)
  let cm_fa2 = Tzel.Hash.hash_commit (f 1) 10L fa2 (f 2) (f 3) in
  Alcotest.(check string) "FA2 commitment == Rust core golden"
    "d24fec445f7ddeec486a37c7e4e3c93cc45ad8fd5cbef7f2ddab125afd8d9a03"
    (Tzel.Felt.to_hex cm_fa2)

let test_build_shield () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let alice = derive_test_address keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 777) in
  let producer = derive_test_address producer_keys 0 in
  let rseed = Tzel.Felt.of_u64 555 in
  let producer_rseed = Tzel.Felt.of_u64 999 in
  let mch = Tzel.Hash.hash_tag "mh" in
  let prod_mch = Tzel.Hash.hash_tag "prod-mh" in
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let blind = Tzel.Hash.hash_tag "test-blind" in
  let pubkey_hash =
    Tzel.Transaction.deposit_pubkey_hash
      ~auth_domain ~auth_root:alice.auth_root
      ~auth_pub_seed:alice.auth_pub_seed ~blind
  in
  let (pub, note, prod_note) = Tzel.Transaction.build_shield
    ~auth_domain ~pubkey_hash
    ~recipient:alice ~v_pub:5000L ~fee:100L ~producer_fee:1L
    ~rseed ~memo_ct_hash:mch
    ~producer ~producer_rseed ~producer_memo_ct_hash:prod_mch () in
  Alcotest.(check bool) "cm_new matches" true (Tzel.Felt.equal pub.cm_new note.cm);
  Alcotest.(check bool) "cm_producer matches" true
    (Tzel.Felt.equal pub.cm_producer prod_note.cm);
  Alcotest.(check int64) "v_pub" 5000L pub.v_pub;
  Alcotest.(check int64) "fee" 100L pub.fee;
  Alcotest.(check int64) "producer_fee" 1L pub.producer_fee;
  Alcotest.(check bool) "pubkey_hash threaded through" true
    (Tzel.Felt.equal pubkey_hash pub.pubkey_hash)

let test_build_output () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let addr = derive_test_address keys 0 in
  let rseed = Tzel.Felt.of_u64 555 in
  let note = Tzel.Transaction.build_output
    ~d_j:addr.d_j ~auth_root:addr.auth_root ~auth_pub_seed:addr.auth_pub_seed ~nk_tag:addr.nk_tag
    ~v:1000L ~rseed () in
  Alcotest.(check bool) "cm non-zero" true (not (Tzel.Felt.is_zero note.cm))

let test_build_transfer_public () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let addr = derive_test_address keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let rseed = Tzel.Felt.of_u64 555 in
  let out1 = Tzel.Transaction.build_output
    ~d_j:addr.d_j ~auth_root:addr.auth_root ~auth_pub_seed:addr.auth_pub_seed ~nk_tag:addr.nk_tag
    ~v:600L ~rseed () in
  let out2 = Tzel.Transaction.build_output
    ~d_j:addr.d_j ~auth_root:addr.auth_root ~auth_pub_seed:addr.auth_pub_seed ~nk_tag:addr.nk_tag
    ~v:400L ~rseed:(Tzel.Felt.of_u64 666) () in
  let out3 = Tzel.Transaction.build_output
    ~d_j:producer.d_j ~auth_root:producer.auth_root
    ~auth_pub_seed:producer.auth_pub_seed ~nk_tag:producer.nk_tag
    ~v:1L ~rseed:(Tzel.Felt.of_u64 777) () in
  (* slot 3 (change_2): zero-value tez change note, as the Rust wallet
     emits for single-asset transfers *)
  let change_2 = Tzel.Transaction.build_output
    ~d_j:addr.d_j ~auth_root:addr.auth_root ~auth_pub_seed:addr.auth_pub_seed ~nk_tag:addr.nk_tag
    ~v:0L ~rseed:(Tzel.Felt.of_u64 888) () in
  let auth_domain = Tzel.Felt.of_u64 1 in
  let root = Tzel.Hash.hash_tag "root" in
  let nfs = [Tzel.Hash.hash_tag "nf0"] in
  let mh n = Tzel.Hash.hash_tag (Printf.sprintf "mh%d" n) in
  let (pub, sighash) = Tzel.Transaction.build_transfer_public
    ~auth_domain ~root ~nullifiers:nfs ~fee:100L
    ~out1 ~out2 ~out3:change_2 ~out4:out3
    ~memo_ct_hash_1:(mh 1) ~memo_ct_hash_2:(mh 2)
    ~memo_ct_hash_3:(mh 3) ~memo_ct_hash_4:(mh 4) in
  Alcotest.(check bool) "cm_1 (recipient) matches" true (Tzel.Felt.equal pub.cm_1 out1.cm);
  Alcotest.(check bool) "cm_2 (change_1) matches" true (Tzel.Felt.equal pub.cm_2 out2.cm);
  Alcotest.(check bool) "cm_3 (change_2) matches" true (Tzel.Felt.equal pub.cm_3 change_2.cm);
  Alcotest.(check bool) "cm_3 (change_2) is a real note" false (Tzel.Felt.is_zero pub.cm_3);
  Alcotest.(check bool) "cm_4 (producer) matches" true (Tzel.Felt.equal pub.cm_4 out3.cm);
  Alcotest.(check bool) "memo slots in order" true
    (List.for_all2 Tzel.Felt.equal
       [pub.memo_ct_hash_1; pub.memo_ct_hash_2; pub.memo_ct_hash_3; pub.memo_ct_hash_4]
       [mh 1; mh 2; mh 3; mh 4]);
  Alcotest.(check int64) "fee" 100L pub.fee;
  Alcotest.(check bool) "sighash non-zero" true (not (Tzel.Felt.is_zero sighash))

let test_build_unshield_public () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let addr = derive_test_address keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let change = Tzel.Transaction.build_output
    ~d_j:addr.d_j ~auth_root:addr.auth_root ~auth_pub_seed:addr.auth_pub_seed ~nk_tag:addr.nk_tag
    ~v:200L ~rseed:(Tzel.Felt.of_u64 888) () in
  let fee_note = Tzel.Transaction.build_output
    ~d_j:producer.d_j ~auth_root:producer.auth_root
    ~auth_pub_seed:producer.auth_pub_seed ~nk_tag:producer.nk_tag
    ~v:1L ~rseed:(Tzel.Felt.of_u64 999) () in
  let (pub, sighash) = Tzel.Transaction.build_unshield_public
    ~auth_domain:(Tzel.Felt.of_u64 1)
    ~root:(Tzel.Hash.hash_tag "root")
    ~nullifiers:[Tzel.Hash.hash_tag "nf0"]
    ~v_pub:800L ~fee:100L ~recipient_string:"bob"
    ~change_note:(Some change) ~memo_ct_hash_change:Tzel.Felt.zero
    ~fee_note ~memo_ct_hash_fee:Tzel.Felt.zero () in
  Alcotest.(check bool) "cm_change matches" true (Tzel.Felt.equal pub.cm_change change.cm);
  Alcotest.(check bool) "cm_fee matches" true (Tzel.Felt.equal pub.cm_fee fee_note.cm);
  Alcotest.(check int64) "fee" 100L pub.fee;
  Alcotest.(check bool) "sighash non-zero" true (not (Tzel.Felt.is_zero sighash));
  Alcotest.(check bool) "recipient_id" true
    (Tzel.Felt.equal (Tzel.Hash.account_id "bob") pub.recipient_id)

let test_build_unshield_no_change () =
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let fee_note = Tzel.Transaction.build_output
    ~d_j:producer.d_j ~auth_root:producer.auth_root
    ~auth_pub_seed:producer.auth_pub_seed ~nk_tag:producer.nk_tag
    ~v:1L ~rseed:(Tzel.Felt.of_u64 999) () in
  let (pub, _) = Tzel.Transaction.build_unshield_public
    ~auth_domain:(Tzel.Felt.of_u64 1)
    ~root:(Tzel.Hash.hash_tag "root")
    ~nullifiers:[Tzel.Hash.hash_tag "nf0"]
    ~v_pub:1000L ~fee:100L ~recipient_string:"bob"
    ~change_note:None ~memo_ct_hash_change:Tzel.Felt.zero
    ~fee_note ~memo_ct_hash_fee:Tzel.Felt.zero () in
  Alcotest.(check bool) "cm_change is zero" true (Tzel.Felt.is_zero pub.cm_change);
  Alcotest.(check bool) "mh_change is zero" true (Tzel.Felt.is_zero pub.memo_ct_hash_change);
  Alcotest.(check bool) "cm_fee matches" true (Tzel.Felt.equal pub.cm_fee fee_note.cm)

let test_sign_verify_inputs () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let addr = derive_test_address keys 0 in
  let rseed = Tzel.Felt.of_u64 555 in
  let note = Tzel.Note.create addr 1000L rseed in
  let sighash = Tzel.Hash.hash_tag "test-sighash" in
  let input : Tzel.Transaction.spend_input = {
    note; pos = 0; nk_spend = addr.nk_spend;
    auth_root = addr.auth_root; auth_pub_seed = addr.auth_pub_seed; ask_j = addr.ask_j;
    key_idx = 0; commitment_path = [||];
  } in
  let signed = Tzel.Transaction.sign_inputs [input] sighash in
  let (_, sig_vals) = List.hd signed in
  Alcotest.(check bool) "signature verifies" true
    (Tzel.Transaction.verify_input_sig input sig_vals sighash)

let test_sign_wrong_sighash () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let addr = derive_test_address keys 0 in
  let note = Tzel.Note.create addr 1000L (Tzel.Felt.of_u64 1) in
  let input : Tzel.Transaction.spend_input = {
    note; pos = 0; nk_spend = addr.nk_spend;
    auth_root = addr.auth_root; auth_pub_seed = addr.auth_pub_seed; ask_j = addr.ask_j;
    key_idx = 0; commitment_path = [||];
  } in
  let signed = Tzel.Transaction.sign_inputs [input] (Tzel.Hash.hash_tag "real") in
  let (_, sig_vals) = List.hd signed in
  Alcotest.(check bool) "wrong sighash rejects" false
    (Tzel.Transaction.verify_input_sig input sig_vals (Tzel.Hash.hash_tag "fake"))

(* ══════════════════════════════════════════════════════════════════════
   Detection & Crypto
   ══════════════════════════════════════════════════════════════════════ *)

let test_chacha20_roundtrip () =
  let key = Tzel.Blake2s.hash_string "test-key" in
  let key_obj = Mirage_crypto.Chacha20.of_secret (Bytes.to_string key) in
  let nonce = String.make 12 '\x00' in
  let plaintext = "hello world 1234" in
  let ct = Mirage_crypto.Chacha20.authenticate_encrypt ~key:key_obj ~nonce plaintext in
  let pt = Mirage_crypto.Chacha20.authenticate_decrypt ~key:key_obj ~nonce ct in
  Alcotest.(check (option string)) "chacha20 roundtrip" (Some plaintext) pt

let test_detection_tag () =
  let ss = Tzel.Blake2s.hash_string "shared-secret" in
  let tag = Tzel.Detection.compute_tag ss in
  Alcotest.(check bool) "tag in range" true
    (tag >= 0 && tag < (1 lsl Tzel.Detection.detection_precision))

let test_detection_tag_deterministic () =
  let ss = Tzel.Blake2s.hash_string "shared-secret" in
  let t1 = Tzel.Detection.compute_tag ss in
  let t2 = Tzel.Detection.compute_tag ss in
  Alcotest.(check int) "tag deterministic" t1 t2

let test_memo_encode_decode () =
  let v = 42000L in
  let rseed = Tzel.Felt.of_u64 999 in
  let memo = Tzel.Detection.text_memo "Payment for invoice #42" in
  let pt = Tzel.Detection.encode_plaintext v rseed memo in
  Alcotest.(check int) "plaintext size" Tzel.Detection.plaintext_size (Bytes.length pt);
  let (v', rseed', memo') = Option.get (Tzel.Detection.decode_plaintext pt) in
  Alcotest.(check int64) "value" v v';
  Alcotest.(check bool) "rseed" true (Bytes.equal rseed rseed');
  Alcotest.(check bool) "memo" true (Bytes.equal memo memo')

let test_memo_encode_decode_zero () =
  let v = 0L in
  let rseed = Tzel.Felt.zero in
  let memo = Tzel.Detection.no_memo () in
  let pt = Tzel.Detection.encode_plaintext v rseed memo in
  let (v', rseed', memo') = Option.get (Tzel.Detection.decode_plaintext pt) in
  Alcotest.(check int64) "value zero" 0L v';
  Alcotest.(check bool) "rseed zero" true (Tzel.Felt.is_zero rseed');
  Alcotest.(check int) "memo marker" 0xF6 (Bytes.get_uint8 memo' 0)

let test_memo_encode_max_value () =
  let v = Int64.max_int in
  let rseed = Tzel.Felt.of_u64 1 in
  let memo = Tzel.Detection.no_memo () in
  let pt = Tzel.Detection.encode_plaintext v rseed memo in
  let (v', _, _) = Option.get (Tzel.Detection.decode_plaintext pt) in
  Alcotest.(check int64) "max value roundtrip" v v'

let test_no_memo () =
  let m = Tzel.Detection.no_memo () in
  Alcotest.(check int) "size" 1024 (Bytes.length m);
  Alcotest.(check int) "marker" 0xF6 (Bytes.get_uint8 m 0);
  for i = 1 to 1023 do
    Alcotest.(check int) (Printf.sprintf "zero byte %d" i) 0 (Bytes.get_uint8 m i)
  done

let test_text_memo_padding () =
  let m = Tzel.Detection.text_memo "hi" in
  Alcotest.(check int) "size" 1024 (Bytes.length m);
  Alcotest.(check int) "byte 0" (Char.code 'h') (Bytes.get_uint8 m 0);
  Alcotest.(check int) "byte 1" (Char.code 'i') (Bytes.get_uint8 m 1);
  Alcotest.(check int) "byte 2 zero" 0 (Bytes.get_uint8 m 2)

let test_kem_seed_derivation () =
  let view_root = Tzel.Hash.hash_tag "test-view-root" in
  let detect_root = Tzel.Hash.hash_tag "test-detect-root" in
  let vs = Tzel.Kem.derive_view_seed view_root 0 in
  let ds = Tzel.Kem.derive_detect_seed detect_root 0 in
  Alcotest.(check int) "view seed length" 88 (Bytes.length vs);
  Alcotest.(check int) "detect seed length" 88 (Bytes.length ds);
  let vs2 = Tzel.Kem.derive_view_seed view_root 1 in
  Alcotest.(check bool) "different index -> different seed" true
    (not (Bytes.equal vs vs2))

let test_kem_keygen_deterministic () =
  let seed = Bytes.make 88 '\x42' in
  let (ek1, dk1) = Tzel.Kem.keygen_det seed in
  let (ek2, dk2) = Tzel.Kem.keygen_det seed in
  Alcotest.(check int) "ek size" 15632 (Bytes.length ek1);
  Alcotest.(check int) "dk size" 31296 (Bytes.length dk1);
  Alcotest.(check bool) "ek deterministic" true (Bytes.equal ek1 ek2);
  Alcotest.(check bool) "dk deterministic" true (Bytes.equal dk1 dk2);
  let seed2 = Bytes.make 88 '\x43' in
  let (ek3, _) = Tzel.Kem.keygen_det seed2 in
  Alcotest.(check bool) "different seed -> different ek" true
    (not (Bytes.equal ek1 ek3))

let test_kem_encaps_decaps () =
  let seed = Bytes.make 88 '\x99' in
  let (ek, dk) = Tzel.Kem.keygen_det seed in
  let (ss1, ct) = Tzel.Kem.encaps ek in
  let ss2 = Result.get_ok (Tzel.Kem.decaps dk ct) in
  Alcotest.(check int) "ss size" 24 (Bytes.length ss1);
  Alcotest.(check int) "ct size" 15792 (Bytes.length ct);
  Alcotest.(check bool) "encaps/decaps roundtrip" true (Bytes.equal ss1 ss2)

let test_kem_encaps_derand () =
  let seed = Bytes.make 88 '\xAA' in
  let (ek, dk) = Tzel.Kem.keygen_det seed in
  let coins = Bytes.make 32 '\xBB' in
  let (ss1, ct1) = Tzel.Kem.encaps_derand ek coins in
  let (ss2, ct2) = Tzel.Kem.encaps_derand ek coins in
  Alcotest.(check bool) "derand ss deterministic" true (Bytes.equal ss1 ss2);
  Alcotest.(check bool) "derand ct deterministic" true (Bytes.equal ct1 ct2);
  let ss3 = Result.get_ok (Tzel.Kem.decaps dk ct1) in
  Alcotest.(check bool) "derand decaps" true (Bytes.equal ss1 ss3)

let test_kem_implicit_rejection () =
  let (ek, dk) = Tzel.Kem.keygen_det (Bytes.make 88 '\x05') in
  let (ss, ct) = Tzel.Kem.encaps_derand ek (Bytes.make 32 '\x02') in
  let bad = Bytes.copy ct in
  Bytes.set_uint8 bad 100 (Bytes.get_uint8 bad 100 lxor 1);
  let ss_bad = Result.get_ok (Tzel.Kem.decaps dk bad) in
  Alcotest.(check int) "rejected ss size" 24 (Bytes.length ss_bad);
  Alcotest.(check bool) "tampered ct -> unrelated ss" true (not (Bytes.equal ss ss_bad))

(* First three entries of the official FrodoKEM-976-SHAKE KAT file
   (PQCkemKAT_31296_shake.rsp, microsoft/PQCrypto-LWEKE). [keygen] and
   [coins] are the KAT DRBG outputs for each entry's seed; pk/sk/ct are
   pinned by unkeyed BLAKE2s-256. Same vectors as core/src/kem.rs. *)
let test_kem_official_kat () =
  let kats = [
    ("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2db505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a3e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa",
     "ee716762c15e3b72aa7650a63b9a510040b03c0fe70475c0463bbc45a0ba5b7980dd46eef82fb062035077d042f306bb6391040e0dd965f1fda9d183ca9fccb48fc010b184ab0033",
     "acc7ceb38b651bad0006b605255a10441a52c94fd0db9e0e6a595e0067ff829c",
     "f0a9ded6219b4846b3b023e6327a86f83008e806bf0a6e2966c0c247a8c049cc",
     "dee7835d1023f72b8825070723129c9dc2e8c1c075477b4208c2ed41e906834a",
     "5b6e5a69a3d5f8e75eea3a6e95595ed0278da55b8b373142");
    ("d60b93492a1d8c1c7ba6fc0b733137f3406cee8110a93f170e7a78658af326d9588522d326e7f105f11c4e8d97e119e193af42dc28409f4f7572ada538b52c1f3d5002e4ee109bf1180b888e06209ca3d0117516617f46b3",
     "1b173c1d5cd430851e4e35b198537f51b3fd7ae44ebea860f024d6ad7d4cd4ccfd202fe068b9326f0cff10230dd79662547f323ecd60b0bd38719903747a73609652a98ce7e84973",
     "e0eead29036f53d1a560cea1b2a89fc1d2c2b4c7781bda4df131fd07a1870a4b",
     "c7b0db9557e4409d86e4075424fe7ae133289cdaae2ac828bf7f797ab0ab04d3",
     "cf6dc7ac288e20d30269205ec49b5841bbb703b3236230defaaa715b6b3cce13",
     "42955e28b1a8b344bb274b50f579724f18d343c77254e5c1");
    ("4b622de1350119c45a9f2e2ef3dc5df50a759d138cdfbd64c81cc7cc2f513345d5a45a4ced06403c5557e87113cb30ea3dc2f39481734de9e18bcbfbecc6719f137746e7455652af6fb764833242f064faaadd993b49fe63",
     "f083b6f2b057e36504c6281ee1a2c283819fb30d2d375ce73127d82fbdde795a88b19fdf32452f88979c1d9350c56fd4a36ec665d29fa6fc191b9f98cf3a65fd6a93acb8088c9d07",
     "2780b1c80e69231ef1b8dfe164c0ba8545ef5a37afa307fd8a9c0e49ce64444c",
     "d25323f8e22d3d71e809e652fec33182c425ca726990aa24e0de94a87fdf0d51",
     "bc57885a463993eecb24cbe86cdb663a1b9000f2a7995127a2b896d4b370131f",
     "51c991e2a4a25b9b6cfc14ee318c2c83acc74121764254f0");
  ] in
  let b2s b = hex_of_bytes (Tzel.Blake2s.hash b) in
  List.iteri (fun i (keygen, coins, pk_h, sk_h, ct_h, ss_hex) ->
      let name s = Printf.sprintf "kat[%d] %s" i s in
      let (ek, dk) = Tzel.Kem.keygen_det (bytes_of_hex keygen) in
      let (ss, ct) = Tzel.Kem.encaps_with_coins ek (bytes_of_hex coins) in
      Alcotest.(check string) (name "pk") pk_h (b2s ek);
      Alcotest.(check string) (name "sk") sk_h (b2s dk);
      Alcotest.(check string) (name "ct") ct_h (b2s ct);
      Alcotest.(check string) (name "ss") ss_hex (hex_of_bytes ss);
      Alcotest.(check string) (name "decaps") ss_hex (hex_of_bytes (Result.get_ok (Tzel.Kem.decaps dk ct))))
    kats

let test_kem_derive_keypairs () =
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 42) in
  let (ek_v, dk_v) = Tzel.Kem.derive_view_keypair keys.view_root 0 in
  let (ek_d, dk_d) = Tzel.Kem.derive_detect_keypair keys.detect_root 0 in
  Alcotest.(check int) "view ek size" 15632 (Bytes.length ek_v);
  Alcotest.(check int) "detect ek size" 15632 (Bytes.length ek_d);
  let (ss_v, ct_v) = Tzel.Kem.encaps ek_v in
  Alcotest.(check bool) "view roundtrip" true
    (Bytes.equal ss_v (Result.get_ok (Tzel.Kem.decaps dk_v ct_v)));
  let (ss_d, ct_d) = Tzel.Kem.encaps ek_d in
  Alcotest.(check bool) "detect roundtrip" true
    (Bytes.equal ss_d (Result.get_ok (Tzel.Kem.decaps dk_d ct_d)))

let test_full_note_encrypt_decrypt () =
  let bob_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let bob_addr = derive_test_address bob_keys 0 in
  let v = 42000L in
  let rseed = Tzel.Felt.of_u64 555 in
  let memo = Tzel.Detection.text_memo "Payment for invoice #42" in
  let enc = Tzel.Detection.encrypt_note
    ~ek_v:bob_addr.ek_v ~ek_d:bob_addr.ek_d ~v ~rseed ~memo in
  match Tzel.Detection.decrypt_note ~dk_v:bob_addr.dk_v enc with
  | None -> Alcotest.fail "decryption failed"
  | Some (v', rseed', memo') ->
    Alcotest.(check int64) "value" v v';
    Alcotest.(check bool) "rseed" true (Bytes.equal rseed rseed');
    Alcotest.(check bool) "memo" true (Bytes.equal memo memo')

let test_detection_check () =
  let bob_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 300) in
  let bob_addr = derive_test_address bob_keys 0 in
  let enc = Tzel.Detection.encrypt_note
    ~ek_v:bob_addr.ek_v ~ek_d:bob_addr.ek_d
    ~v:1000L ~rseed:(Tzel.Felt.of_u64 888)
    ~memo:(Tzel.Detection.no_memo ()) in
  let tag_ok = Tzel.Detection.check_tag
    ~dk_d:bob_addr.dk_d ~ct_d:enc.ct_d ~expected_tag:enc.tag in
  Alcotest.(check bool) "detection tag matches" true tag_ok;
  let mch = Tzel.Encoding.compute_memo_ct_hash enc in
  Alcotest.(check bool) "memo_ct_hash non-zero" true (not (Tzel.Felt.is_zero mch))

let test_encrypt_memo_decrypt_memo () =
  let ss_v = Tzel.Blake2s.hash_string "shared-secret-v" in
  let v = 12345L in
  let rseed = Tzel.Felt.of_u64 42 in
  let memo = Tzel.Detection.text_memo "test memo" in
  let (nonce, ct) = Tzel.Detection.encrypt_memo ~ss_v ~v ~rseed ~memo in
  Alcotest.(check int) "ct size" Tzel.Detection.ciphertext_data_size (Bytes.length ct);
  match Tzel.Detection.decrypt_memo ~ss_v ~nonce ~encrypted_data:ct with
  | None -> Alcotest.fail "decrypt failed"
  | Some (v', rseed', memo') ->
    Alcotest.(check int64) "value" v v';
    Alcotest.(check bool) "rseed" true (Bytes.equal rseed rseed');
    Alcotest.(check bool) "memo" true (Bytes.equal memo memo')

let test_decrypt_wrong_key () =
  let ss1 = Tzel.Blake2s.hash_string "key1" in
  let ss2 = Tzel.Blake2s.hash_string "key2" in
  let (nonce, ct) = Tzel.Detection.encrypt_memo
    ~ss_v:ss1 ~v:100L ~rseed:(Tzel.Felt.of_u64 1)
    ~memo:(Tzel.Detection.no_memo ()) in
  let result = Tzel.Detection.decrypt_memo ~ss_v:ss2 ~nonce ~encrypted_data:ct in
  Alcotest.(check bool) "wrong key -> None" true (result = None)

(* ══════════════════════════════════════════════════════════════════════
   Encoding
   ══════════════════════════════════════════════════════════════════════ *)

let test_encoding_encrypted_note () =
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.make Tzel.Encoding.kem_ct_size '\x01';
    tag = 42;
    ct_v = Bytes.make Tzel.Encoding.kem_ct_size '\x02';
    nonce = Bytes.make 12 '\x04';
    encrypted_data = Bytes.make 1080 '\x03';
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\x05';
  } in
  let wire = Tzel.Encoding.encode_encrypted_note enc in
  Alcotest.(check int) "wire size" Tzel.Encoding.encrypted_note_size (Bytes.length wire);
  let dec = Result.get_ok (Tzel.Encoding.decode_encrypted_note wire) in
  Alcotest.(check int) "tag" 42 dec.tag;
  Alcotest.(check bool) "ct_d" true (Bytes.equal enc.ct_d dec.ct_d);
  Alcotest.(check bool) "ct_v" true (Bytes.equal enc.ct_v dec.ct_v);
  Alcotest.(check bool) "nonce" true (Bytes.equal enc.nonce dec.nonce);
  Alcotest.(check bool) "encrypted_data" true (Bytes.equal enc.encrypted_data dec.encrypted_data);
  Alcotest.(check bool) "outgoing_ct" true (Bytes.equal enc.outgoing_ct dec.outgoing_ct)

let test_encoding_published_note () =
  let cm = Tzel.Hash.hash_tag "test-cm" in
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.make Tzel.Encoding.kem_ct_size '\xAA'; tag = 1023;
    ct_v = Bytes.make Tzel.Encoding.kem_ct_size '\xBB'; nonce = Bytes.make 12 '\xDD';
    encrypted_data = Bytes.make 1080 '\xCC';
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\xEE';
  } in
  let pn = { Tzel.Encoding.pn_cm = cm; pn_enc = enc } in
  let wire = Tzel.Encoding.encode_published_note pn in
  Alcotest.(check int) "size" Tzel.Encoding.published_note_size (Bytes.length wire);
  let dec = Result.get_ok (Tzel.Encoding.decode_published_note wire) in
  Alcotest.(check bool) "cm" true (Tzel.Felt.equal cm dec.pn_cm);
  Alcotest.(check int) "tag" 1023 dec.pn_enc.tag

let test_encoding_note_memo () =
  let cm = Tzel.Hash.hash_tag "test-cm" in
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.make Tzel.Encoding.kem_ct_size '\x00'; tag = 7;
    ct_v = Bytes.make Tzel.Encoding.kem_ct_size '\x00'; nonce = Bytes.make 12 '\x00';
    encrypted_data = Bytes.make 1080 '\x00';
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\x00';
  } in
  let nm = { Tzel.Encoding.nm_index = 42L; nm_cm = cm; nm_enc = enc } in
  let wire = Tzel.Encoding.encode_note_memo nm in
  Alcotest.(check int) "size" Tzel.Encoding.note_memo_size (Bytes.length wire);
  let dec = Result.get_ok (Tzel.Encoding.decode_note_memo wire) in
  Alcotest.(check int64) "index" 42L dec.nm_index;
  Alcotest.(check bool) "cm" true (Tzel.Felt.equal cm dec.nm_cm)

let test_encoding_u16_le () =
  let buf = Bytes.make 4 '\x00' in
  Tzel.Encoding.put_u16_le buf 0 0x1234;
  Alcotest.(check int) "lo" 0x34 (Bytes.get_uint8 buf 0);
  Alcotest.(check int) "hi" 0x12 (Bytes.get_uint8 buf 1);
  Alcotest.(check int) "roundtrip" 0x1234 (Tzel.Encoding.get_u16_le buf 0)

let test_encoding_u64_le () =
  let buf = Bytes.make 16 '\x00' in
  Tzel.Encoding.put_u64_le buf 0 0x0102030405060708L;
  Alcotest.(check int64) "roundtrip" 0x0102030405060708L
    (Tzel.Encoding.get_u64_le buf 0)

let test_encoding_u16_boundary () =
  let buf = Bytes.make 4 '\x00' in
  Tzel.Encoding.put_u16_le buf 0 0;
  Alcotest.(check int) "zero" 0 (Tzel.Encoding.get_u16_le buf 0);
  Tzel.Encoding.put_u16_le buf 0 0xFFFF;
  Alcotest.(check int) "max u16" 0xFFFF (Tzel.Encoding.get_u16_le buf 0)

let test_encoding_u64_boundary () =
  let buf = Bytes.make 16 '\x00' in
  Tzel.Encoding.put_u64_le buf 0 0L;
  Alcotest.(check int64) "zero" 0L (Tzel.Encoding.get_u64_le buf 0);
  Tzel.Encoding.put_u64_le buf 0 Int64.max_int;
  Alcotest.(check int64) "max" Int64.max_int (Tzel.Encoding.get_u64_le buf 0)

let test_payment_address_wire () =
  let bob_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 400) in
  let bob_addr = derive_test_address bob_keys 0 in
  let pa = Tzel.Keys.to_payment_address bob_addr in
  let wire_addr : Tzel.Encoding.payment_address_wire = {
    d_j = pa.pa_d_j; auth_root = pa.pa_auth_root;
    auth_pub_seed = pa.pa_auth_pub_seed; nk_tag = pa.pa_nk_tag; ek_v = pa.pa_ek_v; ek_d = pa.pa_ek_d;
  } in
  let encoded = Tzel.Encoding.encode_payment_address wire_addr in
  Alcotest.(check int) "size" Tzel.Encoding.payment_address_size (Bytes.length encoded);
  let decoded = Result.get_ok (Tzel.Encoding.decode_payment_address encoded) in
  Alcotest.(check bool) "d_j" true (Tzel.Felt.equal wire_addr.d_j decoded.d_j);
  Alcotest.(check bool) "auth_root" true (Tzel.Felt.equal wire_addr.auth_root decoded.auth_root);
  Alcotest.(check bool) "auth_pub_seed" true (Tzel.Felt.equal wire_addr.auth_pub_seed decoded.auth_pub_seed);
  Alcotest.(check bool) "nk_tag" true (Tzel.Felt.equal wire_addr.nk_tag decoded.nk_tag);
  Alcotest.(check bool) "ek_v" true (Bytes.equal wire_addr.ek_v decoded.ek_v);
  Alcotest.(check bool) "ek_d" true (Bytes.equal wire_addr.ek_d decoded.ek_d)

let test_memo_ct_hash_deterministic () =
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.make Tzel.Encoding.kem_ct_size '\x11'; tag = 42;
    ct_v = Bytes.make Tzel.Encoding.kem_ct_size '\x22'; nonce = Bytes.make 12 '\x44';
    encrypted_data = Bytes.make 1080 '\x33';
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\x55';
  } in
  let h1 = Tzel.Encoding.compute_memo_ct_hash enc in
  let h2 = Tzel.Encoding.compute_memo_ct_hash enc in
  Alcotest.(check bool) "deterministic" true (Tzel.Felt.equal h1 h2)

let test_encoding_json_encrypted_note () =
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.make Tzel.Encoding.kem_ct_size '\x01'; tag = 42;
    ct_v = Bytes.make Tzel.Encoding.kem_ct_size '\x02'; nonce = Bytes.make 12 '\x04';
    encrypted_data = Bytes.make 1080 '\x03';
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\x05';
  } in
  let json = Tzel.Encoding.encrypted_note_to_json enc in
  match json with
  | `Assoc fields ->
    Alcotest.(check int) "6 fields" 6 (List.length fields);
    let tag_val = List.assoc "tag" fields in
    Alcotest.(check int) "tag" 42 (match tag_val with `Int n -> n | _ -> -1)
  | _ -> Alcotest.fail "expected Assoc"

let test_encoding_json_published_note () =
  let cm = Tzel.Hash.hash_tag "cm" in
  let enc : Tzel.Encoding.encrypted_note = {
    ct_d = Bytes.make Tzel.Encoding.kem_ct_size '\x00'; tag = 0;
    ct_v = Bytes.make Tzel.Encoding.kem_ct_size '\x00'; nonce = Bytes.make 12 '\x00';
    encrypted_data = Bytes.make 1080 '\x00';
    outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\x00';
  } in
  let pn = { Tzel.Encoding.pn_cm = cm; pn_enc = enc } in
  let json = Tzel.Encoding.published_note_to_json pn in
  match json with
  | `Assoc fields ->
    Alcotest.(check int) "2 fields" 2 (List.length fields)
  | _ -> Alcotest.fail "expected Assoc"

let test_encoding_json_payment_address () =
  let addr : Tzel.Encoding.payment_address_wire = {
    d_j = Tzel.Felt.of_u64 1; auth_root = Tzel.Felt.of_u64 2;
    auth_pub_seed = Tzel.Felt.of_u64 3;
    nk_tag = Tzel.Felt.of_u64 3;
    ek_v = Bytes.make Tzel.Encoding.kem_ek_size '\x00'; ek_d = Bytes.make Tzel.Encoding.kem_ek_size '\x00';
  } in
  let json = Tzel.Encoding.payment_address_to_json addr in
  match json with
  | `Assoc fields ->
    Alcotest.(check int) "6 fields" 6 (List.length fields)
  | _ -> Alcotest.fail "expected Assoc"

let test_encoding_hex_helpers () =
  let f = Tzel.Felt.of_u64 0xCAFE in
  let hex = Tzel.Encoding.hex_of_felt f in
  let f2 = Tzel.Encoding.felt_of_hex_json hex in
  Alcotest.(check bool) "hex felt roundtrip" true (Tzel.Felt.equal f f2);
  let b = Bytes.of_string "\x01\x02\x03" in
  let hex_b = Tzel.Encoding.hex_of_bytes b in
  Alcotest.(check string) "hex bytes" "010203" hex_b;
  let b2 = Tzel.Encoding.bytes_of_hex_json hex_b in
  Alcotest.(check bool) "bytes roundtrip" true (Bytes.equal b b2)

(* ══════════════════════════════════════════════════════════════════════
   Ledger
   ══════════════════════════════════════════════════════════════════════ *)

(* Build a self-consistent shield against a fresh pool: returns
   (pub, mch, prod_mch) plus the pubkey_hash of the deposit pool. *)
let build_test_shield ~auth_domain ~recipient ~producer ~v_pub ~fee ~producer_fee =
  let mch = Tzel.Hash.hash_tag "shield-mch" in
  let prod_mch = Tzel.Hash.hash_tag "shield-prod-mch" in
  let blind = Tzel.Hash.hash_tag "shield-test-blind" in
  let pubkey_hash =
    Tzel.Transaction.deposit_pubkey_hash
      ~auth_domain ~auth_root:(recipient : Tzel.Keys.address).auth_root
      ~auth_pub_seed:recipient.auth_pub_seed ~blind
  in
  let (pub, _, _) = Tzel.Transaction.build_shield
    ~auth_domain ~pubkey_hash
    ~recipient ~v_pub ~fee ~producer_fee
    ~rseed:(Tzel.Felt.of_u64 555) ~memo_ct_hash:mch
    ~producer ~producer_rseed:(Tzel.Felt.of_u64 999)
    ~producer_memo_ct_hash:prod_mch
    ()
  in
  (pub, mch, prod_mch)

let test_shield_flow () =
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let bob_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 200) in
  let bob = derive_test_address bob_keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let (pub, mch, prod_mch) =
    build_test_shield ~auth_domain ~recipient:bob ~producer
      ~v_pub:5000L ~fee:100_000L ~producer_fee:1L
  in
  credit_deposit_ok ledger
    ~pubkey_hash:pub.pubkey_hash ~amount:105_001L ();
  let result =
    Tzel.Ledger.apply_shield ledger ~pub
      ~memo_ct_hash:mch ~producer_memo_ct_hash:prod_mch
  in
  Alcotest.(check bool) "shield ok" true (Result.is_ok result);
  Alcotest.(check bool) "pool drained" true
    (Option.is_none
       (Tzel.Ledger.deposit_balance ledger ~pubkey_hash:pub.pubkey_hash ()));
  Alcotest.(check int) "tree size (recipient + producer)" 2
    (Tzel.Ledger.tree_size ledger);
  let root = Tzel.Ledger.current_root ledger in
  Alcotest.(check bool) "root valid" true (Tzel.Ledger.is_valid_root ledger root)

let test_shield_balance_underfund () =
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let recipient_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let recipient = derive_test_address recipient_keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let (pub, mch, prod_mch) =
    build_test_shield ~auth_domain ~recipient ~producer
      ~v_pub:500L ~fee:100_000L ~producer_fee:1L
  in
  credit_deposit_ok ledger
    ~pubkey_hash:pub.pubkey_hash ~amount:100L ();
  let result =
    Tzel.Ledger.apply_shield ledger ~pub
      ~memo_ct_hash:mch ~producer_memo_ct_hash:prod_mch
  in
  check_error_contains "underfund rejected" "too small for v + fee + producer_fee" result

let test_shield_balance_overfund_keeps_residual () =
  (* Under the deposit-pool design, overfunding is fine: the surplus stays
     in the pool for future shields. *)
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let recipient_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let recipient = derive_test_address recipient_keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let (pub, mch, prod_mch) =
    build_test_shield ~auth_domain ~recipient ~producer
      ~v_pub:500L ~fee:100_000L ~producer_fee:1L
  in
  (* Exact debit is 100_501; overfund the pool to 100_502. Shield drains 100_501, leaves 1. *)
  credit_deposit_ok ledger ~pubkey_hash:pub.pubkey_hash ~amount:100_502L ();
  let result =
    Tzel.Ledger.apply_shield ledger ~pub
      ~memo_ct_hash:mch ~producer_memo_ct_hash:prod_mch
  in
  Alcotest.(check bool) "shield ok" true (Result.is_ok result);
  Alcotest.(check bool) "1 mutez residual in pool" true
    (Tzel.Ledger.deposit_balance ledger ~pubkey_hash:pub.pubkey_hash () = Some 1L)

let test_shield_memo_mismatch () =
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let recipient_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 1) in
  let recipient = derive_test_address recipient_keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let (pub, _mch, prod_mch) =
    build_test_shield ~auth_domain ~recipient ~producer
      ~v_pub:500L ~fee:100_000L ~producer_fee:1L
  in
  credit_deposit_ok ledger
    ~pubkey_hash:pub.pubkey_hash ~amount:100_501L ();
  let wrong_mch = Tzel.Felt.of_u64 999 in
  let result =
    Tzel.Ledger.apply_shield ledger ~pub
      ~memo_ct_hash:wrong_mch ~producer_memo_ct_hash:prod_mch
  in
  check_error_contains "memo mismatch" "proof memo_ct_hash mismatch" result

let make_transfer_pub ~auth_domain ~root ~nullifiers ?(fee=Tzel.Ledger.min_tx_fee)
    ?(cm_1=Tzel.Felt.zero) ?(cm_2=Tzel.Felt.zero) ?(cm_3=Tzel.Felt.zero) ?(cm_4=Tzel.Felt.zero)
    ?(mh_1=Tzel.Felt.zero) ?(mh_2=Tzel.Felt.zero) ?(mh_3=Tzel.Felt.zero) ?(mh_4=Tzel.Felt.zero) () : Tzel.Transaction.transfer_public =
  { auth_domain; root; nullifiers; fee;
    cm_1; cm_2; cm_3; cm_4;
    memo_ct_hash_1 = mh_1; memo_ct_hash_2 = mh_2; memo_ct_hash_3 = mh_3; memo_ct_hash_4 = mh_4 }

let test_ledger_transfer () =
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  (* Anchor a root by appending some commitments. *)
  Tzel.Ledger.append_commitment ledger (Tzel.Hash.hash_tag "anchor-1");
  Tzel.Ledger.append_commitment ledger (Tzel.Hash.hash_tag "anchor-2");
  let root = Tzel.Ledger.current_root ledger in
  let nf = Tzel.Hash.hash_tag "nf0" in
  let cm1 = Tzel.Hash.hash_tag "cm1" in
  let cm2 = Tzel.Hash.hash_tag "cm2" in
  let cm3 = Tzel.Hash.hash_tag "cm3" in
  let mch = Tzel.Felt.zero in
  let tpub = make_transfer_pub ~auth_domain ~root ~nullifiers:[nf]
    ~cm_1:cm1 ~cm_2:cm2 ~cm_3:cm3 () in
  let result = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  Alcotest.(check bool) "transfer ok" true (Result.is_ok result);
  Alcotest.(check int) "tree size" 6 (Tzel.Ledger.tree_size ledger)

let test_ledger_transfer_wrong_domain () =
  let auth_domain = Tzel.Hash.hash_tag "domain1" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let tpub = make_transfer_pub
    ~auth_domain:(Tzel.Hash.hash_tag "wrong-domain")
    ~root ~nullifiers:[Tzel.Hash.hash_tag "nf-test_ledger_transfer_wrong_domain"] () in
  let result = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  check_error_contains "wrong domain" "proof auth_domain mismatch" result

let test_ledger_transfer_unknown_root () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let fake_root = Tzel.Hash.hash_tag "fake-root" in
  let mch = Tzel.Felt.zero in
  let tpub = make_transfer_pub ~auth_domain ~root:fake_root ~nullifiers:[Tzel.Hash.hash_tag "nf-test_ledger_transfer_unknown_root"] () in
  let result = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  check_error_contains "unknown root" "invalid root" result

let test_ledger_nullifier_double_spend () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let nf = Tzel.Hash.hash_tag "nf" in
  let tpub = make_transfer_pub ~auth_domain ~root ~nullifiers:[nf]
    ~cm_1:(Tzel.Hash.hash_tag "cm1")
    ~cm_2:(Tzel.Hash.hash_tag "cm2")
    ~cm_3:(Tzel.Hash.hash_tag "cm3") () in
  ignore (Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch);
  (* Use same nullifier again *)
  let new_root = Tzel.Ledger.current_root ledger in
  let tpub2 = make_transfer_pub ~auth_domain ~root:new_root ~nullifiers:[nf]
    ~cm_1:(Tzel.Hash.hash_tag "cm4")
    ~cm_2:(Tzel.Hash.hash_tag "cm5")
    ~cm_3:(Tzel.Hash.hash_tag "cm6") () in
  let result = Tzel.Ledger.apply_transfer ledger tpub2
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  check_error_contains "double spend rejected" "already spent" result

let test_ledger_duplicate_nullifier_in_tx () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let nf = Tzel.Hash.hash_tag "nf" in
  let tpub = make_transfer_pub ~auth_domain ~root ~nullifiers:[nf; nf] () in
  let result = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  check_error_contains "duplicate nf in tx rejected" "duplicate nullifier" result

let test_ledger_transfer_memo_mismatch () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let tpub = make_transfer_pub ~auth_domain ~root ~nullifiers:[Tzel.Hash.hash_tag "nf-test_ledger_transfer_memo_mismatch"] () in
  let wrong = Tzel.Felt.of_u64 1 in
  let r1 = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:wrong ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  check_error_contains "memo1 mismatch" "proof memo_ct_hash_1 mismatch" r1;
  let r2 = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:wrong ~memo_ct_hash_3:mch in
  check_error_contains "memo2 mismatch" "proof memo_ct_hash_2 mismatch" r2;
  let r3 = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:wrong in
  (* the caller's [memo_ct_hash_3] is the producer note, record slot 4 *)
  check_error_contains "memo3 (producer) mismatch" "proof memo_ct_hash_4 mismatch" r3;
  let r_c2 = Tzel.Ledger.apply_transfer ledger ~memo_ct_hash_change_2:wrong tpub
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  check_error_contains "memo_change_2 mismatch" "proof memo_ct_hash_3 mismatch" r_c2

let make_unshield_pub ~auth_domain ~root ~nullifiers ?(v_pub=0L) ?(asset_pub=Tzel.Felt.zero) ?(fee=Tzel.Ledger.min_tx_fee)
    ~recipient_string
    ?(cm_change=Tzel.Felt.zero) ?(mh_change=Tzel.Felt.zero)
    ?(cm_change_2=Tzel.Felt.zero) ?(mh_change_2=Tzel.Felt.zero)
    ?(cm_fee=Tzel.Felt.zero) ?(mh_fee=Tzel.Felt.zero) () : Tzel.Transaction.unshield_public =
  { auth_domain; root; nullifiers; v_pub; asset_pub; fee;
    recipient_id = Tzel.Hash.account_id recipient_string;
    cm_change; memo_ct_hash_change = mh_change;
    cm_change_2; memo_ct_hash_change_2 = mh_change_2;
    cm_fee; memo_ct_hash_fee = mh_fee }

let test_ledger_unshield () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let cm_fee = Tzel.Hash.hash_tag "fee-cm" in
  let nf = Tzel.Hash.hash_tag "nf" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:5000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_fee () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  Alcotest.(check bool) "unshield ok" true (Result.is_ok result);
  Alcotest.(check withdrawal_list) "withdrawal queued" [(test_l1_recipient, 5000L)]
    (Tzel.Ledger.withdrawals ledger);
  Alcotest.(check int) "tree has fee" 1 (Tzel.Ledger.tree_size ledger)

let test_ledger_unshield_with_change () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let cm_change = Tzel.Hash.hash_tag "change-cm" in
  let cm_fee = Tzel.Hash.hash_tag "fee-cm" in
  let nf = Tzel.Hash.hash_tag "nf" in
  let mh_change = Tzel.Hash.hash_tag "change-mh" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:3000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_change ~mh_change ~cm_fee () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:mh_change ~memo_ct_hash_fee:mch in
  Alcotest.(check bool) "unshield with change ok" true (Result.is_ok result);
  Alcotest.(check int) "tree has change + fee" 2 (Tzel.Ledger.tree_size ledger);
  Alcotest.(check withdrawal_list) "withdrawal queued" [(test_l1_recipient, 3000L)]
    (Tzel.Ledger.withdrawals ledger)

(* Rust prepare_unshield: a non-zero change commitment with no encrypted
   change note (memo hash zero on both sides) is rejected with "change cm
   without encrypted note" (resp. change_2), with nothing applied. *)
let test_ledger_unshield_change_cm_without_note () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let mch = Tzel.Felt.zero in
  let cm_fee = Tzel.Hash.hash_tag "fee-cm" in
  let check name upub needle =
    let ledger = Tzel.Ledger.create ~auth_domain in
    let upub = { upub with Tzel.Transaction.root = Tzel.Ledger.current_root ledger } in
    check_error_contains name needle
      (Tzel.Ledger.apply_unshield ledger
         ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
         ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch);
    Alcotest.(check withdrawal_list) (name ^ ": no withdrawal") []
      (Tzel.Ledger.withdrawals ledger);
    Alcotest.(check int) (name ^ ": tree unchanged") 0 (Tzel.Ledger.tree_size ledger);
    Alcotest.(check int) (name ^ ": no nullifier") 0
      (Hashtbl.length ledger.nullifier_set)
  in
  let base = make_unshield_pub ~auth_domain ~root:mch
    ~nullifiers:[Tzel.Hash.hash_tag "nf-change-no-note"]
    ~v_pub:3000L ~fee:100_000L ~recipient_string:test_l1_recipient ~cm_fee () in
  check "change cm without note"
    { base with cm_change = Tzel.Hash.hash_tag "change-cm" }
    "change cm without encrypted note";
  check "change_2 cm without note"
    { base with cm_change_2 = Tzel.Hash.hash_tag "change-2-cm" }
    "change_2 cm without encrypted note"

let test_ledger_unshield_rejects_invalid_l1_recipient () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let nf = Tzel.Hash.hash_tag "nf-invalid" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:1000L ~fee:100_000L ~recipient_string:test_bad_checksum_l1_recipient () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_bad_checksum_l1_recipient ~memo_ct_hash_change_2:Tzel.Felt.zero upub
    ~memo_ct_hash_change:Tzel.Felt.zero ~memo_ct_hash_fee:Tzel.Felt.zero in
  check_error_contains "invalid recipient" "invalid L1 withdrawal recipient" result;
  Alcotest.(check withdrawal_list) "no withdrawal queued" []
    (Tzel.Ledger.withdrawals ledger);
  Alcotest.(check int) "tree unchanged" 0 (Tzel.Ledger.tree_size ledger);
  Alcotest.(check bool) "no nullifiers recorded" false
    (Hashtbl.mem ledger.nullifier_set (Tzel.Felt.to_hex nf))

let test_ledger_unshield_wrong_recipient () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[Tzel.Hash.hash_tag "nf-test_ledger_unshield_wrong_recipient"]
    ~v_pub:1000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_fee:(Tzel.Hash.hash_tag "fee") () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_alt_l1_recipient ~memo_ct_hash_change_2:Tzel.Felt.zero upub
    ~memo_ct_hash_change:Tzel.Felt.zero ~memo_ct_hash_fee:Tzel.Felt.zero in
  check_error_contains "wrong recipient" "proof recipient mismatch" result

let test_ledger_unshield_wrong_domain () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let upub = make_unshield_pub
    ~auth_domain:(Tzel.Hash.hash_tag "wrong") ~root ~nullifiers:[Tzel.Hash.hash_tag "nf-test_ledger_unshield_wrong_domain"]
    ~v_pub:1000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_fee:(Tzel.Hash.hash_tag "fee") () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:Tzel.Felt.zero upub
    ~memo_ct_hash_change:Tzel.Felt.zero ~memo_ct_hash_fee:Tzel.Felt.zero in
  check_error_contains "wrong domain" "proof auth_domain mismatch" result

let test_ledger_unshield_change_memo_mismatch () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let cm_change = Tzel.Hash.hash_tag "change" in
  let cm_fee = Tzel.Hash.hash_tag "fee" in
  let mch = Tzel.Felt.zero in
  let nf = Tzel.Hash.hash_tag "nf-change-mismatch" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:1000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_change ~mh_change:(Tzel.Hash.hash_tag "change-mh") ~cm_fee ~mh_fee:mch () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:(Tzel.Felt.of_u64 999) ~memo_ct_hash_fee:mch in
  check_error_contains "change memo mismatch" "proof memo_ct_hash_change mismatch" result;
  Alcotest.(check withdrawal_list) "no withdrawal queued" []
    (Tzel.Ledger.withdrawals ledger);
  Alcotest.(check int) "tree unchanged" 0 (Tzel.Ledger.tree_size ledger);
  Alcotest.(check bool) "nullifier not recorded" false
    (Hashtbl.mem ledger.nullifier_set (Tzel.Felt.to_hex nf))

let test_ledger_unshield_change_2_memo_mismatch () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let cm_change_2 = Tzel.Hash.hash_tag "change-2" in
  let cm_fee = Tzel.Hash.hash_tag "fee" in
  let mch = Tzel.Felt.zero in
  let nf = Tzel.Hash.hash_tag "nf-change-2-mismatch" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:1000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_change_2 ~mh_change_2:(Tzel.Felt.of_u64 42) ~cm_fee ~mh_fee:mch () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient
    ~memo_ct_hash_change_2:(Tzel.Felt.of_u64 999) upub
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  check_error_contains "change_2 memo mismatch" "proof memo_ct_hash_change_2 mismatch" result;
  Alcotest.(check withdrawal_list) "no withdrawal queued" []
    (Tzel.Ledger.withdrawals ledger);
  Alcotest.(check int) "tree unchanged" 0 (Tzel.Ledger.tree_size ledger);
  Alcotest.(check bool) "nullifier not recorded" false
    (Hashtbl.mem ledger.nullifier_set (Tzel.Felt.to_hex nf))

let test_ledger_unshield_zero_change_rejects_nonzero_memo_hash () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let cm_fee = Tzel.Hash.hash_tag "fee" in
  let mch = Tzel.Felt.zero in
  let nonzero = Tzel.Felt.of_u64 999 in
  let nf = Tzel.Hash.hash_tag "nf-zero-change-nonzero-memo" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:1000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_fee ~mh_fee:mch () in
  (* Non-zero caller memo_ct_hash_change with zero cm_change rejected *)
  let r1 = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:nonzero ~memo_ct_hash_fee:mch in
  check_error_contains "nonzero memo_ct_hash_change with zero cm_change rejected"
    "change note data provided with zero cm_change" r1;
  (* Non-zero caller memo_ct_hash_change_2 with zero cm_change_2 rejected *)
  let r2 = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:nonzero upub
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  check_error_contains "nonzero memo_ct_hash_change_2 with zero cm_change_2 rejected"
    "change_2 note data provided with zero cm_change_2" r2;
  (* Non-zero pub.memo_ct_hash_change with zero cm_change rejected even if caller matches *)
  let upub_bad1 = { upub with memo_ct_hash_change = nonzero } in
  let r3 = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub_bad1
    ~memo_ct_hash_change:nonzero ~memo_ct_hash_fee:mch in
  check_error_contains "nonzero pub.memo_ct_hash_change with zero cm_change rejected"
    "change note data provided with zero cm_change" r3;
  (* Non-zero pub.memo_ct_hash_change_2 with zero cm_change_2 rejected even if caller matches *)
  let upub_bad2 = { upub with memo_ct_hash_change_2 = nonzero } in
  let r4 = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:nonzero upub_bad2
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  check_error_contains "nonzero pub.memo_ct_hash_change_2 with zero cm_change_2 rejected"
    "change_2 note data provided with zero cm_change_2" r4;
  (* No change note held (caller hash zero) but the proof commits to a
     non-zero change memo hash: Rust "should be 0 when no change". *)
  let r5 = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub_bad1
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  check_error_contains "nonzero pub.memo_ct_hash_change without a change note"
    "proof memo_ct_hash_change should be 0 when no change" r5;
  let r6 = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub_bad2
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  check_error_contains "nonzero pub.memo_ct_hash_change_2 without a change_2 note"
    "proof memo_ct_hash_change_2 should be 0 when no change_2" r6;
  Alcotest.(check bool) "nullifier not recorded" false
    (Hashtbl.mem ledger.nullifier_set (Tzel.Felt.to_hex nf))

let test_ledger_unshield_accepts_kt1_recipient () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let cm_fee = Tzel.Hash.hash_tag "fee-kt1" in
  let nf = Tzel.Hash.hash_tag "nf-kt1" in
  let kt1_recipient = "KT1BuEZtb68c1Q4yjtckcNjGELqWt56Xyesc" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:2000L ~fee:100_000L ~recipient_string:kt1_recipient
    ~cm_fee () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:kt1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  Alcotest.(check bool) "kt1 unshield ok" true (Result.is_ok result);
  Alcotest.(check withdrawal_list) "kt1 withdrawal queued" [(kt1_recipient, 2000L)]
    (Tzel.Ledger.withdrawals ledger)

let test_ledger_unshield_fee_memo_mismatch () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let cm_fee = Tzel.Hash.hash_tag "fee" in
  let mch = Tzel.Felt.zero in
  let nf = Tzel.Hash.hash_tag "nf-fee-mismatch" in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:1000L ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_fee ~mh_fee:mch () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:(Tzel.Felt.of_u64 999) in
  check_error_contains "fee memo mismatch" "proof memo_ct_hash_fee mismatch" result;
  Alcotest.(check withdrawal_list) "no withdrawal queued" []
    (Tzel.Ledger.withdrawals ledger);
  Alcotest.(check int) "tree unchanged" 0 (Tzel.Ledger.tree_size ledger)

(* ───────────────────────── Multiasset (FA2) ───────────────────────── *)

(* A real KT1 ticketer whose derive_asset_id we pin against the Rust
   core::derive_asset_id (computed via `derive_asset_id_cli`). If the OCaml
   and Rust hashes ever diverge, FA2 commitments and withdrawal routing
   would silently disagree across implementations. *)
let fa2_ticketer = "KT1BuEZtb68c1Q4yjtckcNjGELqWt56Xyesc"
let fa2_asset_golden_hex =
  "4ee94a93b01b04fe33415f56165884e3ab20f3357a1fee5bc84412c7ccc9cc00"

let test_asset_registry_derive_asset_id_golden () =
  let asset = Tzel.Asset_registry.derive_asset_id fa2_ticketer in
  Alcotest.(check string) "derive_asset_id matches Rust core golden"
    fa2_asset_golden_hex (Tzel.Felt.to_hex asset);
  Alcotest.(check bool) "ASSET_TEZ is zero" true
    (Tzel.Felt.is_zero Tzel.Asset_registry.asset_tez)

let test_asset_registry_compose_and_lookup () =
  let tez = "KT1Tez" and fa2a = "KT1FA2X" and fa2b = "KT1FA2Y" in
  (* The trailing [tez] in the FA2 list must be deduped (skipped). *)
  let registry = Tzel.Asset_registry.compose_with ~tez_ticketer:tez [fa2a; fa2b; tez] in
  Alcotest.(check int) "registry = tez + 2 FA2 (tez dedup'd)" 3 (List.length registry);
  let id_a = Tzel.Asset_registry.derive_asset_id fa2a in
  Alcotest.(check bool) "tez ticketer -> ASSET_TEZ" true
    (match Tzel.Asset_registry.asset_for_ticketer registry tez with
     | Some a -> Tzel.Felt.is_zero a | None -> false);
  Alcotest.(check bool) "fa2a ticketer -> derive_asset_id(fa2a)" true
    (match Tzel.Asset_registry.asset_for_ticketer registry fa2a with
     | Some a -> Tzel.Felt.equal a id_a | None -> false);
  Alcotest.(check (option string)) "ASSET_TEZ -> tez ticketer" (Some tez)
    (Tzel.Asset_registry.ticketer_for_asset registry Tzel.Asset_registry.asset_tez);
  Alcotest.(check (option string)) "id_a -> fa2a ticketer" (Some fa2a)
    (Tzel.Asset_registry.ticketer_for_asset registry id_a);
  Alcotest.(check (option string)) "unknown asset -> None" None
    (Tzel.Asset_registry.ticketer_for_asset registry (Tzel.Hash.hash_tag "nope"))

let build_fa2_shield ~auth_domain ~asset_new ~recipient ~producer ~v_pub ~fee ~producer_fee =
  let mch = Tzel.Hash.hash_tag "fa2-shield-mch" in
  let prod_mch = Tzel.Hash.hash_tag "fa2-shield-prod-mch" in
  let blind = Tzel.Hash.hash_tag "fa2-shield-blind" in
  let pubkey_hash =
    Tzel.Transaction.deposit_pubkey_hash
      ~auth_domain ~auth_root:(recipient : Tzel.Keys.address).auth_root
      ~auth_pub_seed:recipient.auth_pub_seed ~blind
  in
  let (pub, recipient_note, producer_note) = Tzel.Transaction.build_shield
    ~asset_new ~auth_domain ~pubkey_hash
    ~recipient ~v_pub ~fee ~producer_fee
    ~rseed:(Tzel.Felt.of_u64 4242) ~memo_ct_hash:mch
    ~producer ~producer_rseed:(Tzel.Felt.of_u64 8484)
    ~producer_memo_ct_hash:prod_mch ()
  in
  (pub, recipient_note, producer_note, mch, prod_mch)

let test_fa2_shield_dual_pool () =
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let recipient = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 11)) 0 in
  let producer = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 700)) 0 in
  let fa2 = Tzel.Asset_registry.derive_asset_id fa2_ticketer in
  let (pub, recipient_note, producer_note, mch, prod_mch) =
    build_fa2_shield ~auth_domain ~asset_new:fa2 ~recipient ~producer
      ~v_pub:5000L ~fee:100_000L ~producer_fee:3L
  in
  (* The recipient note commits to the FA2 asset; the producer-fee note
     stays tez (the statement fixes it). *)
  Alcotest.(check bool) "pub.asset_new = fa2" true (Tzel.Felt.equal pub.asset_new fa2);
  Alcotest.(check bool) "recipient note carries fa2" true (Tzel.Felt.equal recipient_note.asset fa2);
  Alcotest.(check bool) "producer note carries tez" true (Tzel.Felt.is_zero producer_note.asset);
  (* Fund the FA2 pool with v=5000 and the tez pool with fee+producer_fee=100_003. *)
  credit_deposit_ok ledger ~asset_id:fa2 ~pubkey_hash:pub.pubkey_hash ~amount:5000L ();
  credit_deposit_ok ledger ~pubkey_hash:pub.pubkey_hash ~amount:100_003L ();
  let result =
    Tzel.Ledger.apply_shield ledger ~pub ~memo_ct_hash:mch ~producer_memo_ct_hash:prod_mch
  in
  Alcotest.(check bool) "fa2 shield ok" true (Result.is_ok result);
  Alcotest.(check bool) "fa2 pool drained" true
    (Option.is_none (Tzel.Ledger.deposit_balance ledger ~asset_id:fa2 ~pubkey_hash:pub.pubkey_hash ()));
  Alcotest.(check bool) "tez pool drained" true
    (Option.is_none (Tzel.Ledger.deposit_balance ledger ~pubkey_hash:pub.pubkey_hash ()));
  Alcotest.(check int) "tree = recipient + producer" 2 (Tzel.Ledger.tree_size ledger)

let test_fa2_shield_requires_tez_pool () =
  (* An FA2 shield with no tez pool to cover producer_fee must be rejected;
     otherwise it would mint producer_fee tez out of nothing. The FA2 pool
     must be left untouched (no partial debit). *)
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let recipient = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 12)) 0 in
  let producer = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 700)) 0 in
  let fa2 = Tzel.Asset_registry.derive_asset_id fa2_ticketer in
  let (pub, _rn, _pn, mch, prod_mch) =
    build_fa2_shield ~auth_domain ~asset_new:fa2 ~recipient ~producer
      ~v_pub:5000L ~fee:100_000L ~producer_fee:3L
  in
  credit_deposit_ok ledger ~asset_id:fa2 ~pubkey_hash:pub.pubkey_hash ~amount:5100L ();
  let result =
    Tzel.Ledger.apply_shield ledger ~pub ~memo_ct_hash:mch ~producer_memo_ct_hash:prod_mch
  in
  check_error_contains "rejected: no tez pool" "no tez deposit pool" result;
  Alcotest.(check bool) "fa2 pool intact after rejection" true
    (Tzel.Ledger.deposit_balance ledger ~asset_id:fa2 ~pubkey_hash:pub.pubkey_hash () = Some 5100L);
  Alcotest.(check int) "tree unchanged" 0 (Tzel.Ledger.tree_size ledger)

let test_fa2_shield_debit_overflow_rejected () =
  (* Regression test: Int64.add fee producer_fee (for FA2 tez debit) or
     Int64.add v_pub fee (for tez shield debit) wrapping around to a negative
     value must be rejected by checked_add_nonneg instead of bypassing the
     balance >= debit check. *)
  let auth_domain = Tzel.Hash.hash_tag "test-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let recipient = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 12)) 0 in
  let producer = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 700)) 0 in
  let fa2 = Tzel.Asset_registry.derive_asset_id fa2_ticketer in
  let (pub, _rn, _pn, mch, prod_mch) =
    build_fa2_shield ~auth_domain ~asset_new:fa2 ~recipient ~producer
      ~v_pub:5000L ~fee:Int64.max_int ~producer_fee:2L
  in
  credit_deposit_ok ledger ~asset_id:fa2 ~pubkey_hash:pub.pubkey_hash ~amount:5000L ();
  credit_deposit_ok ledger ~pubkey_hash:pub.pubkey_hash ~amount:10L ();
  let result =
    Tzel.Ledger.apply_shield ledger ~pub ~memo_ct_hash:mch ~producer_memo_ct_hash:prod_mch
  in
  check_error_contains "rejected: fee + producer_fee overflow" "shield debit overflow" result;
  Alcotest.(check bool) "fa2 pool intact" true
    (Tzel.Ledger.deposit_balance ledger ~asset_id:fa2 ~pubkey_hash:pub.pubkey_hash () = Some 5000L);
  Alcotest.(check bool) "tez pool intact" true
    (Tzel.Ledger.deposit_balance ledger ~pubkey_hash:pub.pubkey_hash () = Some 10L);
  Alcotest.(check int) "tree unchanged" 0 (Tzel.Ledger.tree_size ledger)

let test_fa2_unshield_records_asset () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let root = Tzel.Ledger.current_root ledger in
  let mch = Tzel.Felt.zero in
  let cm_fee = Tzel.Hash.hash_tag "fa2-fee-cm" in
  let nf = Tzel.Hash.hash_tag "fa2-nf" in
  let fa2 = Tzel.Asset_registry.derive_asset_id fa2_ticketer in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers:[nf]
    ~v_pub:4000L ~asset_pub:fa2 ~fee:100_000L ~recipient_string:test_l1_recipient
    ~cm_fee () in
  let result = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  Alcotest.(check bool) "fa2 unshield ok" true (Result.is_ok result);
  (* The withdrawal record carries the FA2 asset_id so the L1 outbox routes
     it to the FA2 ticketer rather than the tez bridge. *)
  (match Tzel.Ledger.withdrawal_records ledger with
   | [(asset, recipient, amount)] ->
     Alcotest.(check bool) "withdrawal asset = fa2" true (Tzel.Felt.equal asset fa2);
     Alcotest.(check string) "withdrawal recipient" test_l1_recipient recipient;
     Alcotest.(check int64) "withdrawal amount" 4000L amount
   | _ -> Alcotest.fail "expected exactly one FA2 withdrawal record")

let test_ledger_root_history () =
  let auth_domain = Tzel.Hash.hash_tag "domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let r0 = Tzel.Ledger.current_root ledger in
  Alcotest.(check bool) "initial root valid" true (Tzel.Ledger.is_valid_root ledger r0);
  Tzel.Ledger.append_commitment ledger (Tzel.Felt.of_u64 1);
  let r1 = Tzel.Ledger.current_root ledger in
  Alcotest.(check bool) "new root valid" true (Tzel.Ledger.is_valid_root ledger r1);
  Alcotest.(check bool) "old root still valid" true (Tzel.Ledger.is_valid_root ledger r0);
  Alcotest.(check bool) "fake root invalid" false
    (Tzel.Ledger.is_valid_root ledger (Tzel.Hash.hash_tag "fake"))

let test_ledger_root_history_prunes_oldest () =
  let ledger = Tzel.Ledger.create ~auth_domain:Tzel.Felt.zero in
  let initial_root = Tzel.Ledger.current_root ledger in
  let r1 = Tzel.Felt.of_u64 101 in
  let r2 = Tzel.Felt.of_u64 102 in
  let r3 = Tzel.Felt.of_u64 103 in
  Tzel.Ledger.record_root_with_limit ledger ~max_roots:3 (Tzel.Felt.to_hex r1);
  Tzel.Ledger.record_root_with_limit ledger ~max_roots:3 (Tzel.Felt.to_hex r2);
  Alcotest.(check bool) "initial still valid" true (Tzel.Ledger.is_valid_root ledger initial_root);
  Tzel.Ledger.record_root_with_limit ledger ~max_roots:3 (Tzel.Felt.to_hex r3);
  Alcotest.(check bool) "initial pruned" false (Tzel.Ledger.is_valid_root ledger initial_root);
  Alcotest.(check bool) "r1 valid" true (Tzel.Ledger.is_valid_root ledger r1);
  Alcotest.(check bool) "r2 valid" true (Tzel.Ledger.is_valid_root ledger r2);
  Alcotest.(check bool) "r3 valid" true (Tzel.Ledger.is_valid_root ledger r3)

let test_ledger_check_nullifiers_empty () =
  let ledger = Tzel.Ledger.create ~auth_domain:Tzel.Felt.zero in
  let result = Tzel.Ledger.check_and_insert_nullifiers ledger [] in
  Alcotest.(check bool) "empty list ok" true (Result.is_ok result)

(* ══════════════════════════════════════════════════════════════════════
   Rust-parity rejections (core::apply_{deposit,shield,transfer,unshield})
   ══════════════════════════════════════════════════════════════════════ *)

let parity_shield ?(v_pub = 5000L) ?(fee = Tzel.Ledger.min_tx_fee) ?(producer_fee = 1L) () =
  let auth_domain = Tzel.Hash.hash_tag "parity-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let recipient = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 31)) 0 in
  let producer = derive_test_address (Tzel.Keys.derive (Tzel.Felt.of_u64 700)) 0 in
  let (pub, mch, prod_mch) =
    build_test_shield ~auth_domain ~recipient ~producer ~v_pub ~fee ~producer_fee
  in
  credit_deposit_ok ledger ~pubkey_hash:pub.pubkey_hash ~amount:1_000_000L ();
  (ledger, pub, mch, prod_mch)

let assert_shield_rejected name substr (ledger, pub, mch, prod_mch) =
  let r = Tzel.Ledger.apply_shield ledger ~pub ~memo_ct_hash:mch ~producer_memo_ct_hash:prod_mch in
  check_error_contains name substr r;
  Alcotest.(check int) (name ^ ": tree unchanged") 0 (Tzel.Ledger.tree_size ledger);
  Alcotest.(check bool) (name ^ ": pool intact") true
    (Tzel.Ledger.deposit_balance ledger ~pubkey_hash:pub.pubkey_hash () = Some 1_000_000L)

let test_parity_shield_rejections () =
  assert_shield_rejected "fee one below floor" "fee below minimum"
    (parity_shield ~fee:(Int64.pred Tzel.Ledger.min_tx_fee) ());
  assert_shield_rejected "negative fee" "fee below minimum" (parity_shield ~fee:(-1L) ());
  assert_shield_rejected "zero v" "non-zero v" (parity_shield ~v_pub:0L ());
  assert_shield_rejected "negative v" "out of range" (parity_shield ~v_pub:(-5L) ());
  assert_shield_rejected "zero producer_fee" "producer fee must be greater than zero"
    (parity_shield ~producer_fee:0L ());
  let (l, pub, m, pm) = parity_shield () in
  assert_shield_rejected "zero client_cm" "non-zero client_cm"
    (l, { pub with cm_new = Tzel.Felt.zero }, m, pm);
  let (l, pub, m, pm) = parity_shield () in
  assert_shield_rejected "zero producer_cm" "non-zero producer_cm"
    (l, { pub with cm_producer = Tzel.Felt.zero }, m, pm);
  (* Fee exactly at the floor is accepted. *)
  let (l, pub, m, pm) = parity_shield () in
  Alcotest.(check bool) "fee at floor ok" true
    (Result.is_ok (Tzel.Ledger.apply_shield l ~pub ~memo_ct_hash:m ~producer_memo_ct_hash:pm))

let nfs n = List.init n (fun i -> Tzel.Hash.hash_tag (Printf.sprintf "parity-nf-%d" i))

let parity_transfer ledger ~nullifiers ~fee =
  let root = Tzel.Ledger.current_root ledger in
  let auth_domain = ledger.Tzel.Ledger.auth_domain in
  let mch = Tzel.Felt.zero in
  let tpub = make_transfer_pub ~auth_domain ~root ~nullifiers ~fee
      ~cm_1:(Tzel.Hash.hash_tag "p-cm1") ~cm_2:(Tzel.Hash.hash_tag "p-cm2")
      ~cm_4:(Tzel.Hash.hash_tag "p-cm4") () in
  Tzel.Ledger.apply_transfer ledger tpub ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch

let test_parity_transfer_rejections () =
  let fresh () = Tzel.Ledger.create ~auth_domain:(Tzel.Hash.hash_tag "parity-domain") in
  let min_fee = Tzel.Ledger.min_tx_fee in
  let reject name substr ~nullifiers ~fee =
    let l = fresh () in
    check_error_contains name substr (parity_transfer l ~nullifiers ~fee);
    Alcotest.(check int) (name ^ ": tree unchanged") 0 (Tzel.Ledger.tree_size l);
    Alcotest.(check int) (name ^ ": no nullifiers") 0 (Hashtbl.length l.nullifier_set)
  in
  reject "fee one below floor" "fee below minimum" ~nullifiers:(nfs 1) ~fee:(Int64.pred min_fee);
  reject "0 nullifiers" "bad nullifier count" ~nullifiers:[] ~fee:min_fee;
  reject "6 nullifiers" "bad nullifier count" ~nullifiers:(nfs 6) ~fee:min_fee;
  Alcotest.(check bool) "5 nullifiers ok" true
    (Result.is_ok (parity_transfer (fresh ()) ~nullifiers:(nfs 5) ~fee:min_fee))

let parity_unshield ledger ?(nullifiers = nfs 1) ?(fee = Tzel.Ledger.min_tx_fee)
    ?(v_pub = 1000L) ?(cm_fee = Tzel.Hash.hash_tag "p-fee") () =
  let root = Tzel.Ledger.current_root ledger in
  let auth_domain = ledger.Tzel.Ledger.auth_domain in
  let mch = Tzel.Felt.zero in
  let upub = make_unshield_pub ~auth_domain ~root ~nullifiers ~v_pub ~fee
      ~recipient_string:test_l1_recipient ~cm_fee () in
  Tzel.Ledger.apply_unshield ledger ~recipient_string:test_l1_recipient
    ~memo_ct_hash_change_2:mch upub ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch

let test_parity_unshield_rejections () =
  let fresh () = Tzel.Ledger.create ~auth_domain:(Tzel.Hash.hash_tag "parity-domain") in
  let reject name substr f =
    let l = fresh () in
    check_error_contains name substr (f l);
    Alcotest.(check int) (name ^ ": tree unchanged") 0 (Tzel.Ledger.tree_size l);
    Alcotest.(check withdrawal_list) (name ^ ": no withdrawal") [] (Tzel.Ledger.withdrawals l)
  in
  reject "fee one below floor" "fee below minimum"
    (fun l -> parity_unshield l ~fee:(Int64.pred Tzel.Ledger.min_tx_fee) ());
  reject "0 nullifiers" "bad nullifier count" (fun l -> parity_unshield l ~nullifiers:[] ());
  reject "6 nullifiers" "bad nullifier count" (fun l -> parity_unshield l ~nullifiers:(nfs 6) ());
  reject "zero cm_fee" "producer fee note must have non-zero commitment"
    (fun l -> parity_unshield l ~cm_fee:Tzel.Felt.zero ());
  reject "zero v_pub" "non-zero v_pub" (fun l -> parity_unshield l ~v_pub:0L ());
  reject "negative v_pub" "out of range" (fun l -> parity_unshield l ~v_pub:(-1L) ());
  Alcotest.(check bool) "5 nullifiers ok" true
    (Result.is_ok (parity_unshield (fresh ()) ~nullifiers:(nfs 5) ()))

let test_parity_deposit_overflow () =
  let ledger = Tzel.Ledger.create ~auth_domain:Tzel.Felt.zero in
  let pubkey_hash = Tzel.Hash.hash_tag "parity-pool" in
  credit_deposit_ok ledger ~pubkey_hash ~amount:Int64.max_int ();
  check_error_contains "overflowing top-up" "deposit balance overflow"
    (Tzel.Ledger.credit_deposit ledger ~pubkey_hash ~amount:1L ());
  Alcotest.(check bool) "balance unchanged" true
    (Tzel.Ledger.deposit_balance ledger ~pubkey_hash () = Some Int64.max_int);
  (* A u64 >= 2^63 shows up as a negative int64: outside the domain. *)
  let other = Tzel.Hash.hash_tag "parity-pool-2" in
  check_error_contains "negative amount" "out of range"
    (Tzel.Ledger.credit_deposit ledger ~pubkey_hash:other ~amount:(-1L) ());
  Alcotest.(check bool) "no pool created" true
    (Option.is_none (Tzel.Ledger.deposit_balance ledger ~pubkey_hash:other ()))

(* Rust snapshots the root once per transaction, not per leaf. *)
let test_root_recorded_once_per_tx () =
  let auth_domain = Tzel.Hash.hash_tag "parity-domain" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let before = Queue.length ledger.root_history in
  let (l2, pub, m, pm) = parity_shield () in
  ignore l2;
  credit_deposit_ok ledger ~pubkey_hash:pub.pubkey_hash ~amount:1_000_000L ();
  (match Tzel.Ledger.apply_shield ledger ~pub ~memo_ct_hash:m ~producer_memo_ct_hash:pm with
   | Ok () -> () | Error e -> Alcotest.fail e);
  Alcotest.(check int) "shield (2 leaves) records 1 root" (before + 1)
    (Queue.length ledger.root_history);
  (* The intermediate root after only the first shield leaf is no anchor. *)
  let partial = Tzel.Merkle.create_with_leaves ~depth:Tzel.Ledger.tree_depth in
  ignore (Tzel.Merkle.append_with_leaves partial pub.cm_new);
  Alcotest.(check bool) "intermediate root not valid" false
    (Tzel.Ledger.is_valid_root ledger (Tzel.Merkle.root_with_leaves partial));
  Alcotest.(check bool) "final root valid" true
    (Tzel.Ledger.is_valid_root ledger (Tzel.Ledger.current_root ledger));
  (match parity_transfer ledger ~nullifiers:(nfs 1) ~fee:Tzel.Ledger.min_tx_fee with
   | Ok () -> () | Error e -> Alcotest.fail e);
  Alcotest.(check int) "transfer (4 leaves) records 1 root" (before + 2)
    (Queue.length ledger.root_history)

(* ══════════════════════════════════════════════════════════════════════
   Untrusted decoding (Rust canonical_wire parity)
   ══════════════════════════════════════════════════════════════════════ *)

let sample_enc ?(tag = 5) () : Tzel.Encoding.encrypted_note = {
  ct_d = Bytes.make Tzel.Encoding.kem_ct_size '\x01'; tag;
  ct_v = Bytes.make Tzel.Encoding.kem_ct_size '\x02'; nonce = Bytes.make 12 '\x03';
  encrypted_data = Bytes.make 1080 '\x04';
  outgoing_ct = Bytes.make Tzel.Encoding.outgoing_recovery_ct_size '\x05';
}

let is_err = function Ok _ -> false | Error _ -> true

let test_decoders_reject_bad_lengths () =
  let enc_wire = Tzel.Encoding.encode_encrypted_note (sample_enc ()) in
  let extend b = Bytes.cat b (Bytes.make 1 '\x00') in
  let shorten b = Bytes.sub b 0 (Bytes.length b - 1) in
  Alcotest.(check bool) "enc ok" false (is_err (Tzel.Encoding.decode_encrypted_note enc_wire));
  Alcotest.(check bool) "enc trailing byte" true
    (is_err (Tzel.Encoding.decode_encrypted_note (extend enc_wire)));
  Alcotest.(check bool) "enc short" true
    (is_err (Tzel.Encoding.decode_encrypted_note (shorten enc_wire)));
  Alcotest.(check bool) "enc empty" true
    (is_err (Tzel.Encoding.decode_encrypted_note Bytes.empty));
  let pn = { Tzel.Encoding.pn_cm = Tzel.Hash.hash_tag "cm"; pn_enc = sample_enc () } in
  let pn_wire = Tzel.Encoding.encode_published_note pn in
  Alcotest.(check bool) "pn trailing byte" true
    (is_err (Tzel.Encoding.decode_published_note (extend pn_wire)));
  Alcotest.(check bool) "pn short" true
    (is_err (Tzel.Encoding.decode_published_note (shorten pn_wire)));
  let nm = { Tzel.Encoding.nm_index = 3L; nm_cm = Tzel.Hash.hash_tag "cm"; nm_enc = sample_enc () } in
  let nm_wire = Tzel.Encoding.encode_note_memo nm in
  Alcotest.(check bool) "nm trailing byte" true
    (is_err (Tzel.Encoding.decode_note_memo (extend nm_wire)));
  Alcotest.(check bool) "nm short" true
    (is_err (Tzel.Encoding.decode_note_memo (shorten nm_wire)));
  let pa = Bytes.make Tzel.Encoding.payment_address_size '\x07' in
  Alcotest.(check bool) "pa ok" false (is_err (Tzel.Encoding.decode_payment_address pa));
  Alcotest.(check bool) "pa trailing byte" true
    (is_err (Tzel.Encoding.decode_payment_address (extend pa)));
  Alcotest.(check bool) "pa short" true
    (is_err (Tzel.Encoding.decode_payment_address (shorten pa)))

let test_decoders_reject_wide_tag () =
  (* Tag 1023 is the largest valid DETECT_K=10 tag; 1024 must be refused
     on decode (Rust EncryptedNote::validate) and on encode. *)
  let ok_wire = Tzel.Encoding.encode_encrypted_note (sample_enc ~tag:1023 ()) in
  Alcotest.(check bool) "tag 1023 ok" false (is_err (Tzel.Encoding.decode_encrypted_note ok_wire));
  let bad = Bytes.copy ok_wire in
  Tzel.Encoding.put_u16_le bad Tzel.Encoding.off_tag 1024;
  Alcotest.(check bool) "tag 1024 rejected" true (is_err (Tzel.Encoding.decode_encrypted_note bad));
  Tzel.Encoding.put_u16_le bad Tzel.Encoding.off_tag 0xFFFF;
  Alcotest.(check bool) "tag 0xffff rejected" true (is_err (Tzel.Encoding.decode_encrypted_note bad));
  let pn_bad = Bytes.cat (Tzel.Hash.hash_tag "cm") bad in
  Alcotest.(check bool) "pn with wide tag rejected" true
    (is_err (Tzel.Encoding.decode_published_note pn_bad));
  Alcotest.(check bool) "validate rejects tag 1024" true
    (is_err (Tzel.Encoding.validate_encrypted_note (sample_enc ~tag:1024 ())));
  Alcotest.(check bool) "validate rejects short nonce" true
    (is_err (Tzel.Encoding.validate_encrypted_note
               { (sample_enc ()) with nonce = Bytes.make 11 '\x00' }));
  Alcotest.check_raises "encode refuses tag 1024"
    (Invalid_argument
       "Encoding.encode_encrypted_note: bad detection tag: got 1024, expected low 10 bits only")
    (fun () -> ignore (Tzel.Encoding.encode_encrypted_note (sample_enc ~tag:1024 ())))

let test_felt_checked_decoding () =
  let top = Bytes.make 32 '\x00' in
  Bytes.set_uint8 top 31 0x08;  (* exactly 2^251 *)
  Alcotest.(check bool) "2^251 not canonical" false (Tzel.Felt.is_canonical top);
  Alcotest.(check bool) "hash output canonical" true
    (Tzel.Felt.is_canonical (Tzel.Hash.hash_tag "x"));
  (* Rust's wire/JSON rule only checks the length ... *)
  Alcotest.(check bool) "checked accepts 2^251 (Rust rule)" false
    (is_err (Tzel.Felt.of_bytes_checked top));
  (* ... the canonical variant also enforces < 2^251. *)
  Alcotest.(check bool) "canonical rejects 2^251" true (is_err (Tzel.Felt.of_bytes_canonical top));
  Alcotest.(check bool) "canonical rejects 0xff..ff" true
    (is_err (Tzel.Felt.of_bytes_canonical (Bytes.make 32 '\xFF')));
  Alcotest.(check bool) "canonical accepts 2^251 - 1" false
    (is_err (Tzel.Felt.of_hex_canonical
               "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff07"));
  Alcotest.(check bool) "canonical hex rejects 2^251" true
    (is_err (Tzel.Felt.of_hex_canonical (Tzel.Felt.to_hex top)));
  Alcotest.(check bool) "31 bytes rejected" true (is_err (Tzel.Felt.of_bytes_checked (Bytes.make 31 '\x00')));
  Alcotest.(check bool) "33 bytes rejected" true (is_err (Tzel.Felt.of_bytes_checked (Bytes.make 33 '\x00')));
  Alcotest.(check bool) "bad hex rejected" true (is_err (Tzel.Felt.of_hex_checked (String.make 64 'z')));
  Alcotest.(check bool) "odd hex rejected" true (is_err (Tzel.Felt.of_hex_checked (String.make 63 '0')));
  Alcotest.(check bool) "short hex rejected" true (is_err (Tzel.Felt.of_hex_checked "00"))

let test_kem_decaps_rejects_bad_lengths () =
  let (ek, dk) = Tzel.Kem.keygen_det (Bytes.make 88 '\x09') in
  let (_, ct) = Tzel.Kem.encaps_derand ek (Bytes.make 32 '\x01') in
  Alcotest.(check bool) "short ct" true
    (is_err (Tzel.Kem.decaps dk (Bytes.sub ct 0 (Bytes.length ct - 1))));
  Alcotest.(check bool) "long ct" true
    (is_err (Tzel.Kem.decaps dk (Bytes.cat ct (Bytes.make 1 '\x00'))));
  Alcotest.(check bool) "short dk" true (is_err (Tzel.Kem.decaps (Bytes.sub dk 0 10) ct));
  (* Scanning callers skip malformed notes instead of raising. *)
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 300) in
  let addr = derive_test_address keys 0 in
  let enc = Tzel.Detection.encrypt_note ~ek_v:addr.ek_v ~ek_d:addr.ek_d
      ~v:1L ~rseed:(Tzel.Felt.of_u64 1) ~memo:(Tzel.Detection.no_memo ()) in
  Alcotest.(check bool) "check_tag skips short ct_d" false
    (Tzel.Detection.check_tag ~dk_d:addr.dk_d ~ct_d:(Bytes.sub enc.ct_d 0 100)
       ~expected_tag:enc.tag);
  Alcotest.(check bool) "decrypt_note skips short ct_v" true
    (Option.is_none (Tzel.Detection.decrypt_note ~dk_v:addr.dk_v
                       { enc with ct_v = Bytes.sub enc.ct_v 0 100 }));
  Alcotest.(check bool) "decrypt_note skips short nonce" true
    (Option.is_none (Tzel.Detection.decrypt_note ~dk_v:addr.dk_v
                       { enc with nonce = Bytes.make 11 '\x00' }));
  Alcotest.(check bool) "decrypt_note skips short data" true
    (Option.is_none (Tzel.Detection.decrypt_note ~dk_v:addr.dk_v
                       { enc with encrypted_data = Bytes.make 10 '\x00' }))

(* ══════════════════════════════════════════════════════════════════════
   Multi-transaction integration
   ══════════════════════════════════════════════════════════════════════ *)

let test_multi_shield_transfer_unshield () =
  let auth_domain = Tzel.Hash.hash_tag "multi-test" in
  let ledger = Tzel.Ledger.create ~auth_domain in
  let keys = Tzel.Keys.derive (Tzel.Felt.of_u64 500) in
  let recipient = derive_test_address keys 0 in
  let producer_keys = Tzel.Keys.derive (Tzel.Felt.of_u64 700) in
  let producer = derive_test_address producer_keys 0 in
  let mch = Tzel.Felt.zero in
  (* Shield 1: pool-bound. Fund the deposit balance with the exact debit. *)
  let prep_shield ~v_pub ~fee ~producer_fee ~rseed_offset =
    let mch_r = Tzel.Hash.hash_tag (Printf.sprintf "shield-mch-%d" rseed_offset) in
    let mch_p = Tzel.Hash.hash_tag (Printf.sprintf "shield-prod-%d" rseed_offset) in
    let blind = Tzel.Hash.hash_tag (Printf.sprintf "blind-%d" rseed_offset) in
    let pubkey_hash =
      Tzel.Transaction.deposit_pubkey_hash
        ~auth_domain ~auth_root:recipient.auth_root
        ~auth_pub_seed:recipient.auth_pub_seed ~blind
    in
    let (pub, _, _) = Tzel.Transaction.build_shield
      ~auth_domain ~pubkey_hash
      ~recipient ~v_pub ~fee ~producer_fee
      ~rseed:(Tzel.Felt.of_u64 (1000 + rseed_offset))
      ~memo_ct_hash:mch_r ~producer
      ~producer_rseed:(Tzel.Felt.of_u64 (2000 + rseed_offset))
      ~producer_memo_ct_hash:mch_p
      ()
    in
    let amount = Int64.add v_pub (Int64.add fee producer_fee) in
    credit_deposit_ok ledger ~pubkey_hash ~amount ();
    (pub, mch_r, mch_p)
  in
  let (pub1, mch1, prod_mch1) =
    prep_shield ~v_pub:3000L ~fee:100_000L ~producer_fee:1L ~rseed_offset:1
  in
  ignore (Tzel.Ledger.apply_shield ledger ~pub:pub1
            ~memo_ct_hash:mch1 ~producer_memo_ct_hash:prod_mch1);
  let (pub2, mch2, prod_mch2) =
    prep_shield ~v_pub:2000L ~fee:100_000L ~producer_fee:1L ~rseed_offset:2
  in
  ignore (Tzel.Ledger.apply_shield ledger ~pub:pub2
            ~memo_ct_hash:mch2 ~producer_memo_ct_hash:prod_mch2);
  Alcotest.(check int) "tree after shields (2 recipient + 2 producer)" 4
    (Tzel.Ledger.tree_size ledger);
  (* Transfer *)
  let root = Tzel.Ledger.current_root ledger in
  let nf1 = Tzel.Hash.hash_tag "nf1" in
  let nf2 = Tzel.Hash.hash_tag "nf2" in
  let tpub : Tzel.Transaction.transfer_public = {
    cm_4 = Tzel.Felt.zero; memo_ct_hash_4 = Tzel.Felt.zero;
    auth_domain; root; nullifiers = [nf1; nf2];
    fee = 100_000L;
    cm_1 = Tzel.Hash.hash_tag "out1";
    cm_2 = Tzel.Hash.hash_tag "out2";
    cm_3 = Tzel.Hash.hash_tag "out3-fee";
    memo_ct_hash_1 = mch; memo_ct_hash_2 = mch; memo_ct_hash_3 = mch;
  } in
  let r = Tzel.Ledger.apply_transfer ledger tpub
    ~memo_ct_hash_change_2:mch
    ~memo_ct_hash_1:mch ~memo_ct_hash_2:mch ~memo_ct_hash_3:mch in
  Alcotest.(check bool) "transfer ok" true (Result.is_ok r);
  Alcotest.(check int) "tree after transfer (4 + 4)" 8
    (Tzel.Ledger.tree_size ledger);
  (* Unshield *)
  let new_root = Tzel.Ledger.current_root ledger in
  let nf3 = Tzel.Hash.hash_tag "nf3" in
  let upub : Tzel.Transaction.unshield_public = {
    asset_pub = Tzel.Felt.zero; cm_change_2 = Tzel.Felt.zero; memo_ct_hash_change_2 = Tzel.Felt.zero;
    auth_domain; root = new_root; nullifiers = [nf3];
    v_pub = 1500L; fee = 100_000L;
    recipient_id = Tzel.Hash.account_id test_l1_recipient;
    cm_change = Tzel.Felt.zero; memo_ct_hash_change = Tzel.Felt.zero;
    cm_fee = Tzel.Hash.hash_tag "fee-cm";
    memo_ct_hash_fee = mch;
  } in
  let r2 = Tzel.Ledger.apply_unshield ledger
    ~recipient_string:test_l1_recipient ~memo_ct_hash_change_2:mch upub
    ~memo_ct_hash_change:mch ~memo_ct_hash_fee:mch in
  Alcotest.(check bool) "unshield ok" true (Result.is_ok r2);
  Alcotest.(check withdrawal_list) "withdrawal queued" [(test_l1_recipient, 1500L)]
    (Tzel.Ledger.withdrawals ledger)

(* ══════════════════════════════════════════════════════════════════════
   Test registration
   ══════════════════════════════════════════════════════════════════════ *)

let () =
  Alcotest.run "tzel" [
    "blake2s", [
      Alcotest.test_case "empty" `Quick test_blake2s_empty;
      Alcotest.test_case "abc" `Quick test_blake2s_abc;
      Alcotest.test_case "personalization" `Quick test_blake2s_personal;
      Alcotest.test_case "empty personal" `Quick test_blake2s_empty_personal;
      Alcotest.test_case "long input" `Quick test_blake2s_long_input;
      Alcotest.test_case "deterministic" `Quick test_blake2s_deterministic;
      Alcotest.test_case "all personalizations" `Quick test_blake2s_all_personalizations;
    ];
    "felt", [
      Alcotest.test_case "truncation" `Quick test_felt_truncation;
      Alcotest.test_case "zero" `Quick test_felt_zero;
      Alcotest.test_case "of_u64" `Quick test_felt_of_u64;
      Alcotest.test_case "of_u32" `Quick test_felt_of_u32;
      Alcotest.test_case "of_int" `Quick test_felt_of_int;
      Alcotest.test_case "of_bytes_raw" `Quick test_felt_of_bytes_raw;
      Alcotest.test_case "to_bytes" `Quick test_felt_to_bytes;
      Alcotest.test_case "hex roundtrip" `Quick test_felt_hex_roundtrip;
      Alcotest.test_case "compare" `Quick test_felt_compare;
      Alcotest.test_case "equal" `Quick test_felt_equal;
    ];
    "hash", [
      Alcotest.test_case "hash_tag" `Quick test_hash_tag;
      Alcotest.test_case "felt_tag constants" `Quick test_felt_tag_constants;
      Alcotest.test_case "hash1" `Quick test_hash1;
      Alcotest.test_case "hash2" `Quick test_hash2;
      Alcotest.test_case "personalized distinct" `Quick test_hash_personalized_distinct;
      Alcotest.test_case "nk_spend" `Quick test_hash_nk_spend;
      Alcotest.test_case "nk_tag" `Quick test_hash_nk_tag;
      Alcotest.test_case "owner" `Quick test_hash_owner;
      Alcotest.test_case "sighash" `Quick test_hash_sighash;
      Alcotest.test_case "memo" `Quick test_hash_memo;
      Alcotest.test_case "derive_rcm" `Quick test_derive_rcm;
      Alcotest.test_case "keccak256 known answers" `Quick test_keccak256_known_answers;
      Alcotest.test_case "statement hash layout" `Quick test_statement_hash_layout;
      Alcotest.test_case "hash_commit" `Quick test_hash_commit;
      Alcotest.test_case "hash_commit HASHES.md layout" `Quick test_hash_commit_layout;
      Alcotest.test_case "hash_commit u64::MAX fixture" `Quick test_hash_commit_u64_max_cross_impl_fixture;
      Alcotest.test_case "account_id" `Quick test_account_id;
    ];
    "lms", [
      Alcotest.test_case "parameters" `Quick test_lms_parameters;
      Alcotest.test_case "coef msb first" `Quick test_lms_coef_is_msb_first;
      Alcotest.test_case "checksum digits" `Quick test_lms_checksum_digits;
      Alcotest.test_case "pub seed shape" `Quick test_lms_pub_seed_shape;
      Alcotest.test_case "chain step layout" `Quick test_lms_chain_step_layout;
      Alcotest.test_case "sign/verify and binding" `Quick test_lms_sign_verify_roundtrip_and_binding;
      Alcotest.test_case "malformed inputs" `Quick test_lms_rejects_malformed_inputs;
      Alcotest.test_case "target sum" `Quick test_lms_target_sum;
      Alcotest.test_case "deterministic signing" `Quick test_lms_deterministic_signing;
      Alcotest.test_case "auth leaf binding" `Quick test_lms_signature_binds_to_auth_leaf;
    ];
    "merkle", [
      Alcotest.test_case "zero root" `Quick test_merkle_zero_root;
      Alcotest.test_case "path all positions" `Quick test_merkle_path;
      Alcotest.test_case "single leaf" `Quick test_merkle_single_leaf;
      Alcotest.test_case "root_from_path" `Quick test_merkle_root_from_path;
      Alcotest.test_case "wrong leaf" `Quick test_merkle_wrong_leaf;
      Alcotest.test_case "append tree" `Quick test_merkle_append_tree;
      Alcotest.test_case "tree full" `Quick test_merkle_tree_full;
      Alcotest.test_case "with_leaves path" `Quick test_merkle_with_leaves_path;
      Alcotest.test_case "path out of range" `Quick test_merkle_path_out_of_range;
      Alcotest.test_case "get_leaves" `Quick test_merkle_get_leaves;
      Alcotest.test_case "incremental matches materialized" `Quick test_merkle_incremental_matches_materialized;
    ];
    "keys", [
      Alcotest.test_case "hierarchy" `Quick test_key_hierarchy;
      Alcotest.test_case "determinism" `Quick test_key_determinism;
      Alcotest.test_case "derive_diversifier" `Quick test_key_derive_diversifier;
      Alcotest.test_case "derive_ask" `Quick test_key_derive_ask;
      Alcotest.test_case "derive nk_spend/tag" `Quick test_key_derive_nk_spend_tag;
      Alcotest.test_case "auth pub seeds differ" `Quick test_key_auth_pub_seeds_differ;
      Alcotest.test_case "auth leaf small merkle" `Quick test_key_auth_leaf_small_merkle;
      Alcotest.test_case "lms subtree root small depth" `Quick test_key_lms_subtree_root_small_depth;
      Alcotest.test_case "lms subtree root height zero" `Quick test_key_lms_subtree_root_height_zero_is_leaf;
      Alcotest.test_case "lms root/path inner small depth" `Quick test_key_lms_root_and_path_inner_small_depth;
      Alcotest.test_case "lms root/path offset subtree" `Quick test_key_lms_root_and_path_inner_nonzero_start;
      Alcotest.test_case "lms root/path outside subtree" `Quick test_key_lms_root_and_path_inner_outside_subtree_returns_none;
      Alcotest.test_case "lms subtree root offset subtree" `Quick test_key_lms_subtree_root_nonzero_start;
      Alcotest.test_case "lms node hash domain separation" `Quick test_key_lms_node_hash_domain_separation;
      Alcotest.test_case "lms root from leaf numbering" `Quick test_key_lms_root_from_leaf_matches_small_subtree;
      Alcotest.test_case "owner tag binding" `Quick test_owner_tag_binding;
      Alcotest.test_case "owner tag binds root and pub_seed" `Quick test_owner_tag_binds_root_and_pub_seed;
      Alcotest.test_case "to_payment_address" `Quick test_key_to_payment_address;
      Alcotest.test_case "multiple indices" `Quick test_key_address_multiple_indices;
      Alcotest.test_case "full depth wrappers trap" `Quick test_key_full_depth_wrappers_trap;
    ];
    "note", [
      Alcotest.test_case "commitment" `Quick test_note_commitment;
      Alcotest.test_case "determinism" `Quick test_note_determinism;
      Alcotest.test_case "nullifier" `Quick test_note_nullifier;
      Alcotest.test_case "create_from_parts" `Quick test_note_create_from_parts;
      Alcotest.test_case "different values" `Quick test_note_different_values;
      Alcotest.test_case "different rseed" `Quick test_note_different_rseed;
      Alcotest.test_case "zero value" `Quick test_note_zero_value;
      Alcotest.test_case "different nk_spend" `Quick test_note_nullifier_different_nk_spend;
    ];
    "transaction", [
      Alcotest.test_case "sighash transfer" `Quick test_sighash_transfer;
      Alcotest.test_case "sighash unshield" `Quick test_sighash_unshield;
      Alcotest.test_case "transfer vs unshield" `Quick test_sighash_transfer_unshield_distinct;
      Alcotest.test_case "sighash == rust core golden" `Quick test_sighash_matches_rust_core_golden;
      Alcotest.test_case "build shield" `Quick test_build_shield;
      Alcotest.test_case "build output" `Quick test_build_output;
      Alcotest.test_case "build transfer public" `Quick test_build_transfer_public;
      Alcotest.test_case "build unshield public" `Quick test_build_unshield_public;
      Alcotest.test_case "build unshield no change" `Quick test_build_unshield_no_change;
      Alcotest.test_case "sign/verify inputs" `Quick test_sign_verify_inputs;
      Alcotest.test_case "sign wrong sighash" `Quick test_sign_wrong_sighash;
    ];
    "crypto", [
      Alcotest.test_case "chacha20 roundtrip" `Quick test_chacha20_roundtrip;
      Alcotest.test_case "detection tag" `Quick test_detection_tag;
      Alcotest.test_case "detection tag deterministic" `Quick test_detection_tag_deterministic;
      Alcotest.test_case "memo encode/decode" `Quick test_memo_encode_decode;
      Alcotest.test_case "memo zero" `Quick test_memo_encode_decode_zero;
      Alcotest.test_case "memo max value" `Quick test_memo_encode_max_value;
      Alcotest.test_case "no_memo" `Quick test_no_memo;
      Alcotest.test_case "text_memo padding" `Quick test_text_memo_padding;
      Alcotest.test_case "encrypt/decrypt memo" `Quick test_encrypt_memo_decrypt_memo;
      Alcotest.test_case "decrypt wrong key" `Quick test_decrypt_wrong_key;
      Alcotest.test_case "kem seed derivation" `Quick test_kem_seed_derivation;
      Alcotest.test_case "kem keygen det" `Quick test_kem_keygen_deterministic;
      Alcotest.test_case "kem encaps/decaps" `Quick test_kem_encaps_decaps;
      Alcotest.test_case "kem encaps derand" `Quick test_kem_encaps_derand;
      Alcotest.test_case "kem implicit rejection" `Quick test_kem_implicit_rejection;
      Alcotest.test_case "kem official KAT" `Quick test_kem_official_kat;
      Alcotest.test_case "kem derive keypairs" `Quick test_kem_derive_keypairs;
      Alcotest.test_case "full note encrypt/decrypt" `Quick test_full_note_encrypt_decrypt;
      Alcotest.test_case "detection check" `Quick test_detection_check;
    ];
    "encoding", [
      Alcotest.test_case "encrypted note" `Quick test_encoding_encrypted_note;
      Alcotest.test_case "published note" `Quick test_encoding_published_note;
      Alcotest.test_case "note memo" `Quick test_encoding_note_memo;
      Alcotest.test_case "u16_le" `Quick test_encoding_u16_le;
      Alcotest.test_case "u64_le" `Quick test_encoding_u64_le;
      Alcotest.test_case "u16 boundary" `Quick test_encoding_u16_boundary;
      Alcotest.test_case "u64 boundary" `Quick test_encoding_u64_boundary;
      Alcotest.test_case "payment address wire" `Quick test_payment_address_wire;
      Alcotest.test_case "memo_ct_hash det" `Quick test_memo_ct_hash_deterministic;
      Alcotest.test_case "json encrypted note" `Quick test_encoding_json_encrypted_note;
      Alcotest.test_case "json published note" `Quick test_encoding_json_published_note;
      Alcotest.test_case "json payment address" `Quick test_encoding_json_payment_address;
      Alcotest.test_case "hex helpers" `Quick test_encoding_hex_helpers;
    ];
    "ledger", [
      Alcotest.test_case "shield flow" `Quick test_shield_flow;
      Alcotest.test_case "shield underfund" `Quick test_shield_balance_underfund;
      Alcotest.test_case "shield overfund residual" `Quick test_shield_balance_overfund_keeps_residual;
      Alcotest.test_case "shield memo mismatch" `Quick test_shield_memo_mismatch;
      Alcotest.test_case "transfer" `Quick test_ledger_transfer;
      Alcotest.test_case "transfer wrong domain" `Quick test_ledger_transfer_wrong_domain;
      Alcotest.test_case "transfer unknown root" `Quick test_ledger_transfer_unknown_root;
      Alcotest.test_case "unshield change cm without encrypted note" `Quick
        test_ledger_unshield_change_cm_without_note;
      Alcotest.test_case "nullifier double spend" `Quick test_ledger_nullifier_double_spend;
      Alcotest.test_case "duplicate nf in tx" `Quick test_ledger_duplicate_nullifier_in_tx;
      Alcotest.test_case "transfer memo mismatch" `Quick test_ledger_transfer_memo_mismatch;
      Alcotest.test_case "unshield" `Quick test_ledger_unshield;
      Alcotest.test_case "unshield with change" `Quick test_ledger_unshield_with_change;
      Alcotest.test_case "unshield invalid recipient" `Quick test_ledger_unshield_rejects_invalid_l1_recipient;
      Alcotest.test_case "unshield wrong recipient" `Quick test_ledger_unshield_wrong_recipient;
      Alcotest.test_case "unshield wrong domain" `Quick test_ledger_unshield_wrong_domain;
      Alcotest.test_case "unshield change memo mismatch" `Quick test_ledger_unshield_change_memo_mismatch;
      Alcotest.test_case "unshield change_2 memo mismatch" `Quick test_ledger_unshield_change_2_memo_mismatch;
      Alcotest.test_case "unshield zero change rejects nonzero memo hash" `Quick test_ledger_unshield_zero_change_rejects_nonzero_memo_hash;
      Alcotest.test_case "unshield accepts KT1 recipient" `Quick test_ledger_unshield_accepts_kt1_recipient;
      Alcotest.test_case "unshield fee memo mismatch" `Quick test_ledger_unshield_fee_memo_mismatch;
      Alcotest.test_case "fa2 derive_asset_id golden" `Quick test_asset_registry_derive_asset_id_golden;
      Alcotest.test_case "fa2 registry compose+lookup" `Quick test_asset_registry_compose_and_lookup;
      Alcotest.test_case "fa2 shield dual pool" `Quick test_fa2_shield_dual_pool;
      Alcotest.test_case "fa2 shield requires tez pool" `Quick test_fa2_shield_requires_tez_pool;
      Alcotest.test_case "fa2 shield debit overflow rejected" `Quick test_fa2_shield_debit_overflow_rejected;
      Alcotest.test_case "fa2 unshield records asset" `Quick test_fa2_unshield_records_asset;
      Alcotest.test_case "root history" `Quick test_ledger_root_history;
      Alcotest.test_case "root history prunes oldest" `Quick test_ledger_root_history_prunes_oldest;
      Alcotest.test_case "empty nullifiers" `Quick test_ledger_check_nullifiers_empty;
    ];
    "rust-parity", [
      Alcotest.test_case "shield rejections" `Quick test_parity_shield_rejections;
      Alcotest.test_case "transfer rejections" `Quick test_parity_transfer_rejections;
      Alcotest.test_case "unshield rejections" `Quick test_parity_unshield_rejections;
      Alcotest.test_case "deposit overflow" `Quick test_parity_deposit_overflow;
      Alcotest.test_case "root recorded once per tx" `Quick test_root_recorded_once_per_tx;
      Alcotest.test_case "decoders reject bad lengths" `Quick test_decoders_reject_bad_lengths;
      Alcotest.test_case "decoders reject wide tag" `Quick test_decoders_reject_wide_tag;
      Alcotest.test_case "felt checked decoding" `Quick test_felt_checked_decoding;
      Alcotest.test_case "kem decaps bad lengths" `Quick test_kem_decaps_rejects_bad_lengths;
    ];
    "integration", [
      Alcotest.test_case "multi shield/transfer/unshield" `Quick test_multi_shield_transfer_unshield;
    ];
  ]
