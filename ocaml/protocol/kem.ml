(* TzEL's memo/detection KEM: FrodoKEM-976-SHAKE (see Frodokem), plus the
   protocol-level key and coin derivation. Mirrors core/src/kem.rs and the
   KEM derivation in core/src/lib.rs; see spec § "Exact deterministic
   FrodoKEM derivation". *)

let ek_size = Frodokem.pk_size              (* 15632 *)
let dk_size = Frodokem.sk_size              (* 31296 *)
let ct_size = Frodokem.ct_size              (* 15792 *)
let ss_size = Frodokem.len_ss               (* 24 *)
let keygen_seed_size = Frodokem.keygen_randomness_size   (* 88 *)
let encaps_coins_size = Frodokem.encaps_coins_size       (* 72 *)

type encapsulation_key = bytes
type decapsulation_key = bytes
type ciphertext = bytes
type shared_secret = bytes

(* Expand(prefix, x, len): consecutive 24-byte prefixes of
   H(felt_tag(prefix ^ "1"), x), H(felt_tag(prefix ^ "2"), x), ...
   Only 24 of the 32 bytes of each felt-truncated hash are used. *)
let expand ~prefix (x : bytes) (len : int) : bytes =
  let chunk = 24 in
  let out = Bytes.create len in
  let i = ref 0 in
  while !i * chunk < len do
    let tag = Hash.felt_tag (prefix ^ string_of_int (!i + 1)) in
    let h = Hash.hash2 tag x in
    let take = min chunk (len - (!i * chunk)) in
    Bytes.blit h 0 out (!i * chunk) take;
    incr i
  done;
  out

(* Deterministic key generation from the 88-byte FrodoKEM randomness
   s || seedSE || z. Returns (encapsulation_key, decapsulation_key). *)
let keygen_det (seed : bytes) : encapsulation_key * decapsulation_key =
  if Bytes.length seed <> keygen_seed_size then
    invalid_arg "Kem.keygen_det: seed must be 88 bytes";
  Frodokem.keypair seed

(* Deterministic encapsulation from explicit mu || salt (72 bytes). *)
let encaps_with_coins (ek : encapsulation_key) (coins : bytes) : shared_secret * ciphertext =
  let (ct, ss) = Frodokem.encaps_with_coins ek coins in
  (ss, ct)

(* Deterministic encapsulation from a 32-byte ephemeral, expanded to
   mu || salt = Expand("frodo-e", ephemeral, 72). *)
let encaps_derand (ek : encapsulation_key) (ephemeral : bytes) : shared_secret * ciphertext =
  if Bytes.length ephemeral <> 32 then
    invalid_arg "Kem.encaps_derand: ephemeral must be 32 bytes";
  encaps_with_coins ek (expand ~prefix:"frodo-e" ephemeral encaps_coins_size)

let random_bytes n =
  let ic = open_in_bin "/dev/urandom" in
  Fun.protect ~finally:(fun () -> close_in ic) (fun () ->
      Bytes.of_string (really_input_string ic n))

(* Randomized encapsulation. *)
let encaps (ek : encapsulation_key) : shared_secret * ciphertext =
  encaps_derand ek (random_bytes 32)

(* Decapsulation with implicit rejection: any well-sized ciphertext yields
   a shared secret (pseudo-random if the ciphertext is invalid). A
   wrong-length key or ciphertext (e.g. from an untrusted note) is an
   [Error], never an exception; callers skip such notes. *)
let decaps (dk : decapsulation_key) (ct : ciphertext) : (shared_secret, string) result =
  if Bytes.length dk <> dk_size then
    Error (Printf.sprintf "bad decapsulation key length: got %d bytes, expected %d"
             (Bytes.length dk) dk_size)
  else if Bytes.length ct <> ct_size then
    Error (Printf.sprintf "bad KEM ciphertext length: got %d bytes, expected %d"
             (Bytes.length ct) ct_size)
  else Ok (Frodokem.decaps dk ct)

(* ── Per-address keygen seeds (spec steps 1-8) ──
   base_j = H(H(TAG_FRODO_V, view_root), j_felt);  seed = Expand("frodo-v", base_j, 88)
   and likewise with TAG_FRODO_D / "frodo-d" for detection. *)
let derive_seed ~tag ~prefix (root : Felt.t) (j : int) : bytes =
  let base = Hash.hash2 (Hash.hash2 tag root) (Felt.of_int j) in
  expand ~prefix base keygen_seed_size

let derive_view_seed (view_root : Felt.t) (j : int) : bytes =
  derive_seed ~tag:Hash.tag_frodo_v ~prefix:"frodo-v" view_root j

let derive_detect_seed (detect_root : Felt.t) (j : int) : bytes =
  derive_seed ~tag:Hash.tag_frodo_d ~prefix:"frodo-d" detect_root j

let derive_view_keypair (view_root : Felt.t) (j : int) : encapsulation_key * decapsulation_key =
  keygen_det (derive_view_seed view_root j)

let derive_detect_keypair (detect_root : Felt.t) (j : int) : encapsulation_key * decapsulation_key =
  keygen_det (derive_detect_seed detect_root j)
