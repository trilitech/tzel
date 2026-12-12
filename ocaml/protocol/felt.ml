(* Felt252: 32-byte little-endian values with top 5 bits cleared.
   All protocol hash outputs are truncated to [0, 2^251). *)

type t = bytes

let zero = Bytes.make 32 '\x00'

let size = 32

let of_bytes b =
  if Bytes.length b <> size then invalid_arg "Felt.of_bytes: expected 32 bytes";
  let r = Bytes.copy b in
  let last = Bytes.get_uint8 r 31 in
  Bytes.set_uint8 r 31 (last land 0x07);
  r

(* Raw 32-byte copy, no truncation. Raises [Invalid_argument] on a wrong
   length; decoders of untrusted input use [of_bytes_checked]. *)
let of_bytes_raw b =
  if Bytes.length b <> size then invalid_arg "Felt.of_bytes_raw: expected 32 bytes";
  Bytes.copy b

(* Canonical felt252 as produced by every protocol hash: < 2^251, i.e. the
   top 5 bits of the little-endian byte 31 are clear. *)
let is_canonical t = Bytes.length t = size && Bytes.get_uint8 t 31 land 0xF8 = 0

(* Checked wire/JSON felt decode, matching Rust's rule exactly: Rust
   (core::canonical_wire::wire_to_felt and serde `hex_f`) requires exactly
   32 bytes but does NOT reject values >= 2^251, so neither does this —
   rejecting them here would make OCaml refuse notes/addresses that Rust
   accepts. Use [of_bytes_canonical] where a < 2^251 value is required. *)
let of_bytes_checked b =
  if Bytes.length b <> size then
    Error (Printf.sprintf "bad felt length: got %d bytes, expected %d" (Bytes.length b) size)
  else Ok (Bytes.copy b)

(* Like [of_bytes_checked] but also rejects non-canonical values
   (>= 2^251). Same rule as apps/ledger `parse_felt_be_hex`. *)
let of_bytes_canonical b =
  match of_bytes_checked b with
  | Error _ as e -> e
  | Ok t when not (is_canonical t) -> Error "non-canonical felt252 (>= 2^251)"
  | Ok _ as ok -> ok

let to_bytes t = Bytes.copy t

let of_int64 v =
  let b = Bytes.make 32 '\x00' in
  Bytes.set_int64_le b 0 v;
  b

let of_u64 v =
  let b = Bytes.make 32 '\x00' in
  Bytes.set_uint8 b 0 (v land 0xFF);
  Bytes.set_uint8 b 1 ((v lsr 8) land 0xFF);
  Bytes.set_uint8 b 2 ((v lsr 16) land 0xFF);
  Bytes.set_uint8 b 3 ((v lsr 24) land 0xFF);
  Bytes.set_uint8 b 4 ((v lsr 32) land 0xFF);
  Bytes.set_uint8 b 5 ((v lsr 40) land 0xFF);
  Bytes.set_uint8 b 6 ((v lsr 48) land 0xFF);
  Bytes.set_uint8 b 7 ((v lsr 56) land 0xFF);
  b

let of_u32 v = of_u64 v

let of_int = of_u64

let equal a b = Bytes.equal a b

let to_hex t = Hex.show (Hex.of_bytes t)

let bytes_of_hex_opt s =
  let is_hex c =
    (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
  in
  if String.length s mod 2 <> 0 || not (String.for_all is_hex s) then None
  else Some (Hex.to_bytes (`Hex s))

(* Checked hex decode (Rust `hex_f` rule: valid hex, exactly 32 bytes). *)
let of_hex_checked s =
  match bytes_of_hex_opt s with
  | None -> Error "invalid felt hex"
  | Some b -> of_bytes_checked b

(* Checked hex decode that also requires a canonical (< 2^251) value. *)
let of_hex_canonical s =
  match bytes_of_hex_opt s with
  | None -> Error "invalid felt hex"
  | Some b -> of_bytes_canonical b

(* Raising variant for trusted input (tests, generators). *)
let of_hex s =
  match of_hex_checked s with
  | Ok t -> t
  | Error e -> invalid_arg ("Felt.of_hex: " ^ e)

let compare a b = Bytes.compare a b

let is_zero t = Bytes.equal t zero
