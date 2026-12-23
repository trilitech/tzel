(* Asset ids. ASSET_TEZ is zero; every other asset id is
   derive_asset_id(s) = H("tzel:asset:" || s). The zone derives a token's
   id from s = token_ref ";k=" k (specs/tezosx-detailed.md §6); the tests
   pin it on a KT1 string, as Rust core's [derive_asset_id] fixtures do. *)

let asset_tez : Felt.t = Felt.zero

let derive_asset_id (s : string) : Felt.t =
  Hash.hash_bytes (Bytes.of_string ("tzel:asset:" ^ s))
