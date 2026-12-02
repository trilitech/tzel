
type felt = bytes

(** val lms_chain_hash : felt -> int -> int -> int -> felt -> felt **)

let lms_chain_hash = Tzel.Lms.chain_step

(** val lmots_chain_step : felt -> felt -> int -> int -> int -> felt **)

let lmots_chain_step x auth_pub_seed q i j =
  lms_chain_hash auth_pub_seed q i j x
