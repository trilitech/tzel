(** Differential fuzzer: Rocq-extracted lmots_chain_step vs OCaml port.

    Generates random (x, auth_pub_seed, q, i, j) inputs and asserts
    that the extracted Rocq function and the OCaml protocol-port
    function produce byte-identical output; also checks that
    iterating the extracted step matches the port's own chain loop
    [Tzel.Lms.chain].

    A divergence here means either:
    - The Rocq model doesn't match the OCaml port (argument order,
      step numbering), or
    - The extraction is wrong.

    [tzel_lms.ml]/[tzel_lms.mli] in this directory are checked-in
    copies of the extraction output (coq/Impl/tzel_lms.ml and .mli). *)

let random_bytes n =
  let b = Bytes.create n in
  for k = 0 to n - 1 do
    Bytes.set_uint8 b k (Random.int 256)
  done;
  b

(** Canonical [auth_pub_seed]: a 16-byte identifier I followed by 16
    zero bytes. *)
let random_pub_seed () =
  let b = Bytes.make 32 '\x00' in
  Bytes.blit (random_bytes 16) 0 b 0 16;
  b

let felt_to_hex (b : bytes) : string =
  let buf = Buffer.create 64 in
  Bytes.iter (fun c -> Buffer.add_string buf (Printf.sprintf "%02x" (Char.code c))) b;
  Buffer.contents buf

(** The OCaml protocol port's chain step — our reference. *)
let port_chain_step x auth_pub_seed q i j = Tzel.Lms.chain_step auth_pub_seed q i j x

(** The Rocq-extracted chain step — what we're testing. *)
let extracted_chain_step x auth_pub_seed q i j =
  Tzel_lms.lmots_chain_step x auth_pub_seed q i j

let gen_chain_input =
  QCheck.Gen.(
    let* _seed = int in
    let x = random_bytes 32 in
    let auth_pub_seed = random_pub_seed () in
    let* q = 0 -- (Tzel.Lms.auth_tree_size - 1) in
    let* i = 0 -- (Tzel.Lms.p - 1) in
    let* j = 0 -- (Tzel.Lms.chain_len - 1) in
    return (x, auth_pub_seed, q, i, j))

let arb_chain_input =
  QCheck.make gen_chain_input ~print:(fun (x, ps, q, i, j) ->
      Printf.sprintf "x=%s auth_pub_seed=%s q=%d i=%d j=%d" (felt_to_hex x)
        (felt_to_hex ps) q i j)

(** Iterate the extracted step for j = from .. to_-1. *)
let iter_extracted x auth_pub_seed q i from to_ =
  let current = ref x in
  for j = from to to_ - 1 do
    current := extracted_chain_step !current auth_pub_seed q i j
  done;
  !current

let gen_chain_multi_input =
  QCheck.Gen.(
    let* _seed = int in
    let x = random_bytes 32 in
    let auth_pub_seed = random_pub_seed () in
    let* q = 0 -- (Tzel.Lms.auth_tree_size - 1) in
    let* i = 0 -- (Tzel.Lms.p - 1) in
    let* from = 0 -- Tzel.Lms.chain_len in
    return (x, auth_pub_seed, q, i, from))

let arb_chain_multi_input =
  QCheck.make gen_chain_multi_input ~print:(fun (x, ps, q, i, from) ->
      Printf.sprintf "x=%s auth_pub_seed=%s q=%d i=%d from=%d" (felt_to_hex x)
        (felt_to_hex ps) q i from)

let test_single_step =
  QCheck_alcotest.to_alcotest
    (QCheck.Test.make ~count:10000 ~name:"chain_step: extracted = port"
       arb_chain_input (fun (x, auth_pub_seed, q, i, j) ->
         Bytes.equal
           (extracted_chain_step x auth_pub_seed q i j)
           (port_chain_step x auth_pub_seed q i j)))

let test_multi_step =
  QCheck_alcotest.to_alcotest
    (QCheck.Test.make ~count:5000
       ~name:"chain: iterated extracted = port (from .. 2^w-1)"
       arb_chain_multi_input (fun (x, auth_pub_seed, q, i, from) ->
         let to_ = Tzel.Lms.chain_len in
         let id = Tzel.Lms.id_of_pub_seed auth_pub_seed in
         Bytes.equal
           (iter_extracted x auth_pub_seed q i from to_)
           (Tzel.Lms.chain id q i x from to_)))

let () =
  Alcotest.run "extraction-diff"
    [ ("lmots_chain_step", [ test_single_step; test_multi_step ]) ]
