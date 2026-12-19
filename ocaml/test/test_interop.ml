let bytes_of_hex s = Hex.to_bytes (`Hex s)
let felt_of_hex s = bytes_of_hex s
let credit_deposit_ok ledger ?asset_id ~pubkey_hash ~amount () =
  match Tzel.Ledger.credit_deposit ledger ?asset_id ~pubkey_hash ~amount () with
  | Ok () -> ()
  | Error e -> Alcotest.failf "credit_deposit: %s" e


let json_string = function `String s -> s | _ -> failwith "expected string"
let json_int = function `Int n -> n | _ -> failwith "expected int"
let json_list = function `List l -> l | _ -> failwith "expected list"
let json_assoc = function `Assoc a -> a | _ -> failwith "expected assoc"
let json_field key j = List.assoc key (json_assoc j)

(* The scenario carries no (blind, auth tree) for the deposit pool; any
   deterministic pool id works for the ledger transition. This is the one
   cross_impl_interop.rs synthesizes, hash(auth_domain || cm || producer_cm). *)
let synthetic_pubkey_hash ~auth_domain cm producer_cm =
  Tzel.Hash.hash_bytes (Bytes.concat Bytes.empty [auth_domain; cm; producer_cm])

let withdrawal_list =
  Alcotest.(list (pair string int64))

let rec find_manifest_up dir remaining =
  let candidate = Filename.concat dir "Cargo.toml" in
  if Sys.file_exists candidate then Some candidate
  else if remaining = 0 then None
  else
    let parent = Filename.dirname dir in
    if parent = dir then None else find_manifest_up parent (remaining - 1)

let cargo_manifest_path () =
  let starts =
    [ Sys.getcwd ();
      Filename.dirname Sys.executable_name;
      Filename.concat (Filename.dirname Sys.executable_name) "..";
      Filename.concat (Filename.dirname Sys.executable_name) "../.."; ]
  in
  let starts =
    List.map (fun p -> try Unix.realpath p with _ -> p) starts
    |> List.sort_uniq String.compare
  in
  match List.find_map (fun dir -> find_manifest_up dir 8) starts with
  | Some path -> path
  | None -> failwith "could not locate repository Cargo.toml"

let read_command_output cmd args =
  let ic = Unix.open_process_args_in cmd args in
  let buf = Buffer.create 4096 in
  (try
     while true do
       Buffer.add_string buf (input_line ic);
       Buffer.add_char buf '\n'
     done
   with End_of_file -> ());
  match Unix.close_process_in ic with
  | Unix.WEXITED 0 -> Buffer.contents buf
  | _ -> failwith "command failed"

let rust_scenario_json () =
  let manifest = cargo_manifest_path () in
  read_command_output "cargo"
    [|
      "cargo"; "run"; "-q"; "--manifest-path"; manifest;
      "-p"; "tzel-services"; "--bin"; "gen-interop-scenario";
    |]

(* The Rust generator is deterministic; run it once and share the parsed
   JSON across the tez and FA2 tests. *)
let rust_scenario = lazy (Yojson.Basic.from_string (rust_scenario_json ()))

(* Final ledger state must match what the generating (Rust) side
   computed: full withdrawal records (asset_id included), tree size,
   nullifier count, the final tree root and the root-history length. *)
let check_final_state what ledger expected =
  let expected_w =
    json_list (json_field "withdrawals" expected)
    |> List.map (fun entry ->
         (Tzel.Felt.to_hex (felt_of_hex (json_string (json_field "asset_id" entry))),
          json_string (json_field "recipient" entry),
          Int64.of_int (json_int (json_field "amount" entry))))
  in
  let got_w =
    List.map (fun (a, r, amt) -> (Tzel.Felt.to_hex a, r, amt))
      (Tzel.Ledger.withdrawal_records ledger)
  in
  Alcotest.(check (list (triple string string int64)))
    (what ^ ": withdrawals (asset_id, recipient, amount)") expected_w got_w;
  Alcotest.(check int) (what ^ ": tree size")
    (json_int (json_field "tree_size" expected))
    (Tzel.Ledger.tree_size ledger);
  Alcotest.(check int) (what ^ ": nullifier count")
    (json_int (json_field "nullifier_count" expected))
    (Hashtbl.length ledger.nullifier_set);
  Alcotest.(check string) (what ^ ": final root (Rust vs OCaml)")
    (json_string (json_field "final_root" expected))
    (Tzel.Felt.to_hex (Tzel.Ledger.current_root ledger));
  Alcotest.(check int) (what ^ ": root history length")
    (json_int (json_field "root_history_len" expected))
    (Queue.length ledger.root_history)

let test_rust_wallet_scenario_applies_on_ocaml_ledger () =
  let json = Lazy.force rust_scenario in
  let auth_domain = felt_of_hex (json_string (json_field "auth_domain" json)) in
  let initial_alice_balance = Int64.of_int (json_int (json_field "initial_alice_balance" json)) in
  let ledger = Tzel.Ledger.create ~auth_domain in

  (* Shield: pool-keyed. The Rust scenario carries the recipient +
     producer notes only (no `(blind, auth_root)`); for cross-impl
     equivalence we just need a deterministic pubkey_hash to seed the
     pool with — synthesize it from the scenario's public fields and
     credit that pool with the exact debit. *)
  let shield = json_field "shield" json in
  let shield_v = Int64.of_int (json_int (json_field "v" shield)) in
  let shield_fee = Int64.of_int (json_int (json_field "fee" shield)) in
  let shield_producer_fee = Int64.of_int (json_int (json_field "producer_fee" shield)) in
  let shield_cm = felt_of_hex (json_string (json_field "cm" shield)) in
  let shield_producer_cm = felt_of_hex (json_string (json_field "producer_cm" shield)) in
  let shield_mch = felt_of_hex (json_string (json_field "memo_ct_hash" shield)) in
  let shield_prod_mch = felt_of_hex (json_string (json_field "producer_memo_ct_hash" shield)) in
  let shield_pubkey_hash = synthetic_pubkey_hash ~auth_domain shield_cm shield_producer_cm in
  let shield_pub : Tzel.Transaction.shield_public = {
    asset_new = Tzel.Felt.zero;
    auth_domain;
    pubkey_hash = shield_pubkey_hash;
    v_pub = shield_v; fee = shield_fee; producer_fee = shield_producer_fee;
    cm_new = shield_cm; cm_producer = shield_producer_cm;
    memo_ct_hash = shield_mch; producer_memo_ct_hash = shield_prod_mch;
  } in
  let exact_debit =
    Int64.add shield_v (Int64.add shield_fee shield_producer_fee)
  in
  credit_deposit_ok ledger
    ~pubkey_hash:shield_pubkey_hash ~amount:exact_debit ();
  begin match Tzel.Ledger.apply_shield ledger ~pub:shield_pub
                ~memo_ct_hash:shield_mch
                ~producer_memo_ct_hash:shield_prod_mch with
  | Ok () -> ()
  | Error e -> Alcotest.failf "shield failed: %s" e
  end;
  ignore initial_alice_balance;

  (* Transfer: 4 outputs (recipient, change_1, zero-value change_2,
     producer fee). *)
  let transfer = json_field "transfer" json in
  let transfer_pub : Tzel.Transaction.transfer_public = {
    auth_domain;
    root = felt_of_hex (json_string (json_field "root" transfer));
    nullifiers = List.map (fun x -> felt_of_hex (json_string x))
      (json_list (json_field "nullifiers" transfer));
    fee = Int64.of_int (json_int (json_field "fee" transfer));
    cm_1 = felt_of_hex (json_string (json_field "cm_1" transfer));
    cm_2 = felt_of_hex (json_string (json_field "cm_2" transfer));
    cm_3 = felt_of_hex (json_string (json_field "cm_3" transfer));
    cm_4 = felt_of_hex (json_string (json_field "cm_4" transfer));
    memo_ct_hash_1 = felt_of_hex (json_string (json_field "memo_ct_hash_1" transfer));
    memo_ct_hash_2 = felt_of_hex (json_string (json_field "memo_ct_hash_2" transfer));
    memo_ct_hash_3 = felt_of_hex (json_string (json_field "memo_ct_hash_3" transfer));
    memo_ct_hash_4 = felt_of_hex (json_string (json_field "memo_ct_hash_4" transfer));
  } in
  begin match Tzel.Ledger.apply_transfer ledger
                ~memo_ct_hash_change_2:transfer_pub.memo_ct_hash_3
                transfer_pub
                ~memo_ct_hash_1:transfer_pub.memo_ct_hash_1
                ~memo_ct_hash_2:transfer_pub.memo_ct_hash_2
                (* caller's slot-3 memo is the producer (record slot 4) *)
                ~memo_ct_hash_3:transfer_pub.memo_ct_hash_4 with
  | Ok () -> ()
  | Error e -> Alcotest.failf "transfer failed: %s" e
  end;
  Alcotest.(check bool) "slot 3 (change_2) is a real note" false
    (Tzel.Felt.is_zero transfer_pub.cm_3);
  Alcotest.(check string) "transfer sighash (Rust core vs OCaml)"
    (json_string (json_field "sighash" transfer))
    (Tzel.Felt.to_hex (Tzel.Transaction.transfer_sighash transfer_pub));

  (* Unshield: change (optional) + producer fee. *)
  let unshield = json_field "unshield" json in
  let recipient = json_string (json_field "recipient" unshield) in
  let unshield_pub : Tzel.Transaction.unshield_public = {
    auth_domain;
    root = felt_of_hex (json_string (json_field "root" unshield));
    nullifiers = List.map (fun x -> felt_of_hex (json_string x))
      (json_list (json_field "nullifiers" unshield));
    v_pub = Int64.of_int (json_int (json_field "v_pub" unshield));
    asset_pub = felt_of_hex (json_string (json_field "asset_pub" unshield));
    fee = Int64.of_int (json_int (json_field "fee" unshield));
    recipient_id = Tzel.Hash.account_id recipient;
    cm_change = felt_of_hex (json_string (json_field "cm_change" unshield));
    memo_ct_hash_change = felt_of_hex (json_string (json_field "memo_ct_hash_change" unshield));
    cm_change_2 = felt_of_hex (json_string (json_field "cm_change_2" unshield));
    memo_ct_hash_change_2 = felt_of_hex (json_string (json_field "memo_ct_hash_change_2" unshield));
    cm_fee = felt_of_hex (json_string (json_field "cm_fee" unshield));
    memo_ct_hash_fee = felt_of_hex (json_string (json_field "memo_ct_hash_fee" unshield));
  } in
  begin match Tzel.Ledger.apply_unshield ledger
                ~recipient_string:recipient
                ~memo_ct_hash_change_2:unshield_pub.memo_ct_hash_change_2
                unshield_pub
                ~memo_ct_hash_change:unshield_pub.memo_ct_hash_change
                ~memo_ct_hash_fee:unshield_pub.memo_ct_hash_fee with
  | Ok () -> ()
  | Error e -> Alcotest.failf "unshield failed: %s" e
  end;
  Alcotest.(check string) "unshield sighash (Rust core vs OCaml)"
    (json_string (json_field "sighash" unshield))
    (Tzel.Felt.to_hex (Tzel.Transaction.unshield_sighash unshield_pub));

  check_final_state "tez flow" ledger (json_field "expected" json)

(* Reverse direction of the FA2 round-trip: the Rust generator emits the
   FA2 shield + FA2 unshield, and the OCaml ledger applies them. Exercises
   the OCaml dual-pool shield (FA2 pool funds v only, tez pool funds fee +
   producer fee) and asset-routed withdrawal against Rust-generated
   commitments. *)
let test_rust_fa2_flow_applies_on_ocaml_ledger () =
  let json = Lazy.force rust_scenario in
  let auth_domain = felt_of_hex (json_string (json_field "auth_domain" json)) in
  let fa2 = json_field "fa2" json in
  let asset_id = felt_of_hex (json_string (json_field "asset_id" fa2)) in
  Alcotest.(check bool) "fa2 asset_id is non-tez" true (not (Tzel.Felt.is_zero asset_id));
  let ledger = Tzel.Ledger.create ~auth_domain in

  (* FA2 shield: recipient note carries the FA2 asset, producer note tez. *)
  let shield = json_field "shield" fa2 in
  let shield_v = Int64.of_int (json_int (json_field "v" shield)) in
  let shield_fee = Int64.of_int (json_int (json_field "fee" shield)) in
  let shield_producer_fee = Int64.of_int (json_int (json_field "producer_fee" shield)) in
  let shield_cm = felt_of_hex (json_string (json_field "cm" shield)) in
  let shield_producer_cm = felt_of_hex (json_string (json_field "producer_cm" shield)) in
  let shield_mch = felt_of_hex (json_string (json_field "memo_ct_hash" shield)) in
  let shield_prod_mch = felt_of_hex (json_string (json_field "producer_memo_ct_hash" shield)) in
  let shield_pubkey_hash = synthetic_pubkey_hash ~auth_domain shield_cm shield_producer_cm in
  let shield_pub : Tzel.Transaction.shield_public = {
    asset_new = asset_id;
    auth_domain; pubkey_hash = shield_pubkey_hash;
    v_pub = shield_v; fee = shield_fee; producer_fee = shield_producer_fee;
    cm_new = shield_cm; cm_producer = shield_producer_cm;
    memo_ct_hash = shield_mch; producer_memo_ct_hash = shield_prod_mch;
  } in
  (* Dual-pool funding: FA2 pool covers v; tez pool covers fee + producer_fee. *)
  credit_deposit_ok ledger ~asset_id ~pubkey_hash:shield_pubkey_hash
    ~amount:shield_v ();
  credit_deposit_ok ledger ~pubkey_hash:shield_pubkey_hash
    ~amount:(Int64.add shield_fee shield_producer_fee) ();
  begin match Tzel.Ledger.apply_shield ledger ~pub:shield_pub
                ~memo_ct_hash:shield_mch ~producer_memo_ct_hash:shield_prod_mch with
  | Ok () -> ()
  | Error e -> Alcotest.failf "fa2 shield failed: %s" e
  end;
  (* Both pools drained by the dual-pool debit. *)
  Alcotest.(check bool) "fa2 pool drained" true
    (Option.is_none (Tzel.Ledger.deposit_balance ledger ~asset_id ~pubkey_hash:shield_pubkey_hash ()));
  Alcotest.(check bool) "tez producer pool drained" true
    (Option.is_none (Tzel.Ledger.deposit_balance ledger ~pubkey_hash:shield_pubkey_hash ()));

  (* FA2 unshield: spend the FA2 note and release it to L1. *)
  let unshield = json_field "unshield" fa2 in
  let recipient = json_string (json_field "recipient" unshield) in
  let unshield_pub : Tzel.Transaction.unshield_public = {
    auth_domain;
    root = felt_of_hex (json_string (json_field "root" unshield));
    nullifiers = List.map (fun x -> felt_of_hex (json_string x))
      (json_list (json_field "nullifiers" unshield));
    v_pub = Int64.of_int (json_int (json_field "v_pub" unshield));
    asset_pub = felt_of_hex (json_string (json_field "asset_pub" unshield));
    fee = Int64.of_int (json_int (json_field "fee" unshield));
    recipient_id = Tzel.Hash.account_id recipient;
    cm_change = felt_of_hex (json_string (json_field "cm_change" unshield));
    memo_ct_hash_change = felt_of_hex (json_string (json_field "memo_ct_hash_change" unshield));
    cm_change_2 = felt_of_hex (json_string (json_field "cm_change_2" unshield));
    memo_ct_hash_change_2 = felt_of_hex (json_string (json_field "memo_ct_hash_change_2" unshield));
    cm_fee = felt_of_hex (json_string (json_field "cm_fee" unshield));
    memo_ct_hash_fee = felt_of_hex (json_string (json_field "memo_ct_hash_fee" unshield));
  } in
  begin match Tzel.Ledger.apply_unshield ledger
                ~recipient_string:recipient
                ~memo_ct_hash_change_2:unshield_pub.memo_ct_hash_change_2
                unshield_pub
                ~memo_ct_hash_change:unshield_pub.memo_ct_hash_change
                ~memo_ct_hash_fee:unshield_pub.memo_ct_hash_fee with
  | Ok () -> ()
  | Error e -> Alcotest.failf "fa2 unshield failed: %s" e
  end;
  Alcotest.(check string) "fa2 unshield sighash (Rust core vs OCaml)"
    (json_string (json_field "sighash" unshield))
    (Tzel.Felt.to_hex (Tzel.Transaction.unshield_sighash unshield_pub));

  (* The withdrawal record is routed by the FA2 asset_id (not tez). *)
  let expected = json_field "expected" fa2 in
  let expected_w =
    json_list (json_field "withdrawals" expected)
    |> List.map (fun entry ->
         (felt_of_hex (json_string (json_field "asset_id" entry)),
          json_string (json_field "recipient" entry),
          Int64.of_int (json_int (json_field "amount" entry))))
  in
  begin match Tzel.Ledger.withdrawal_records ledger, expected_w with
  | [(a, r, amt)], [(ea, er, eamt)] ->
    Alcotest.(check bool) "withdrawal asset = fa2 asset_id" true (Tzel.Felt.equal a ea);
    Alcotest.(check bool) "withdrawal asset is non-tez" true (not (Tzel.Felt.is_zero a));
    Alcotest.(check string) "withdrawal recipient" er r;
    Alcotest.(check int64) "withdrawal amount" eamt amt
  | got, _ ->
    Alcotest.failf "expected one FA2 withdrawal record, got %d" (List.length got)
  end;
  check_final_state "fa2 flow" ledger expected

(* ─────────────────────── Negative interop coverage ───────────────────────
   Mirror of services/tzel/tests/cross_impl_interop.rs
   `test_ocaml_scenario_negative_*`: the Rust-generated (valid) scenario is
   mutated into transactions both implementations must reject, and the
   OCaml ledger must reject them for the same reason: each case asserts
   the same error substring on both sides (the OCaml ledger follows
   Rust's check order and error texts). Keep the case lists in sync with
   the Rust file. *)

let contains e sub =
  let n = String.length sub and m = String.length e in
  let rec go i = i + n <= m && (String.sub e i n = sub || go (i + 1)) in
  go 0

let expect_reject name needle = function
  | Ok () -> Alcotest.failf "%s: expected rejection containing %S, got Ok" name needle
  | Error e ->
    if not (contains e needle) then
      Alcotest.failf "%s: expected error containing %S, got %S" name needle e

let shield_pub_of_json ~auth_domain shield : Tzel.Transaction.shield_public =
  let cm = felt_of_hex (json_string (json_field "cm" shield)) in
  let producer_cm = felt_of_hex (json_string (json_field "producer_cm" shield)) in
  {
    asset_new = Tzel.Felt.zero; auth_domain;
    pubkey_hash = synthetic_pubkey_hash ~auth_domain cm producer_cm;
    v_pub = Int64.of_int (json_int (json_field "v" shield));
    fee = Int64.of_int (json_int (json_field "fee" shield));
    producer_fee = Int64.of_int (json_int (json_field "producer_fee" shield));
    cm_new = cm; cm_producer = producer_cm;
    memo_ct_hash = felt_of_hex (json_string (json_field "memo_ct_hash" shield));
    producer_memo_ct_hash = felt_of_hex (json_string (json_field "producer_memo_ct_hash" shield));
  }

let transfer_pub_of_json ~auth_domain transfer : Tzel.Transaction.transfer_public =
  let f k = felt_of_hex (json_string (json_field k transfer)) in
  {
    auth_domain; root = f "root";
    nullifiers = List.map (fun x -> felt_of_hex (json_string x))
        (json_list (json_field "nullifiers" transfer));
    fee = Int64.of_int (json_int (json_field "fee" transfer));
    cm_1 = f "cm_1"; cm_2 = f "cm_2"; cm_3 = f "cm_3"; cm_4 = f "cm_4";
    memo_ct_hash_1 = f "memo_ct_hash_1"; memo_ct_hash_2 = f "memo_ct_hash_2";
    memo_ct_hash_3 = f "memo_ct_hash_3"; memo_ct_hash_4 = f "memo_ct_hash_4";
  }

let unshield_pub_of_json ~auth_domain unshield : Tzel.Transaction.unshield_public =
  let f k = felt_of_hex (json_string (json_field k unshield)) in
  {
    auth_domain; root = f "root";
    nullifiers = List.map (fun x -> felt_of_hex (json_string x))
        (json_list (json_field "nullifiers" unshield));
    v_pub = Int64.of_int (json_int (json_field "v_pub" unshield));
    asset_pub = f "asset_pub";
    fee = Int64.of_int (json_int (json_field "fee" unshield));
    recipient_id = Tzel.Hash.account_id (json_string (json_field "recipient" unshield));
    cm_change = f "cm_change"; memo_ct_hash_change = f "memo_ct_hash_change";
    cm_change_2 = f "cm_change_2"; memo_ct_hash_change_2 = f "memo_ct_hash_change_2";
    cm_fee = f "cm_fee"; memo_ct_hash_fee = f "memo_ct_hash_fee";
  }

let apply_shield_pub ledger (pub : Tzel.Transaction.shield_public) =
  credit_deposit_ok ledger ~pubkey_hash:pub.pubkey_hash
    ~amount:(Int64.add pub.v_pub (Int64.add pub.fee pub.producer_fee)) ();
  Tzel.Ledger.apply_shield ledger ~pub
    ~memo_ct_hash:pub.memo_ct_hash ~producer_memo_ct_hash:pub.producer_memo_ct_hash

let apply_transfer_pub ledger (pub : Tzel.Transaction.transfer_public) =
  Tzel.Ledger.apply_transfer ledger ~memo_ct_hash_change_2:pub.memo_ct_hash_3 pub
    ~memo_ct_hash_1:pub.memo_ct_hash_1 ~memo_ct_hash_2:pub.memo_ct_hash_2
    ~memo_ct_hash_3:pub.memo_ct_hash_4

let apply_unshield_pub ledger ~recipient (pub : Tzel.Transaction.unshield_public) =
  Tzel.Ledger.apply_unshield ledger ~recipient_string:recipient
    ~memo_ct_hash_change_2:pub.memo_ct_hash_change_2 pub
    ~memo_ct_hash_change:pub.memo_ct_hash_change ~memo_ct_hash_fee:pub.memo_ct_hash_fee

let negative_nullifiers n =
  List.init n (fun i -> Tzel.Hash.hash_bytes
                  (Bytes.of_string (Printf.sprintf "interop-negative-nf-%d" i)))

let test_rust_scenario_negative_cases_rejected_by_ocaml_ledger () =
  let json = Lazy.force rust_scenario in
  let auth_domain = felt_of_hex (json_string (json_field "auth_domain" json)) in
  let shield = shield_pub_of_json ~auth_domain (json_field "shield" json) in
  let transfer = transfer_pub_of_json ~auth_domain (json_field "transfer" json) in
  let unshield_json = json_field "unshield" json in
  let recipient = json_string (json_field "recipient" unshield_json) in
  let unshield = unshield_pub_of_json ~auth_domain unshield_json in
  let min_fee = Tzel.Ledger.min_tx_fee in
  Alcotest.(check int64) "scenario fee sits at the floor" min_fee shield.fee;
  let ok what = function Ok () -> () | Error e -> Alcotest.failf "%s: %s" what e in

  (* Shields: fresh ledger with the pool funded for the mutated debit. *)
  List.iter (fun (name, mutate, needle) ->
      let ledger = Tzel.Ledger.create ~auth_domain in
      expect_reject name needle (apply_shield_pub ledger (mutate shield));
      Alcotest.(check int) (name ^ ": tree unchanged") 0 (Tzel.Ledger.tree_size ledger))
    [
      ("fee one below floor", (fun (p : Tzel.Transaction.shield_public) ->
           { p with fee = Int64.pred min_fee }), "fee below minimum");
      ("zero v", (fun p -> { p with v_pub = 0L }), "non-zero v");
      ("zero producer_fee", (fun p -> { p with producer_fee = 0L }),
       "producer fee must be greater than zero");
      ("zero client_cm", (fun p -> { p with cm_new = Tzel.Felt.zero }), "non-zero client_cm");
      ("zero producer_cm", (fun p -> { p with cm_producer = Tzel.Felt.zero }),
       "non-zero producer_cm");
    ];

  let after_shield () =
    let ledger = Tzel.Ledger.create ~auth_domain in
    ok "valid shield" (apply_shield_pub ledger shield);
    ledger
  in
  List.iter (fun (name, mutate, needle) ->
      let ledger = after_shield () in
      let size = Tzel.Ledger.tree_size ledger in
      expect_reject name needle (apply_transfer_pub ledger (mutate transfer));
      Alcotest.(check int) (name ^ ": tree unchanged") size (Tzel.Ledger.tree_size ledger);
      Alcotest.(check int) (name ^ ": no nullifier") 0 (Hashtbl.length ledger.nullifier_set))
    [
      ("transfer fee one below floor", (fun (p : Tzel.Transaction.transfer_public) ->
           { p with fee = Int64.pred min_fee }), "fee below minimum");
      ("transfer 0 nullifiers", (fun p -> { p with nullifiers = negative_nullifiers 0 }),
       "bad nullifier count");
      ("transfer 6 nullifiers", (fun p -> { p with nullifiers = negative_nullifiers 6 }),
       "bad nullifier count");
    ];

  let after_transfer () =
    let ledger = after_shield () in
    ok "valid transfer" (apply_transfer_pub ledger transfer);
    ledger
  in
  List.iter (fun (name, mutate, needle) ->
      let ledger = after_transfer () in
      let size = Tzel.Ledger.tree_size ledger in
      expect_reject name needle (apply_unshield_pub ledger ~recipient (mutate unshield));
      Alcotest.(check int) (name ^ ": tree unchanged") size (Tzel.Ledger.tree_size ledger);
      Alcotest.(check withdrawal_list) (name ^ ": no withdrawal") []
        (Tzel.Ledger.withdrawals ledger))
    [
      ("unshield fee one below floor", (fun (p : Tzel.Transaction.unshield_public) ->
           { p with fee = Int64.pred min_fee }), "fee below minimum");
      ("unshield 0 nullifiers", (fun p -> { p with nullifiers = negative_nullifiers 0 }),
       "bad nullifier count");
      ("unshield 6 nullifiers", (fun p -> { p with nullifiers = negative_nullifiers 6 }),
       "bad nullifier count");
      ("unshield zero cm_fee", (fun p -> { p with cm_fee = Tzel.Felt.zero }),
       "producer fee note must have non-zero commitment");
      ("unshield zero v_pub", (fun p -> { p with v_pub = 0L }), "non-zero v_pub");
      ("unshield change cm without encrypted note",
       (fun p -> { p with cm_change = Tzel.Hash.hash_bytes
                                         (Bytes.of_string "interop-negative-change-cm") }),
       "change cm without encrypted note");
      ("unshield change_2 cm without encrypted note",
       (fun p -> { p with cm_change_2 = Tzel.Hash.hash_bytes
                                           (Bytes.of_string "interop-negative-change-2-cm") }),
       "change_2 cm without encrypted note");
    ];

  (* Sanity: the unmutated chain applies, so the rejections above are due
     to the mutations alone. *)
  ok "valid unshield" (apply_unshield_pub (after_transfer ()) ~recipient unshield);

  (* Overflowing deposit (OCaml domain is [0, 2^63 - 1]; Rust's twin case
     is u64::MAX + 1 in cross_impl_interop.rs). *)
  let ledger = Tzel.Ledger.create ~auth_domain in
  let pubkey_hash = Tzel.Hash.hash_bytes (Bytes.of_string "interop-negative-pool") in
  credit_deposit_ok ledger ~pubkey_hash ~amount:Int64.max_int ();
  expect_reject "overflowing top-up" "deposit balance overflow"
    (Tzel.Ledger.credit_deposit ledger ~pubkey_hash ~amount:1L ());
  Alcotest.(check bool) "pool unchanged" true
    (Tzel.Ledger.deposit_balance ledger ~pubkey_hash () = Some Int64.max_int)

let () =
  Alcotest.run "tzel-interop" [
    ("interop", [
      Alcotest.test_case "rust wallet scenario applies on ocaml ledger" `Quick
        test_rust_wallet_scenario_applies_on_ocaml_ledger;
      Alcotest.test_case "rust fa2 flow applies on ocaml ledger" `Quick
        test_rust_fa2_flow_applies_on_ocaml_ledger;
      Alcotest.test_case "rust scenario negative cases rejected by ocaml ledger" `Quick
        test_rust_scenario_negative_cases_rejected_by_ocaml_ledger;
    ]);
  ]
