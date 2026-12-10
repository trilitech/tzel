(* Reference ledger state machine. Mirrors the in-memory Rust
   `tzel_core::Ledger` and its `apply_{deposit,shield,transfer,unshield}`
   (core/src/lib.rs), which is the source of truth.
   Maintains:
   - Append-only commitment Merkle tree (depth 48)
   - Global nullifier set
   - Historical root set (anchors): one root is recorded per applied
     transaction (after all of its leaves), in a window of
     [max_valid_roots] roots, exactly like Rust `snapshot_root`
   - Per-(asset, pubkey_hash) deposit pools and pending withdrawals

   Producer-fee notes are enforced in place: [apply_shield] appends
   cm_producer (bound to producer_memo_ct_hash), [apply_transfer] checks
   memo_ct_hash_4 and appends cm_4, and [apply_unshield] checks
   memo_ct_hash_fee, requires a non-zero cm_fee and appends it.

   Amount domain: Rust amounts are u64. This mirror represents every
   amount (deposits, v, fee, producer_fee, v_pub) as a signed [int64], so
   it only covers [0, 2^63 - 1]. Any negative value — which is how a u64
   in [2^63, 2^64) would appear after a raw conversion — is rejected
   wherever an amount enters, and every sum is overflow-checked against
   Int64.max_int. Consequently a deposit/shield/unshield amount >= 2^63
   that Rust would accept is rejected here; that is a deliberate,
   documented domain restriction of the reference mirror.

   Proof public outputs: the [Transaction.*_public] record stands for the
   STARK's public outputs, and the checks Rust makes against them that
   have a counterpart here (auth_domain, recipient_id, memo_ct_hash
   bindings) run at the same point in the order, with the same error
   texts. The caller passes the memo_ct_hash it computed for each
   encrypted note it holds (zero for "no encrypted note").

   Not mirrored (no counterpart in this model): STARK proof verification
   and EncryptedNote validation (callers pass memo_ct_hash values, not
   ciphertexts; see Encoding.validate_encrypted_note for the wire-level
   equivalent).

   Known, deliberate difference: [normalize_l1_withdrawal_recipient] uses
   [String.trim] (space, \t, \n, \r, \x0c) while Rust's [str::trim]
   strips all Unicode White_Space (also \x0b, U+0085, U+00A0, ...). A
   recipient padded with such characters is accepted by Rust and
   rejected here as an invalid base58 recipient. Wallets never produce
   such strings. *)

let tree_depth = 48
(* Rust MAX_VALID_ROOTS. *)
let max_valid_roots = 4096
(* Rust MIN_TX_FEE: the in-memory Rust ledger's required_tx_fee. *)
let min_tx_fee = 100_000L
(* Rust MAX_NULLIFIERS_PER_TX: transfers/unshields spend 1..=5 notes. *)
let max_nullifiers_per_tx = 5

(* Per-pool aggregated deposit balance, indexed first by hex(asset_id)
   then by hex(deposit_pubkey_hash). Each L1 ticket addressed to
   `deposit:<hex(pubkey_hash)>` for a given asset increments the inner
   balance; shield decrements it. Pools scoped by asset so an FA2 deposit
   cannot be drawn down by a tez shield (and vice versa). Inner pools at
   zero balance are removed (and the outer asset entry too once empty) to
   bound storage. Mirrors the Rust `Ledger.deposit_balances:
   HashMap<asset_id, HashMap<pubkey_hash, u64>>`. *)
type t = {
  tree : Merkle.tree_with_leaves;
  nullifier_set : (string, unit) Hashtbl.t;
  root_set : (string, unit) Hashtbl.t;
  root_history : string Queue.t;
  (* (asset_id, recipient, amount) — mirrors Rust WithdrawalRecord. *)
  withdrawals : (Felt.t * string * int64) Queue.t;
  auth_domain : Felt.t;
  deposit_balances : (string, (string, int64) Hashtbl.t) Hashtbl.t;
  (* Replay-protection set for shield commitments. Each successful
     apply_shield records its `cm_new` here; a subsequent shield
     carrying the same `cm_new` is rejected. Without this, anyone
     could top up a drained pool and resubmit a victim's old proof,
     minting a duplicate of the recipient's note at a fresh tree
     position (independently spendable, since nullifiers are per-
     position). *)
  applied_shield_cms : (string, unit) Hashtbl.t;
}

let record_root_with_limit ledger ~max_roots root_hex =
  if Hashtbl.mem ledger.root_set root_hex then begin
    if Queue.is_empty ledger.root_history then Queue.push root_hex ledger.root_history
  end else begin
    Hashtbl.replace ledger.root_set root_hex ();
    Queue.push root_hex ledger.root_history;
    while Queue.length ledger.root_history > max_roots do
      let oldest = Queue.pop ledger.root_history in
      Hashtbl.remove ledger.root_set oldest
    done
  end

let create ~auth_domain =
  let tree = Merkle.create_with_leaves ~depth:tree_depth in
  let nullifier_set = Hashtbl.create 1024 in
  let root_set = Hashtbl.create 256 in
  let root_history = Queue.create () in
  let withdrawals = Queue.create () in
  let deposit_balances = Hashtbl.create 64 in
  let applied_shield_cms = Hashtbl.create 256 in
  let initial_root = Merkle.root_with_leaves tree in
  let initial_root_hex = Felt.to_hex initial_root in
  Hashtbl.replace root_set initial_root_hex ();
  Queue.push initial_root_hex root_history;
  {
    tree; nullifier_set; root_set; root_history;
    withdrawals; auth_domain;
    deposit_balances;
    applied_shield_cms;
  }

(* Current balance of the pool keyed by `(asset_id, pubkey_hash)`, or None
   if it has never been credited. [asset_id] defaults to ASSET_TEZ. *)
let deposit_balance ledger ?(asset_id = Asset_registry.asset_tez) ~pubkey_hash () =
  match Hashtbl.find_opt ledger.deposit_balances (Felt.to_hex asset_id) with
  | None -> None
  | Some inner -> Hashtbl.find_opt inner (Felt.to_hex pubkey_hash)

(* Credit an L1 bridge deposit to the pool keyed by `(asset_id, pubkey_hash)`.
   Multiple deposits to the same key aggregate (top-up). [asset_id] defaults
   to ASSET_TEZ for tez callers. Mirrors Rust `credit_deposit`
   (checked_add, "deposit balance overflow"); additionally rejects a
   negative [amount], which is outside the int64 amount domain (see the
   header). Nothing is mutated on error. *)
let credit_deposit ledger ?(asset_id = Asset_registry.asset_tez) ~pubkey_hash ~amount () =
  if Int64.compare amount 0L < 0 then
    Error "deposit amount out of range (must be in [0, 2^63 - 1])"
  else begin
    let akey = Felt.to_hex asset_id in
    let key = Felt.to_hex pubkey_hash in
    let inner_opt = Hashtbl.find_opt ledger.deposit_balances akey in
    let current =
      match Option.bind inner_opt (fun inner -> Hashtbl.find_opt inner key) with
      | None -> 0L
      | Some n -> n
    in
    let sum = Int64.add current amount in
    if Int64.compare sum current < 0 then Error "deposit balance overflow"
    else begin
      let inner =
        match inner_opt with
        | Some inner -> inner
        | None ->
            let inner = Hashtbl.create 16 in
            Hashtbl.replace ledger.deposit_balances akey inner;
            inner
      in
      Hashtbl.replace inner key sum;
      Ok ()
    end
  end

(* Debit `amount` from the pool keyed by `(asset_id, pubkey_hash)`. Returns
   Error if the pool does not exist or its balance is below `amount`. When
   the resulting balance is zero the inner entry is removed (and the outer
   asset entry too once its last pool drains) to bound storage. *)
let debit_deposit ledger ?(asset_id = Asset_registry.asset_tez) ~pubkey_hash ~amount () =
  let akey = Felt.to_hex asset_id in
  let key = Felt.to_hex pubkey_hash in
  match Hashtbl.find_opt ledger.deposit_balances akey with
  | None ->
      Error (Printf.sprintf "deposit pool (asset %s, %s) does not exist" akey key)
  | Some inner ->
    match Hashtbl.find_opt inner key with
    | None ->
        Error (Printf.sprintf "deposit pool (asset %s, %s) does not exist" akey key)
    | Some current when Int64.compare current amount < 0 ->
        Error (Printf.sprintf
                 "deposit pool (asset %s, %s) balance %Ld too small to debit %Ld"
                 akey key current amount)
    | Some current ->
        let next = Int64.sub current amount in
        if Int64.compare next 0L = 0 then begin
          Hashtbl.remove inner key;
          if Hashtbl.length inner = 0 then Hashtbl.remove ledger.deposit_balances akey
        end else
          Hashtbl.replace inner key next;
        Ok ()

(* Drain the withdrawal queue as full (asset_id, recipient, amount) records
   (mirrors Rust `WithdrawalRecord`). *)
let withdrawal_records ledger =
  let copy = Queue.copy ledger.withdrawals in
  let rec drain acc =
    if Queue.is_empty copy then List.rev acc
    else drain (Queue.pop copy :: acc)
  in
  drain []

(* (recipient, amount) projection of the withdrawal queue, dropping the
   asset_id. Kept for tez-only callers/tests; the asset-aware view is
   [withdrawal_records]. *)
let withdrawals ledger =
  List.map (fun (_asset, recipient, amount) -> (recipient, amount))
    (withdrawal_records ledger)

let base58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

let base58_value c =
  match String.index_opt base58_alphabet c with
  | Some idx -> Ok idx
  | None -> Error "invalid base58 character"

let tezos_prefixes = [
  Bytes.of_string "\x06\xa1\x9f";  (* tz1 *)
  Bytes.of_string "\x06\xa1\xa1";  (* tz2 *)
  Bytes.of_string "\x06\xa1\xa4";  (* tz3 *)
  Bytes.of_string "\x02\x5a\x79";  (* KT1 *)
]

let starts_with_bytes bytes prefix =
  let prefix_len = Bytes.length prefix in
  Bytes.length bytes >= prefix_len
  && (
    let rec loop idx =
      if idx = prefix_len then true
      else if Bytes.get bytes idx <> Bytes.get prefix idx then false
      else loop (idx + 1)
    in
    loop 0
  )

let equal_bytes a b =
  let len = Bytes.length a in
  len = Bytes.length b
  && (
    let rec loop idx =
      if idx = len then true
      else if Bytes.get a idx <> Bytes.get b idx then false
      else loop (idx + 1)
    in
    loop 0
  )

let decode_base58 value =
  let len = String.length value in
  let zeroes = ref 0 in
  while !zeroes < len && value.[!zeroes] = '1' do
    incr zeroes
  done;
  let size = (len * 733 / 1000) + 1 in
  let b256 = Bytes.make size '\x00' in
  let used = ref 0 in
  let decode_char idx =
    match base58_value value.[idx] with
    | Ok digit -> digit
    | Error _ -> raise Exit
  in
  try
    for idx = !zeroes to len - 1 do
      let carry = ref (decode_char idx) in
      let pos = ref (size - 1) in
      let span = ref 0 in
      while (!carry <> 0 || !span < !used) && !pos >= 0 do
        let acc = (Char.code (Bytes.get b256 !pos) * 58) + !carry in
        Bytes.set b256 !pos (Char.chr (acc land 0xff));
        carry := acc lsr 8;
        decr pos;
        incr span
      done;
      if !carry <> 0 then raise Exit;
      if !span > !used then used := !span
    done;
    let start = size - !used in
    let out_len = !zeroes + (size - start) in
    let decoded = Bytes.make out_len '\x00' in
    for idx = 0 to size - start - 1 do
      Bytes.set decoded (!zeroes + idx) (Bytes.get b256 (start + idx))
    done;
    Ok decoded
  with Exit ->
    Error "invalid base58 character"

let double_sha256 bytes =
  let first =
    Digestif.SHA256.(digest_bytes bytes |> to_raw_string)
  in
  Digestif.SHA256.(digest_string first |> to_raw_string |> Bytes.of_string)

let is_l1_withdrawal_payload payload =
  let payload_len = Bytes.length payload in
  List.exists (fun prefix ->
    payload_len = Bytes.length prefix + 20
    && starts_with_bytes payload prefix
  ) tezos_prefixes

let normalize_l1_withdrawal_recipient value =
  let value = String.trim value in
  if value = "" then Error "L1 withdrawal recipient must not be empty"
  else
    match decode_base58 value with
    | Error _ -> Error ("invalid L1 withdrawal recipient: " ^ value)
    | Ok decoded ->
      let decoded_len = Bytes.length decoded in
      if decoded_len < 5 then
        Error ("invalid L1 withdrawal recipient: " ^ value)
      else
        let payload_len = decoded_len - 4 in
        let payload = Bytes.sub decoded 0 payload_len in
        let checksum = Bytes.sub decoded payload_len 4 in
        let expected = Bytes.sub (double_sha256 payload) 0 4 in
        if not (equal_bytes checksum expected) || not (is_l1_withdrawal_payload payload) then
          Error ("invalid L1 withdrawal recipient: " ^ value)
        else
          Ok value

let current_root ledger = Merkle.root_with_leaves ledger.tree

let tree_size ledger = Merkle.size_with_leaves ledger.tree

(* Record the current tree root as a valid anchor (Rust `snapshot_root`). *)
let snapshot_root ledger =
  record_root_with_limit ledger ~max_roots:max_valid_roots
    (Felt.to_hex (current_root ledger))

(* Append all of one transaction's leaves, then record the resulting root
   ONCE, as Rust's commit paths do (append_note* then snapshot_root).
   Intermediate per-leaf roots are never valid anchors, and a
   multi-output transaction consumes a single slot of the root window. *)
let append_commitments ledger cms =
  List.iter (fun cm -> ignore (Merkle.append_with_leaves ledger.tree cm)) cms;
  snapshot_root ledger

(* Single-leaf convenience (equivalent to a one-output transaction). *)
let append_commitment ledger cm = append_commitments ledger [cm]

(* Rust `ensure_note_capacity`: the depth-48 tree holds 2^48 leaves. *)
let ensure_note_capacity ledger additional =
  if tree_size ledger + additional > 1 lsl tree_depth then
    Error (Printf.sprintf "Merkle tree full: 2^%d leaves" tree_depth)
  else Ok ()

(* Rust: [fee < required_tx_fee] => "fee below minimum". A negative int64
   fee is below the floor too, so this also covers the domain check. *)
let check_fee fee =
  if Int64.compare fee min_tx_fee < 0 then
    Error (Printf.sprintf "fee below minimum: %Ld < %Ld" fee min_tx_fee)
  else Ok ()

(* Rust: [n == 0 || n > MAX_NULLIFIERS_PER_TX] => "bad nullifier count". *)
let check_nullifier_count nullifiers =
  let n = List.length nullifiers in
  if n = 0 || n > max_nullifiers_per_tx then Error "bad nullifier count"
  else Ok ()

let ( let* ) = Result.bind

let is_valid_root ledger root =
  Hashtbl.mem ledger.root_set (Felt.to_hex root)

(* Rust order and texts: every nullifier is first checked against the
   spent set ("nullifier <first 4 bytes hex> already spent", Rust
   [short]), then the list is checked for in-transaction duplicates
   ("duplicate nullifier"). *)
let validate_nullifiers ledger nullifiers =
  match List.find_opt (fun nf ->
      Hashtbl.mem ledger.nullifier_set (Felt.to_hex nf)) nullifiers with
  | Some nf ->
    Error (Printf.sprintf "nullifier %s already spent"
             (String.sub (Felt.to_hex nf) 0 8))
  | None ->
    let seen = Hashtbl.create (List.length nullifiers) in
    let dup = List.exists (fun nf ->
      let hex = Felt.to_hex nf in
      if Hashtbl.mem seen hex then true
      else (Hashtbl.replace seen hex (); false)
    ) nullifiers in
    if dup then Error "duplicate nullifier" else Ok ()

let insert_nullifiers ledger nullifiers =
  List.iter (fun nf ->
    Hashtbl.replace ledger.nullifier_set (Felt.to_hex nf) ()
  ) nullifiers

let check_and_insert_nullifiers ledger nullifiers =
  match validate_nullifiers ledger nullifiers with
  | Error e -> Error e
  | Ok () ->
    insert_nullifiers ledger nullifiers;
    Ok ()

(* Checked addition over non-negative signed int64 amounts ([0, Int64.max_int]).
   The OCaml ledger mirror represents note/pool amounts as non-negative signed
   [int64] (matching OCaml's standard integer type and Tezos mutez); any
   negative operand or signed overflow is rejected. *)
let checked_add_nonneg a b =
  if Int64.compare a 0L < 0 || Int64.compare b 0L < 0 then
    Error "shield debit overflow"
  else
    let sum = Int64.add a b in
    if Int64.compare sum 0L < 0 then
      Error "shield debit overflow"
    else
      Ok sum

(* Pool-bound shield. The shield message names a `pubkey_hash` identifying
   a deposit-balance pool; the kernel decrements it by `v + fee +
   producer_fee` and appends both notes. The in-circuit LM-OTS signature
   under the recipient's auth tree binds (v, fee, producer_fee, cm_recipient,
   cm_producer, mh_recipient, mh_producer); this OCaml mirror trusts the
   STARK has already validated those bindings. *)
let apply_shield ledger ~(pub : Transaction.shield_public)
    ~memo_ct_hash ~producer_memo_ct_hash =
  (* Checks in Rust `prepare_shield` order with Rust's error texts:
     request fields, replay, pool balances, then the proof's public
     outputs ([pub] stands for them), then tree capacity. Rust's
     ShieldReq carries no asset_producer (the circuit pins it to tez), so
     there is no check on it here either. *)
  match check_fee pub.fee with
  | Error e -> Error e
  | Ok () ->
  if Int64.compare pub.producer_fee 0L = 0 then
    Error "producer fee must be greater than zero"
  else if Int64.compare pub.producer_fee 0L < 0 then
    Error "producer_fee out of range (must be in [1, 2^63 - 1])"
  else if Int64.compare pub.v_pub 0L = 0 then
    Error "shield requires non-zero v (zero-value shields are rejected)"
  else if Int64.compare pub.v_pub 0L < 0 then
    Error "shield v out of range (must be in [1, 2^63 - 1])"
  else if Felt.is_zero pub.cm_new then
    Error "shield requires non-zero client_cm"
  else if Felt.is_zero pub.cm_producer then
    Error "shield requires non-zero producer_cm"
  else begin
    let cm_key = Felt.to_hex pub.cm_new in
    if Hashtbl.mem ledger.applied_shield_cms cm_key then
      Error (Printf.sprintf "shield replay: cm %s already applied" cm_key)
    else begin
      (* Dual-pool debit (mirrors core::{prepare,commit_prepared}_shield):
         the (asset_new, pubkey) pool funds the recipient note (v);
         the (ASSET_TEZ, pubkey) pool funds the burned rollup fee +
         producer_fee (fee + producer_fee), both of which are permanently tez
         regardless of asset_new. For a tez shield both debits collapse onto
         the one tez pool. We validate every pool balance BEFORE mutating so
         a partial debit can never strand funds. *)
      let asset_new = pub.asset_new in
      let is_tez = Felt.equal asset_new Asset_registry.asset_tez in
      let debits_res =
        if is_tez then
          match checked_add_nonneg pub.v_pub pub.fee with
          | Error e -> Error e
          | Ok asset_debit ->
            match checked_add_nonneg asset_debit pub.producer_fee with
            | Error e -> Error e
            | Ok total_debit -> Ok (asset_debit, pub.producer_fee, total_debit)
        else
          match checked_add_nonneg pub.fee pub.producer_fee with
          | Error e -> Error e
          | Ok tez_debit -> Ok (pub.v_pub, tez_debit, tez_debit)
      in
      match debits_res with
      | Error e -> Error e
      | Ok (asset_debit, tez_debit, required_tez_total) ->
        let validation =
          if is_tez then begin
            match deposit_balance ledger ~asset_id:asset_new ~pubkey_hash:pub.pubkey_hash () with
            | None ->
                Error (Printf.sprintf "no deposit pool for (asset_id %s, pubkey_hash %s); submit an L1 bridge deposit first"
                         (Felt.to_hex asset_new) (Felt.to_hex pub.pubkey_hash))
            | Some bal when Int64.compare bal required_tez_total < 0 ->
                Error (Printf.sprintf "deposit pool balance (%Ld) too small for v + fee + producer_fee (%Ld)"
                         bal required_tez_total)
            | Some _ -> Ok ()
          end else begin
            (* FA2: the asset pool must cover v, and a SEPARATE tez
               pool at the same pubkey_hash must cover fee + producer_fee. *)
            match deposit_balance ledger ~asset_id:asset_new ~pubkey_hash:pub.pubkey_hash () with
            | None ->
                Error (Printf.sprintf "no deposit pool for (asset_id %s, pubkey_hash %s); submit an L1 bridge deposit first"
                         (Felt.to_hex asset_new) (Felt.to_hex pub.pubkey_hash))
            | Some bal when Int64.compare bal asset_debit < 0 ->
                Error (Printf.sprintf "deposit pool balance (%Ld) too small for v (%Ld)" bal asset_debit)
            | Some _ ->
              match deposit_balance ledger ~asset_id:Asset_registry.asset_tez ~pubkey_hash:pub.pubkey_hash () with
              | None ->
                  Error (Printf.sprintf "no tez deposit pool at pubkey_hash %s — non-tez shields require a separate tez pool to fund fee + producer_fee (%Ld)"
                           (Felt.to_hex pub.pubkey_hash) tez_debit)
              | Some tez_bal when Int64.compare tez_bal tez_debit < 0 ->
                  Error (Printf.sprintf "tez deposit pool balance (%Ld) too small for fee + producer_fee (%Ld) — required because rollup fees and producer fees are permanently tez"
                           tez_bal tez_debit)
              | Some _ -> Ok ()
          end
        in
        (* Proof public-output bindings (Rust checks these after the pool
           balances, with these texts). *)
        let proof_check () =
          if not (Felt.equal pub.auth_domain ledger.auth_domain) then
            Error "proof auth_domain mismatch"
          else if not (Felt.equal memo_ct_hash pub.memo_ct_hash) then
            Error "proof memo_ct_hash mismatch"
          else if not (Felt.equal producer_memo_ct_hash pub.producer_memo_ct_hash) then
            Error "proof producer memo_ct_hash mismatch"
          else Ok ()
        in
        match
          (let* () = validation in
           let* () = proof_check () in
           ensure_note_capacity ledger 2)
        with
        | Error e -> Error e
        | Ok () ->
          (* Balances validated above; these debits cannot fail. *)
          (if is_tez then
             ignore (debit_deposit ledger ~asset_id:asset_new ~pubkey_hash:pub.pubkey_hash
                       ~amount:required_tez_total ())
           else begin
             ignore (debit_deposit ledger ~asset_id:asset_new ~pubkey_hash:pub.pubkey_hash
                       ~amount:asset_debit ());
             ignore (debit_deposit ledger ~asset_id:Asset_registry.asset_tez ~pubkey_hash:pub.pubkey_hash
                       ~amount:tez_debit ())
           end);
          Hashtbl.replace ledger.applied_shield_cms cm_key ();
          append_commitments ledger [pub.cm_new; pub.cm_producer];
          Ok ()
    end
  end

(* Mirrors Rust `apply_transfer` (order and error texts): fee floor,
   nullifier count 1..=5, anchor root, nullifier freshness/uniqueness,
   then the proof's public outputs ([pub] stands for them: auth_domain,
   then each slot's memo_ct_hash), then capacity; finally append all four
   outputs and record the root once.

   Multiasset slot layout: slot 1 = recipient, 2 = change_1, 3 = change_2
   (a zero-value tez note in single-asset transfers, exactly as the Rust
   wallet emits it), 4 = producer-fee. The caller passes the
   memo_ct_hash it computed for each encrypted note: [memo_ct_hash_1],
   [memo_ct_hash_2], [memo_ct_hash_change_2] (slot 3) and
   [memo_ct_hash_3] (the producer note, record slot 4). Like Rust, slot 3
   is always appended, even when its commitment is zero. *)
let apply_transfer ledger ~memo_ct_hash_change_2
    (pub : Transaction.transfer_public)
    ~memo_ct_hash_1 ~memo_ct_hash_2 ~memo_ct_hash_3 =
  let* () = check_fee pub.fee in
  let* () = check_nullifier_count pub.nullifiers in
  if not (is_valid_root ledger pub.root) then
    Error "invalid root"
  else
    let* () = validate_nullifiers ledger pub.nullifiers in
    if not (Felt.equal pub.auth_domain ledger.auth_domain) then
      Error "proof auth_domain mismatch"
    else if not (Felt.equal memo_ct_hash_1 pub.memo_ct_hash_1) then
      Error "proof memo_ct_hash_1 mismatch — encrypted note tampered"
    else if not (Felt.equal memo_ct_hash_2 pub.memo_ct_hash_2) then
      Error "proof memo_ct_hash_2 mismatch — encrypted note tampered"
    else if not (Felt.equal memo_ct_hash_change_2 pub.memo_ct_hash_3) then
      Error "proof memo_ct_hash_3 mismatch — encrypted note tampered"
    else if not (Felt.equal memo_ct_hash_3 pub.memo_ct_hash_4) then
      Error "proof memo_ct_hash_4 mismatch — encrypted note tampered"
    else
      let* () = ensure_note_capacity ledger 4 in
      append_commitments ledger [pub.cm_1; pub.cm_2; pub.cm_3; pub.cm_4];
      insert_nullifiers ledger pub.nullifiers;
      Ok ()

(* Apply an unshield transaction (mirrors Rust `prepare_unshield` +
   `commit_prepared_unshield`, same check order and error texts).
   Amounts are int64 in the domain described in the header: v_pub in
   [1, 2^63 - 1], fee >= MIN_TX_FEE.

   Change notes: the caller's [memo_ct_hash_change] /
   [memo_ct_hash_change_2] is the memo_ct_hash of the encrypted change
   note it holds, or zero when it holds none (Rust [enc_change = None]).
   As in Rust, encrypted-note data with a zero commitment is rejected
   up front, the proof's memo hash must match the note (or be zero when
   there is none), and a non-zero change commitment without an encrypted
   note is rejected ("change cm without encrypted note"). *)
let apply_unshield ledger ~recipient_string ~memo_ct_hash_change_2
    (pub : Transaction.unshield_public) ~memo_ct_hash_change ~memo_ct_hash_fee =
  match normalize_l1_withdrawal_recipient recipient_string with
  | Error e -> Error e
  | Ok recipient_string ->
  if Int64.compare pub.v_pub 0L = 0 then
    Error "unshield requires non-zero v_pub (zero-value withdrawals are rejected)"
  else if Int64.compare pub.v_pub 0L < 0 then
    Error "unshield v_pub out of range (must be in [1, 2^63 - 1])"
  else
  let* () = check_fee pub.fee in
  let* () = check_nullifier_count pub.nullifiers in
  let has_change = not (Felt.is_zero memo_ct_hash_change) in
  let has_change_2 = not (Felt.is_zero memo_ct_hash_change_2) in
  if Felt.is_zero pub.cm_change && has_change then
    Error "change note data provided with zero cm_change"
  else if Felt.is_zero pub.cm_change_2 && has_change_2 then
    Error "change_2 note data provided with zero cm_change_2"
  else if Felt.is_zero pub.cm_fee then
    Error "producer fee note must have non-zero commitment"
  else if not (is_valid_root ledger pub.root) then
    Error "invalid root"
  else
    let* () = validate_nullifiers ledger pub.nullifiers in
    if not (Felt.equal pub.auth_domain ledger.auth_domain) then
      Error "proof auth_domain mismatch"
    else if not (Felt.equal (Hash.account_id recipient_string) pub.recipient_id) then
      Error "proof recipient mismatch"
    else if has_change
         && not (Felt.equal memo_ct_hash_change pub.memo_ct_hash_change) then
      Error "proof memo_ct_hash_change mismatch"
    else if (not has_change) && not (Felt.is_zero pub.memo_ct_hash_change) then
      Error "proof memo_ct_hash_change should be 0 when no change"
    else if has_change_2
         && not (Felt.equal memo_ct_hash_change_2 pub.memo_ct_hash_change_2) then
      Error "proof memo_ct_hash_change_2 mismatch"
    else if (not has_change_2) && not (Felt.is_zero pub.memo_ct_hash_change_2) then
      Error "proof memo_ct_hash_change_2 should be 0 when no change_2"
    else if not (Felt.equal memo_ct_hash_fee pub.memo_ct_hash_fee) then
      Error "proof memo_ct_hash_fee mismatch"
    else begin
      let outputs =
        List.filter (fun cm -> not (Felt.is_zero cm))
          [pub.cm_change; pub.cm_change_2]
        @ [pub.cm_fee]
      in
      let* () = ensure_note_capacity ledger (List.length outputs) in
      if (not (Felt.is_zero pub.cm_change)) && not has_change then
        Error "change cm without encrypted note"
      else if (not (Felt.is_zero pub.cm_change_2)) && not has_change_2 then
        Error "change_2 cm without encrypted note"
      else begin
        (* Rust commit order: withdrawal, change notes, nullifiers, fee
           note, one root snapshot. Only the leaf order is observable here
           (change, change_2, fee), and it matches. The withdrawal is
           routed at the L1 outbox by asset_pub (ASSET_TEZ for tez). *)
        Queue.push (pub.asset_pub, recipient_string, pub.v_pub) ledger.withdrawals;
        insert_nullifiers ledger pub.nullifiers;
        append_commitments ledger outputs;
        Ok ()
      end
    end
