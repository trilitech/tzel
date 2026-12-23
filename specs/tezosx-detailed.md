# TzEL as a Tezos X runtime: detailed design (draft)

Status: detailed design (2026-12-03), updated in December 2026 for the zone
as built. It makes the decisions of `specs/tezosx.md` concrete and does not
reopen them. The TzEL zone is implemented in the Tezos X repository
(`tezosx-tzel-runtime` and the kernel's `tzel.rs`): every operation is a
batch of 1 to 16 members under one aggregate root (§1.9), and the kernel
verifies aggregate roots only, never a user's own zk proof; also the token
vaults (§6) and claims (§7.4). Where the zone differs from this design, the sections say so; for
constants and limits, the zone's code is authoritative.

References:

- Upstream Tezos X tree: `etherlink/kernel_latest` at recent master.
  Citations like `chains.rs:475` are relative to
  `etherlink/kernel_latest/kernel/src/` unless a crate is named; line
  numbers drift.
- Citations like `guest lib.rs:45` mean `programs/tzel/guest/src/lib.rs` of
  the old RISC-V guest in the trilitech/leanVM fork (commit `5be051f`). They
  are historical: the current guest is `circuit/guests/tzel.py` (see the
  migration note below).
- Conventions: MUST/SHOULD are normative for v1. **(inferred)** marks a
  statement I inferred and did not read in code. **TBD(`NAME`)** marks a
  constant to be fixed, usually by the phase-0 benchmarks.

**Migration note (circuit).** Since this draft, TzEL proves a zkDSL guest
(`circuit/guests/tzel.py`) on upstream leanVM instead of the RISC-V guest
of the trilitech fork that the `guest lib.rs` citations below refer to.
What changes for this design:

- every statement hash is a Keccak-256 role (`circuit/HASHES.md`);
- the proof's public input is the sighash, one hash of the public outputs;
- the verifier checks a proof against one of 11 programs, one per kind and
  input count;
- proof bytes are `zstd(LVZ1 ‖ proof)` (`verifier/src/bundle.rs`), about
  140 to 162 KiB (`circuit/BENCH.md`);
- transaction proofs are zero-knowledge (leanVM's zk mode), at rate 1/16;
- aggregation is built: a batch of transactions is proved by one plain
  aggregate root (`specs/aggregation.md`), and the zone takes **only**
  batches (§1.9). A lone operation is a batch of one, whose root its user
  (or any aggregator) makes over its single proof. The kernel links
  `tzel-verifier` without its single-proof verifier.

The public outputs, their order and the `output_preimage` framing are
unchanged, so §1.3 still holds for each batch member. §9.1 gives the cost
of verifying a root. The citations of `guest lib.rs` / `main.rs` are kept as
references to the old guest.

---

## 0. Findings that shape this document

Citations of `tezos/rollup-kernel/...` and of the operator refer to the
standalone smart-rollup kernel, removed from this repository; read them at
the git tag `standalone-rollup-final`.

| # | Finding | Source | Consequence |
|---|---|---|---|
| F1 | The circuits take `recipient`, `asset_new`, `asset_pub` and `auth_domain` as **opaque public felts**. They are only folded into the sighash or a commitment. The guest never hashes a recipient string, a ticketer or a token reference. | guest `lib.rs:626-700` (shield), `:899-987` (unshield), `main.rs:20-79` | **Confirmed:** the new `asset_id` derivation (§6.2) and the recipient grammar (§7) are host-side rules. No new program hashes. |
| F2 | The guest bounds inputs at `MAX_INPUTS = 5`. `spec.md` says `1 <= N <= 7`. | guest `lib.rs:45`, `:921` | This document uses `N ∈ [1, 5]` (`TZEL_MAX_INPUTS = 5`). `spec.md` is stale on this point. |
| F3 | Both gateways resolve `X-Tezos-Sender` / `X-Tezos-Source` into an **alias in the target runtime** (`ensure_alias`). TzEL has no aliases. | `revm/src/precompiles/runtime_gateway.rs:1296-1312`, `:810-871`; `tezos_execution/src/enshrined_contracts.rs:1355-1470` | Both gateways need a TzEL short-circuit that sends the caller's native, runtime-qualified address (§5.1). Without it, every NAC to `tzel` fails. |
| F4 | Block application has no `HostReveal`: `apply_transaction` requires `StorageV1 + KeySpaceLoader + WithGas`. Building the block-in-progress does have `HostReveal`. | `chains.rs:559-580`; `block.rs:226-235` | The DAL payload MUST be **staged into durable storage before apply**: at BIP construction for sequencer blueprints, and in stage one for forced inclusion (§2). |
| F5 | The EVM node executes blueprints without reading the inbox. It already writes delayed inputs through dedicated kernel entrypoints. | `evm_node_entrypoint.rs:83-128` | The node needs a `populate_tzel_payload` entrypoint (§2.2). |
| F6 | A note's on-chain data is **32,895 bytes** (FrodoKEM). A transfer carries 4 notes, about 131.6 KB. | `spec.md` "On-Chain Note Data" | "Many private operations fit in one blueprint" (tezosx.md §1) holds only if note data is **not** inline. Inline notes also cost about 0.53 tez of DA fee per transfer (§9). A forced-inclusion message cannot carry inline notes at all (§2.3). Notes therefore travel only in the DAL payload (§1.4, decided). |
| F7 | Michelson cannot turn an `address` or a `nat` into a `string`. The Michelson `%call` gateway rejects user headers. | `enshrined_contracts.rs:1119-1124` | The FA2 vault cannot build a URL such as `/deposit/<pkh>/tezos:KT1…#id`. Vault routes take their parameters in a binary body (§5.3). |
| F8 | The FA2 shield split in `core` (asset pool pays `v`, tez pool pays `fee + producer_fee`) disagrees with `spec.md` (asset pool pays `v + fee`). | `core/src/lib.rs:2338-2351`, `core/src/kernel_wire.rs:84-95` vs `spec.md` Shield | This document follows `core`, because the burned fee is tez. |
| F9 | The standalone kernel keeps every historical root (no window). The in-memory ledger bounds them at 4096. | `tezos/rollup-kernel/src/lib.rs:382-394`; `core/src/lib.rs:323` | A real root window is new (§3.4). |
| F10 | `X-Tezos-Gas-*` headers always carry **milligas**, whichever runtime is involved. | `tezosx-types/src/gas.rs:260-282` | TzEL reports gas through `Gas::to_string()`. The unit table needs a `Tzel` arm (§8). |
| F11 | Delayed-inbox messages can be chunked, but all chunks must arrive in one L1 operation. | `parsing.rs:485-560` | The ~4 KB limit in tezosx.md is really a per-operation limit (**(inferred)** about 32 KB on L1). A root of about 216 KB cannot use it either way, so the DAL design stands; a forced batch's operation (at most 14,336 bytes) goes through the delayed bridge (§2.3). |

---

## 1. Transaction wire format

### 1.1 Carriage in blueprints

- **Blueprint v1.** A blueprint v1 transaction is `tag:u8 || bytes`
  (`chains.rs:488-517`). TzEL uses `tag = 0x02 = RuntimeId::Tzel`, and
  `bytes = RLP(TzelTx)`.
- **Choice of RLP.** This matches the storage encoding of
  `TezosXTransaction`, which is RLP `[runtime_id, payload]`
  (`chains.rs:323-362`).
- **Feature gate.** The kernel accepts tag 2 only when the TzEL runtime is
  enabled. The flag is analogous to `is_tezos_runtime_enabled`
  (`chains.rs` `TezosXChainConfig`). A disabled flag makes tag 2 fail like
  an unknown runtime id (`chains.rs:507-512`).

### 1.2 `TzelTx`

```text
TzelTx := RLP list [
  version     : u8            = 2
  op          : Batch                      (§1.9): [0x03, [member; 1..=16]]
  proof_ref   : PayloadRef                 (§1.5)
]
```

Every operation is a batch (§1.9), whose members are the shields,
transfers and unshields of §1.3. Version 1, whose `op` was a lone shield,
transfer or unshield proved by its own zk proof in a `TZELPAY1` payload, is
retired: the zone refuses it, and refuses a shield, transfer or unshield at
the top level ("a lone operation is not accepted: send it as a batch of
one").

Encoding rules:

- `u8`, `u16`, `u32` and `u64` are RLP unsigned integers: big-endian, minimal,
  with zero as the empty string.
- `felt` is a 32-byte RLP string. Since the Keccak migration it may take
  any bit pattern: commitments, nullifiers, Merkle roots and deposit
  `pubkey_hash`es are full 256-bit Keccak-256 digests, not field elements
  below 2^251.
- `bytes32` is a 32-byte RLP string.
- A decoder MUST reject trailing data, a list of the wrong length, a
  non-minimal integer and a 32-byte value of another length.

### 1.3 `TzelOperation` (batch members)

A shield, transfer or unshield is only ever a batch member (§1.9). Not
carried, because the kernel supplies them:

- `auth_domain`, a kernel constant (§10.3);
- `program_hash`, a kernel constant (guest `lib.rs:21-41`);
- the bootloader framing `[1, 3+k, program_hash, k]`.

| Variant | RLP layout |
|---|---|
| Shield | `[0x00, asset_id:felt, pubkey_hash:felt, v:u64, fee:u64, producer_fee:u64, cm_new:felt, cm_producer:felt, mh_new:felt, mh_producer:felt]` |
| Transfer | `[0x01, root:felt, nfs:[felt; 1..=5], fee:u64, cms:[felt; 4], mhs:[felt; 4]]` |
| Unshield | `[0x02, root:felt, nfs:[felt; 1..=5], v_pub:u64, asset_pub:felt, fee:u64, recipient:bytes(UTF-8, ≤ 64 B), cm_c1:felt, mh_c1:felt, cm_c2:felt, mh_c2:felt, cm_fee:felt, mh_fee:felt]` |

The kernel rebuilds, for each member, the public-output vector `outs` that
`main.rs` commits, and MUST check the batch's root against exactly these
vectors, in member order (§1.9):

- **Shield** (`main.rs:24-30`, guest `lib.rs:685-697`):
  `outs = [1, 13, PH_SHIELD, 10, auth_domain, pubkey_hash, v, fee,
  producer_fee, cm_new, cm_producer, mh_new, mh_producer, asset_id]`.
- **Transfer** (`main.rs:32-52`), with `k = 11 + N`:
  `outs = [1, 3+k, PH_TRANSFER, k, auth_domain, root, nf_0..nf_{N-1}, fee,
  cm_1..cm_4, mh_1..mh_4]`.
- **Unshield** (`main.rs:54-77`), with `k = 12 + N`:
  `outs = [1, 3+k, PH_UNSHIELD, k, auth_domain, root, nf_0..nf_{N-1}, v_pub,
  asset_pub, fee, recipient_id, cm_c1, mh_c1, cm_c2, mh_c2, cm_fee,
  mh_fee]`. Here `recipient_id = H(UTF8(recipient))` (§7). The kernel
  computes it, so a recipient string that does not hash to the proved
  felt fails the root's verification.
- **Integers.** Integers are `u64_to_felt`: the value as little-endian
  in the low 8 bytes, zero elsewhere (guest `lib.rs:112`).

### 1.4 Notes (always in the DAL payload)

```text
PublishedNoteBytes := RLP string = TDE PublishedNote (spec.md "Canonical Binary Wire Format"):
                      cm(32) || ct_d(15792) || tag(2) || ct_v(15792) || nonce(12) || enc(1080) || out_ct(185)
                      = 32,895 bytes
```

Each member's notes come in a fixed order, one per **non-zero** output
commitment. A slot whose `cm = 0` has no note and is not appended.

| Op | Order (n) | Notes |
|---|---|---|
| Shield | `[new, producer]` (2) | |
| Transfer | `[cm_1, cm_2, cm_3, cm_4]` (4) | `cm_3` is a real commitment, possibly of value 0. The guest verifies all 4 outputs. |
| Unshield | `[c1?, c2?, fee]` (1..3) | `c1` / `c2` are absent when their `cm` is 0 (guest `lib.rs:874-893` forces a zero `mh` too). |

- **Integrity.** For each note: `note.cm == op.cm_k`, and
  `H_memo(note[32..]) == op.mh_k` (spec.md "Memo-Hash Preimage"). The
  bytes after `cm` are hashed in their on-wire order.
- **Carriage (decided, 2026-12-03).** Notes travel **only** in the DAL
  payload (§1.6); `TzelTx` has no note field. The `mh_k` values are already
  proved public outputs, so moving the notes loses no integrity. One path
  serves the sequencer and forced inclusion, and blueprints stay small (F6).
  Wallets read notes from the node index (`tzel_getNotes`).

### 1.5 `PayloadRef` and `DalRef`

A payload reference is a list whose first item names its scheme. Only the
DAL scheme, `0x00`, exists; the kernel refuses any other tag, so a later
scheme can be added without ambiguity.

```text
PayloadRef := DalRef                                // the only scheme
DalRef := RLP list [
  scheme       : u8 = 0x00                          // PAYLOAD_SCHEME_DAL
  segments     : [Segment; 1..=MAX_BATCH_SEGMENTS]  // MAX_BATCH_SEGMENTS = 50
  payload_len  : u32                                // 1 ..= MAX_BATCH_PAYLOAD_BYTES (§1.8)
  payload_hash : bytes32                            // BLAKE2b-256(payload), unkeyed
]
Segment := RLP list [ published_level:u32, slot_index:u8, first_page:u16, page_count:u16 ]
```

- **Reassembly.** `payload = concat(for each segment s, pages
  s.first_page .. s.first_page+s.page_count of slot (s.published_level,
  s.slot_index))[0 .. payload_len]`.
- **Sharing slots.** Several payloads may share a slot: a relayer can
  batch them. So, unlike the standalone kernel
  (`tezos/rollup-kernel/src/lib.rs:1086-1091`), bytes after `payload_len`
  are **not** required to be zero.
- **Validity checks:**
  - `published_level <= i32::MAX`, as in `dal.rs:35`;
  - `slot_index < number_of_slots`;
  - `first_page + page_count <= slot_size / page_size`;
  - `sum(page_count) * page_size >= payload_len`;
  - every page reveal returns exactly `page_size` bytes. A short or empty
    reveal means the slot is not attested or has expired **(inferred,
    PVM semantics)**.
- **Hash choice.** BLAKE2b-256 is used because `tezos_crypto_rs` already
  provides it in the kernel. It is unrelated to the felt hash `H`.

### 1.6 DAL payload

A batch's `PayloadRef` (§1.5) names one DAL payload, which carries the
batch's aggregate root and every member's notes:

```text
TzelBatchPayload := RLP list [
  magic : bytes = "TZELBAT1"
  root  : bytes                    // the root section of tzel_core::batch_wire v3, without
                                   // its 7-byte header ("TZAB", version 3, n as u16 LE):
                                   // 1 ..= MAX_BATCH_ROOT_BYTES (1,050,959)
  notes : [[PublishedNoteBytes]]   // one list per member, in member order, each as §1.4
                                   // orders that member's notes
]
```

- **Proof binding.** The payload holds no public outputs, and no member's
  own proof. The kernel rebuilds each member's `outs` from the member's
  public values in `TzelTx` (§1.3) and verifies the root against those
  (§1.9), so a root grafted from another batch, or onto other public
  values, fails.
- **Notes.** Member `i`'s list holds exactly the notes its kind publishes
  (a shield two, a transfer four, an unshield its non-zero change notes then
  its fee note), each with the member's commitment and memo hash (§1.4).
- **Retired.** `TzelPayload` (`"TZELPAY1"`, one zk proof and one
  operation's notes) went with version 1 of `TzelTx`.

### 1.7 Transaction hash

`tx_hash = keccak256(RLP(TzelTx))`, without the runtime tag byte.

- **Why keccak of the untagged bytes.** This is what the EVM node already
  computes for every blueprint transaction (`Ethereum_types.hash_raw_tx raw_tx`,
  `etherlink/bin_node/lib_dev/blueprint_decoder.ml:84`).
- **Forced batches.** A batch forced through the delayed inbox (§2.3) is
  named by its delayed-inbox key, `keccak256(0x02 ‖ RLP(TzelTx))`, and
  keeps that hash wherever it is stored.
- **Members.** Member `i`'s receipt is named
  `keccak256(tx_hash ‖ u16_be(i))` (the kernel's `member_hash`).
- **Replays.** A TzEL operation is unsigned. Resubmitting the same bytes
  gives the same hash, and the replay is then rejected by nullifiers
  (transfer, unshield) or by the applied-shield marker (§3.2).

### 1.8 Size limits

| Item | Size | Limit / constant |
|---|---|---|
| Batch `TzelTx` | a member's public values (an unshield of 5 inputs takes 530 B) and a reference of 16 B per segment | `MAX_BATCH_TX_BYTES` = 4,096 + 640 × 16 = 14,336 B |
| Members | 1 to 16; a forced batch 1 to 4 | `MAX_BATCH_MEMBERS`, `MAX_FORCED_BATCH_MEMBERS` |
| Root | about 216 KB for one member, 252 KB for sixteen | `MAX_BATCH_ROOT_BYTES` = 1,050,959 B |
| `TzelBatchPayload` | root + each member's notes (32.9 KB each, up to 131.6 KB per member): about 282 KB for a shield alone, 348 KB for a transfer alone | `MAX_BATCH_PAYLOAD_BYTES` = 16 × 4 × 32,903 + 1,050,959 + 4,096 = 3,160,847 B; a forced batch's at most 1 MiB (`MAX_PAYLOAD_BYTES`) |
| Segments | one or more per 126,944-byte slot: three for a batch of one | `MAX_BATCH_SEGMENTS` = 50 |
| A member as the kernel queues it | its public values | `MAX_TX_BYTES` = 2048 B |
| Recipient string | ≤ 50 B (`ethereum:` + 42) / ≤ 42 B (`tezos:` + 36) | 64 B hard cap |

### 1.9 Batches (tag 3)

Implemented in the zone; the zone's `tezosx-tzel-runtime/BATCHES.md` (in
the Tezos X repository) explains the design. Every operation is a batch: a
list of members and one aggregate root (`specs/aggregation.md`) that proves
every member's zk proof valid at once. The members' own proofs never reach
the chain, and the kernel never verifies one.

```text
TzelOperation (batch) := RLP list [ 0x03, members:[member; n] ]     1 <= n <= 16
member := a Shield, Transfer or Unshield list of §1.3, same fields, same strict decoding
```

- **Members.** Each member keeps its public values in the transaction, so
  the sequencer and nodes see every member's nullifiers, shield commitment
  and pool without fetching the payload. A batch is not a member: batches
  do not nest. The member count is checked before any member is decoded.
  No two members may share a nullifier or a shield commitment.
- **A lone operation is a batch of one.** Anyone can aggregate a single
  proof, so a user who wants no aggregator makes its own root over its one
  proof (below) and sends `[0x03, [member]]`. The kernel has one
  verification path.
- **Statements.** The zone never takes members' statements from the
  aggregator. It rebuilds each member's `outs` from its public values under
  the state's `auth_domain` (§1.3), and checks the root against those, with
  each member's circuit, with `DirectProofVerifier::validate_aggregate_batch`
  over `decode_batch_root(root, n)`. A root therefore cannot be grafted onto
  other public values.
- **Who submits it.** An aggregator: anyone who collects users' zk proofs
  and notes, proves the tree over 1 to 16 of them, publishes the payload on
  the DAL and sends the batch with `tzel_sendRawOperation` (§8.2). The
  batch is unsigned: its root and the members' signatures inside their
  statements authorize it. The EVM node's pool admits it with each member's
  checks, and its conflict keys are the union of its members' (each
  nullifier, each shield commitment). The aggregator is paid by each
  member's producer-fee note, which the user chose and signed at proving
  time; the kernel neither knows nor pays the aggregator.
- **Application** (`apply_tzel_batch`):
  1. stateless checks of every member (the member count, each member's
     preconditions, notes against the operation, recipient grammar and
     payable kind, no shared nullifier or shield): any failure makes the
     whole batch invalid;
  2. each member's state checks, in order, on a scratch overlay that is
     then dropped (fee, funding, root window, or any past root for a forced
     batch, nullifiers, shield marker, supply, payout), then the fee
     coverage rule (§9.2);
  3. the root, verified once over every member, skipped ones included: a
     root that fails makes the batch invalid, and nothing applies;
  4. the members step 2 found applicable are applied in order, each as a
     single operation would be, each with its receipt (§3.5). An **inline**
     batch (`payload_gas + ROOT_VERIFY_GAS + 2 × Σ member_apply_gas <=
     MAX_TZEL_RUN_GAS`: every batch of light members, every forced batch)
     applies them in the root's run and can be preconfirmed; a larger batch
     hands them to the block to apply in the runs after, in a blueprint of
     its own.
- **Member failure skips the member.** A member refused by a state check
  is skipped: it burns nothing and changes nothing, and the others apply.
  All-or-nothing would let one user sink a batch by spending the same note
  first. The whole batch is invalid, nothing applying, when the root does
  not verify, the payload is unavailable or malformed, a member fails a
  stateless check, or the members that would apply do not cover three
  quarters of the root's fee (§9.2).

**A batch of one with `tzel-aggregator`.** What a wallet does (the
reference wallet, `apps/wallet`, does it for every operation):

1. Prove the operation as before: a zk proof at rate 1/16
   (`batch_wire::BATCH_USER_LOG_INV_RATE`), as the prover's `ProofBundle`,
   with a fee in its statement that pays for a batch of one (§9.2).
2. Aggregate it alone:

   ```rust
   use tzel_aggregator::{aggregate_to_wire, Transaction};
   let tx = Transaction::from_bundle(&bundle)?;          // checks the proof
   let (wire, _members, _report) = aggregate_to_wire(&[tx])?;
   let root = wire[7..].to_vec();                        // drop "TZAB", 3, n (u16 LE)
   ```

   or `tzel-aggregate aggregate <dir with the bundle> <out>`, whose `<out>`
   is `wire`. Proving a 1-member root takes about 9 s and 0.9 GB on a
   desktop CPU. Optionally check it with
   `tzel_verifier::batch::verify_aggregate_batch_bytes(&[the bundle's
   output preimage], &wire)`.
3. Build the payload `RLP ["TZELBAT1", root, [[the operation's notes]]]`,
   publish it on the DAL, and build `tx = [2, [3, [operation]],
   payload_ref]` over the published segments.
4. Send it with `tzel_sendRawOperation`, params `["0x<tx hex>",
   "0x<payload hex>"]` (it returns `keccak256(tx)`), or force it through
   the delayed bridge (§2.3): an honest batch of one always fits the forced
   lane.

Several users' proofs go the same way, `aggregate_to_wire(&[tx_1, ...,
tx_n])` in member order, the notes in the same order.

---

## 2. Inbox, DAL and staging

### 2.1 Why `import_dal_attested_slots` is not reused

- **What it does.** `import_dal_attested_slots` (`inbox.rs:424-490`)
  imports **whole slots** of whitelisted publishers. It does so on the
  protocol's `DalAttestedSlots` message, filtered at `parsing.rs:945-1005`,
  and parses them as sequencer blueprint chunks (`dal.rs:124-160`).
- **Why it does not fit TzEL.** TzEL payloads come from permissionless
  publishers. They are not blueprint chunks, and they matter only when an
  operation references them.
- **Rule: import by reference.** TzEL imports **only the pages that a
  `DalRef` names**, and only when a sequencer blueprint transaction or a
  delayed-inbox message references them. The publisher whitelist is
  unchanged and unaffected.
- **Why spam stays bounded.** The kernel never reads a page that no
  blueprint (sequencer-authenticated) or delayed message (paid on L1)
  names.
- **Publisher identity.** The publisher of a slot is not checked. The proof
  binds everything that matters. The publisher only collects
  `producer_fee`, by convention.

### 2.2 Sequencer path: staging at BIP construction

**Rollup kernel.**

1. **When.** `build_next_bip_from_blueprints` (`block.rs:226-268`, which has
   `Host: HostReveal`) reads the blueprint. Before `bip_from_blueprint`,
   the kernel scans its tag-2 transactions.
2. **Import.** For each `DalRef` whose `payload_hash` is not yet in staging,
   the kernel reveals the pages (as in `dal.rs:25-57`, but over a page
   range), checks `payload_len` and `BLAKE2b-256`, and writes
   `/tzel/staging/<hex(payload_hash)>` (§4).
3. **Failure invalidates the blueprint.** A failed import (unavailable page
   or hash mismatch) makes the **whole blueprint invalid**: a new
   `BlueprintValidity::TzelPayloadUnavailable` handled by
   `invalidate_blueprint` (`blueprint_storage.rs:780-795`).
   - **Why not drop the operation.** The sequencer and EVM nodes have
     already executed the operation with its payload. Dropping it on the
     rollup only would fork the rollup from the sequencer. Referencing an
     unattested or expired payload is a sequencer fault, like a bad parent
     hash.
4. **Budget.** Page reveals at BIP construction cost ticks outside gas
   metering. A blueprint MUST NOT reference more than
   `TZEL_MAX_PAYLOAD_BYTES_PER_BLUEPRINT` of payload. Blueprint
   validation enforces this. (In the zone: the payloads of at most
   `MAX_PER_BLUEPRINT` = 4 sequenced batches per block, at most
   `MAX_BLOCK_PAYLOAD_BYTES` = 4 MiB of them together by their declared
   lengths; a batch past either bound is invalid, its payload not read.)

**EVM node.**

- **Population.** The node does not run stage one or BIP construction
  from the inbox. It writes each referenced payload into
  `/tzel/staging/<hash>` through a new kernel entrypoint
  `populate_tzel_payload`, modelled on `populate_delayed_inbox`
  (`evm_node_entrypoint.rs:83-104`), before executing the block.
- **Payload sources:**
  - the sequencer's blueprint stream, extended to carry payloads;
  - or the node's own DAL node;
  - or the rollup node's durable storage.
- **Why this is safe.** Staging is not in any state hash (§4.5), so when
  each side writes it does not matter.

**Sequencer inclusion rule.** The sequencer MUST include an operation only
when all hold:

- every referenced segment is attested, with `published_level +
  attestation_lag <= current L1 level`;
- the payload hash matches;
- `current_L1_level - min(published_level) <= TZEL_MAX_DAL_AGE`.

`TZEL_MAX_DAL_AGE` is well below the protocol's attested-slots validity
lag, so that the rollup can still reveal the payload when it imports the
blueprint later. The zone currently admits slots at most 2,000 L1 levels
old (`MAX_FORCED_DAL_AGE_LEVELS` for forced operations, and the same bound
at the sequencer's admission, §8.2).

### 2.3 Forced inclusion (delayed inbox)

A user the sequencer censors forces a batch (usually a batch of one, §1.9)
through the rollup's L1 delayed transaction bridge. A forced batch has at
most **4 members** (`MAX_FORCED_BATCH_MEMBERS`) and a payload of at most
**1 MiB** (`MAX_PAYLOAD_BYTES`), published on the DAL first.

**L1 call.** The bridge is the rollup's `chunked_delayed_transaction_bridge`
(source check at `parsing.rs:660-662`): its default entrypoint takes
`pair (address %evm_rollup) (bytes %transaction)` and at least 1 tez,
which it burns:

```text
octez-client transfer 1 from <source> to <delayed bridge KT1> \
  --arg 'Pair "<sr1 rollup address>" 0x02<tx hex>' --burn-cap 1
```

`transaction` is `0x02` (the TzEL runtime tag) followed by the `TzelTx`
bytes. In the same L1 operation, the bridge sends the rollup an
announcement `0x00 ‖ bytes(n_chunks)` (the nat as Michelson `BYTES`,
big-endian, minimal), then `n_chunks` messages `0x01 ‖ chunk` of 4,000
bytes (the last shorter), all as `Left (Right bytes)` of the rollup's type
(the usual delayed chunk framing, `parsing.rs:492-560`). The kernel joins
the chunks; the forced batch's hash is `keccak256(0x02 ‖ tx)` (§1.7). If
stage one reboots between the chunks, the open chunk buffer is stored and
carried into the next run of the same level.

The same bytes work whether or not the Michelson runtime flag is on. With
it off, the legacy parser tries the bytes as an Ethereum transaction first;
only if that fails, and only once TzEL has been activated, does it read
them as a TzEL operation, so that clearing the flag cannot close the forced
exit. A `TzelTx` is a 3-item RLP list, while EIP-1559 needs 9 or 12 items,
so the two cannot be confused.

**Admission (stage one).** In `parse_multi_runtime_chunk` and then
`Mode::handle_input`'s `DelayedInput` arm (`inbox.rs:228-238`), where
`HostReveal` is available, the message is kept only if, in this order:

1. TzEL has been activated, and the bytes decode as a version-2 batch
   (§1.2);
2. the batch has at most 4 members and declares `payload_len <= 1 MiB`;
3. no pending forced batch has its hash, and fewer than
   `MAX_FORCED_PER_LEVEL` = 6 forced batches were admitted at this L1
   level;
4. every DAL slot it names was published after the rollup's origination
   and at most `MAX_FORCED_DAL_AGE_LEVELS` = 2,000 L1 levels before the
   current one;
5. every member pays its own fee and the members' surpluses cover a root
   at the minimum base fee (§9.2), the root's bytes not yet counted;
6. every unshield's recipient can be paid (not a vault, a precompile or a
   system address; tez to a payable account kind);
7. its payload reveals, matches its length and hash, decodes, fits the
   members (their notes, the root's shape for `n` members), and the
   members' fees cover the root at its actual length.

The payload is then written to `/tzel/staging/<hash>` and the batch saved
as a delayed item (`TransactionContent::TzelDelayed`, RLP tag 6) through
`DelayedInbox::save_transaction`; `Event::NewDelayedTransaction` is emitted
as today. Anything refused is dropped and logged, as for any unparsable
delayed message; nothing is stored, and the user can retry with a new
message (at a new L1 level if the quota was full). Stage one charges ticks
for the reveal, hash and store, and keeps that much in reserve before each
input (`tick_model.rs`).

Stage one does not verify the root. A batch kept and later refused at its
root (or whose members are skipped) still used its slot of the level's
quota. Filling a level's quota keeps nobody out of the next level, so
keeping an honest exit out takes outbidding it at every level, at an L1
operation (and 1 tez) per slot.

**Inclusion.** The sequencer must include it; after the delayed-inbox
timeout the kernel flushes it into a forced blueprint, at most
`FORCED_TZEL_PER_FLUSH_RUN` (16) per kernel run. The existing timeout rules
apply unchanged:

- `first_has_timed_out` (`delayed_inbox.rs:392-416`): configured timeout
  and `min_levels`;
- the 14-day floor (`DELAYED_INBOX_TIMEOUT_FLOOR`, `:56`) applies only
  before `DELAYED_INBOX_TIMEOUT_FLOOR_SUNSET = 1_795_737_600`
  (2026-11-27, `:60`). It has therefore lapsed, and the configured timeout
  applies (12 h default per the test comment at `:563`; verify
  `/base/delayed_inbox_timeout` on the target network).

**Consumption.** Each forced batch is applied in a kernel run of its own,
members included (a forced batch is always inline, §1.9), as in §3:

- the fee coverage rule uses the block's base fee at application (§9.2);
- any past note-tree root is accepted for its members, not only the
  sequencer's window (§3.4);
- a member invalid at apply (for example a nullifier spent meanwhile) is
  skipped; a batch whose root fails is consumed, nothing applied
  (`block.rs:83-91`).

**Availability window.** Copying at stage one makes forced inclusion
independent of DAL retention after the message is processed. The user
MUST send the message once the payload's slots are attested, and within
2,000 L1 levels of their publication.

### 2.4 Staging area and garbage collection

- **Keying and writers.** Staging is keyed by `payload_hash`, so it is
  content-addressed and idempotent. Writers:
  - BIP construction (§2.2);
  - stage one (§2.3);
  - `populate_tzel_payload`.
- **Reader.** Only TzEL apply reads it (§3.1, step 5).
- **Deletion:**
  - **Sequencer path.** The BIP records its imported hashes in a new RLP
    field of `BlockInProgress` (`block_in_progress.rs:48-80`). After the
    block's safe copy is promoted, the kernel deletes those entries unless
    a delayed item still references the same hash.
  - **Forced path.** The entry is deleted when its delayed item is
    consumed, valid or invalid.
- **Ref count.** `/tzel/staging_refs/<hash>` holds a u32 count of
  delayed items that reference the entry, so that two delayed items with
  the same payload (a replay) do not race.
- **Cap.** The total staged bytes are counted in
  `/tzel/staging_meta/bytes` and capped by `TZEL_STAGING_MAX_BYTES`. When
  the cap is reached, new delayed imports are refused, and so are
  blueprints that would exceed it.

### 2.5 Spam bounds (kernel side)

| Vector | Bound |
|---|---|
| Sequencer blueprint references | Bounded by sequencer trust and `TZEL_MAX_PAYLOAD_BYTES_PER_BLUEPRINT`. A bad reference invalidates the blueprint. |
| Delayed messages | 1 tez burned and L1 fees per message, plus a DAL publication (three slots for a batch of one), plus the forced bounds (4 members, 1 MiB) and `TZEL_STAGING_MAX_BYTES`; at most `MAX_FORCED_PER_LEVEL` = 6 admitted per L1 level. Ticks per message: `TICKS_FOR_DELAYED_MESSAGES` (`tick_model.rs:42`) MUST be raised for tag 2 by `ceil(pages × TICKS_PER_DAL_PAGE_REVEAL)`, TBD. |
| Invalid roots in a forced batch | Stage one does not verify the root, so a forced batch with a bad root costs one root verification (`ROOT_VERIFY_GAS`, §9.1) in a run of its own. Its members must still pay their own fees and cover a root at the minimum base fee to be admitted, but a bad root burns nothing: the cost is bounded by the L1 cost above and the per-level quota. |

---

## 3. Apply semantics

### 3.1 Pipeline

`TezosXChainConfig::apply_transaction` (`chains.rs:559`) gets a new arm,
`TezosXTransaction::Tzel(tx)`, which calls `apply_tzel_batch`. Every
operation is a batch (§1.9); the steps below run per batch, with the member
checks per member, and stop at the first failure that is the batch's. A
failure in steps 1-5 or 7 returns `ExecutionResult::Invalid` for the whole
batch, with no state change and no receipt; a member that fails step 6 is
skipped.

| Step | Check | Notes |
|---|---|---|
| 1 | Static | `version == 2`; the operation is a batch of 1 to 16 members (at most 4 if forced); per member: `1 <= N <= 5`, nullifiers pairwise distinct, note count, order and `cm != 0` rules (§1.4), recipient grammar and payable kind (§7.1), `v_pub > 0` for unshield (guest `lib.rs:931`), `producer_fee > 0` for shield; no two members share a nullifier or a shield commitment. |
| 2 | Gas fit | No per-transaction gas limit applies: the batch's gas stands for ticks, not an EVM gas limit. The wire format bounds it: the batch's own run (`MAX_BATCH_GAS`: the largest payload, the root, 16 members' checks of the most notes and inputs, 29.98e6 gas) fits `MAX_TZEL_RUN_GAS` (30,518,819, the run's tick budget in gas), a compile-time assertion. Fitting in the current kernel run is checked earlier by `can_fit_in_reboot` (`chains.rs:534`, through `tzel::fits_in_run`); a forced batch takes a fresh run only. |
| 3 | Payload | `/tzel/staging/<payload_hash>` exists (a sequenced batch's payload is staged in the block's first run; a missing one makes the batch invalid). Decode `TzelBatchPayload`; check each member's notes (`cm` and `H_memo`, §1.4) and the root's size. |
| 4 | Asset / recipient | **Shield:** `asset_id == ASSET_TEZ`, or `asset_id` registered (§4.2 `assets/`). **Unshield:** if `asset_pub != ASSET_TEZ`, the asset is registered and `home_runtime(asset_pub) == runtime(recipient)` (§7.4). For a tez payout, the target is creditable (§7.3). |
| 5 | Fee | Every member pays its own fee, and the surpluses of the members that would apply cover three quarters of the root's fee at the block's base fee (§9.2). |
| 6 | Member state | On a scratch overlay, in member order, each member's effects applied as it goes: **transfer / unshield:** `root` valid in the window (§3.4), or any past root for a forced batch; no `nf` in `/tzel/state/nf/`. **Shield:** `applied_shield[cm_new]` absent; pools cover the debits (§3.2). **Unshield:** `supply[asset_pub] >= v_pub`, and `supply[TEZ] >= fee (+ v_pub if tez)`. A member that fails is skipped. |
| 7 | Root | `DirectProofVerifier::validate_aggregate_batch` checks the root (`decode_batch_root(root, n)`) against every member's `outs` (§1.3), skipped members included. Once per batch, after the cheaper checks. |
| 8 | Writes | For each applicable member, in order, inside `journal.global_checkpoint()` (§4.4); in the root's run for an inline batch, in the runs after for a larger one (§1.9). A failure here (for example a credit overflow) reverts that member's checkpoint and skips it. This is unreachable when step 6 is correct. |

The block-in-progress is charged each applied member's gas (its own and its
share of the root's, §9) through `register_valid_transaction`
(`block_in_progress.rs:397`), so TzEL load feeds the base-fee backlog
(`gas_price.rs:21-41`).

### 3.2 Writes per operation

**Shield**, following `core/src/lib.rs:2297-2360` (F8):

1. **Tez shield** (`asset_id == ASSET_TEZ`): debit
   `pool[(TEZ, pkh)] -= v + fee + producer_fee`.
2. **Token shield:** debit `pool[(A, pkh)] -= v` and
   `pool[(TEZ, pkh)] -= fee + producer_fee`. A pool that reaches zero is
   deleted.
3. Set `applied_shield[cm_new] = 1` (replay guard; `lib.rs:510-523` in the
   standalone kernel). A shield has no nullifier, so this marker is the
   only thing that stops a replay while the pool is still funded.
4. Append `cm_new` and `cm_producer`, then record the root (§3.4).
5. `supply[TEZ] -= fee` (burn: the value leaves TzEL's ledger and no other runtime mints it).

**Transfer:**

1. Insert `nf_0..nf_{N-1}`.
2. Append `cm_1..cm_4` and record the root.
3. `supply[TEZ] -= fee` (burn).

**Unshield:**

1. Insert the nullifiers.
2. Append `cm_c1` (if not 0), `cm_c2` (if not 0) and `cm_fee`, then record
   the root.
3. `supply[TEZ] -= fee`.
4. `supply[asset_pub] -= v_pub`.
5. Payout:
   - **tez:** credit only, in the recipient's runtime (§7.3);
   - **token:** `claims[(asset_pub, recipient_id)] += v_pub` (§7.4).

### 3.3 Tree

- Depth 48 (spec.md "Position and Index Canonicalization").
- The incremental frontier works exactly as in the standalone kernel's
  `append_note` (`tezos/rollup-kernel/src/lib.rs:353-380`): zero hashes
  `zero[d+1] = H_merkle(zero[d], zero[d])`, and `H_merkle` with
  `mrklSP__`.
- The capacity check (`2^48`) runs before any write. A full tree means
  step 6 fails.

### 3.4 Root window

- **Recording.** After every operation that appends, the new root is
  recorded with the current L2 block number: `roots/by_key/<root> =
  block_number`, and `roots/ring/<i mod R> = root`.
- **Eviction.** When slot `i mod R` is reused, the old root's `by_key`
  entry is deleted, unless it was re-recorded later (compare the stored
  index).
- **Validity.** `root` is valid iff `by_key[root]` exists and
  `current_block - by_key[root] <= TZEL_ROOT_WINDOW_BLOCKS`.
- **Sizing.** `TZEL_ROOT_WINDOW_BLOCKS` MUST cover the worst-case
  path from root selection to inclusion:
  - wallet sync;
  - proving, 5-8 s (README.md:177-183);
  - DAL publication plus `attestation_lag` L1 levels;
  - sequencer queueing.

  Suggestion: 24 h of L2 blocks. The ring needs `R = TZEL_ROOT_RING`
  `>= TZEL_ROOT_WINDOW_BLOCKS × max_tzel_appends_per_block`.
  In the zone: `ROOT_WINDOW_BLOCKS` = 172,800 and `ROOT_RING` = 4,096, so
  under load a root stays valid for 4,096 operations rather than the whole
  window (`state.rs`).
- **Forced operations: any past root (revised during implementation,
  2026-12-03).** A censoring sequencer must not be able to wait out a
  forced operation's root (§10.2).
  - Writes between blocks to the live `/tzel/state` would be lost when a
    suspended block's safe copy is promoted, so the root cannot be pinned
    at enqueue time as first decided.
  - Instead every recorded root also goes into `/roots/ever/<root>`, which
    is never pruned (one entry per operation, as the nullifier set). A
    forced operation is valid against any root there; sequencer operations
    still use the window. This is what the standalone rollup did (F9), and
    nullifiers still prevent double spends.

### 3.5 Receipts and events

**Per member.** Each applied batch member gets a `TzelReceipt`; a skipped
member gets none. A block's receipts are stored, as one RLP list, at
`/tzel/current_receipts` in the common world state, overwritten every
block (the node copies them into its own store), beside the TzEL state root
at `/tzel/state_root` (the kernel's `tzel.rs`, `store_block_outputs`).

```text
TzelReceipt := RLP [
  tx_hash:bytes32,          // the member's: keccak256(batch tx_hash ‖ u16_be(index))
  kind:u8,
  nullifiers:[bytes32],
  first_leaf:u64,           // tree index of the first appended note
  notes:[PublishedNoteBytes],   // the appended notes, in tree order
  fee:u64,
  gas_used:u64,             // the member's own gas and its share of the root's (§9.2)
  payout                    // [] (no exit), [recipient, amount] (tez paid out),
                            // or [recipient, amount, asset_id] (a token claim)
]
```

**Wallet feed.** The tuple `(first_leaf + i, cm of notes[i], notes[i])` is
the canonical `NoteMemo` feed (spec.md "NoteMemo"). The kernel does **not**
keep encrypted notes in durable state: 33 KB per note forever would bloat
it. The blueprint, the DAL payload and the node index are the data
availability for them. Only `cm` leaves stay durable (§4.2).

**No TzEL events.** NAC deposits and claim releases write only TzEL's state
(rolled back with the journal, §4.4); they emit no TzEL event. The vaults
emit their own events in their runtimes (§6.4).

### 3.6 Failure handling summary

| Failure | Result |
|---|---|
| Undecodable tag-2 bytes in a sequencer blueprint | The transaction is dropped at blueprint parse (`transaction_from_bytes` error). **(inferred)**: verify whether today this invalidates the blueprint or only the transaction. |
| Steps 1-5, 7 | `Invalid`: the whole batch dropped, no state change, no fee burned. A delayed item is consumed (`block.rs:83-91`). |
| Step 6 | The member is skipped: no receipt, nothing burned; the others apply. |
| Step 8 | That member's checkpoint reverted, the member skipped. |

---

## 4. Storage layout

### 4.1 Keyspaces

| Keyspace (durable root) | Held by | In safe copy | Hashed | Content |
|---|---|---|---|---|
| `/tzel/state` | `RuntimeKeyspaces` (new field in `Keyspaces`, `runtime/src/runtime_keyspaces.rs:813-860`) | yes | yes (§4.5) | consensus state |
| `/tzel/world_state` | `RuntimeKeyspaces` and `BlueprintKeyspaces` (`:869-960`) | yes | no | per-block receipts and state root (as built: `/tzel/current_receipts` and `/tzel/state_root` in the common world state, §3.5) |
| `/tzel/staging` | loaded separately, like the big maps (`runtime_keyspaces.rs:117-180`) | **no**: written only outside block execution, read-only during it | no | DAL payloads |

`start_safe` copies every `Keyspaces` member each block (`:654-664`).
**(inferred)** The durable-storage copy is structural, so it is cheap, but
phase 0 SHOULD measure it as the nullifier set grows.

### 4.2 Paths (`/tzel/state`)

Hex is lowercase. `<felt>` is 64 hex characters of the 32 little-endian
bytes. Integers are little-endian.

| Path | Value | Notes |
|---|---|---|
| `/config/version` | u16 = 2 | `STATE_VERSION` |
| `/config/auth_domain` | felt | Written at activation, immutable (§10.3) |
| `/config/vaults` | marker | Written when the vaults are installed, so they are installed once (§6.1) |
| `/tree/size` | u64 | |
| `/tree/root` | felt | |
| `/tree/frontier/<lvl:02x>` | felt | 0 ≤ lvl < 48 |
| `/tree/leaf/<index:016x>` | felt | cm leaves (32 B each), so the tree can be rebuilt from durable state |
| `/roots/by_key/<felt>` | u64 block number ‖ u64 ring index | §3.4 |
| `/roots/ring/<i:08x>` | felt | |
| `/roots/next` | u64 | |
| `/roots/ever/<felt>` | marker | Every root the tree ever had, never pruned; forced operations may use any of them (§3.4) |
| `/nf/<felt>` | `[0x01]` | Presence = spent |
| `/nf_count` | u64 | |
| `/shield_applied/<felt cm_new>` | `[0x01]` | |
| `/pool/<asset felt>/<pkh felt>` | u128 | Same shape as `deposit_balance_path` (`tezos/rollup-kernel/src/lib.rs:590-597`). Deleted at 0. A token pool counts units of `10^k` base units (§6.2). |
| `/claim/<asset felt>/<recipient_id felt>` | u128 | Units; at most `2^64 - 1` per `(asset, recipient)` (§7.4). Deleted at 0. |
| `/asset/<asset felt>` | RLP `[home:u8 (0 tezos, 1 ethereum), token_ref:bytes, k:u8]` | Written by the first vault `register` or `deposit` of the asset (§6.2). Never deleted. |
| `/supply/<asset felt>` | u128 | Value held inside TzEL: pools plus notes, in units. Tez is `asset = 0`. |
| `/claims_total/<asset felt>` | u128 | Outstanding claims, in units, for the vault-solvency audit (§6.7) |

`/tzel/world_state`:

- `/current_receipts`: RLP list of `TzelReceipt`;
- `/state_root`: 32 B.

(As built, these are `/tzel/current_receipts` and `/tzel/state_root` in the
common world state, §3.5.)

`/tzel/staging`:

- `/<payload_hash hex>`: the raw batch payload (`TzelBatchPayload`). Values above the 2 KB host
  limit are chunked as in `write_note_payload`
  (`tezos/rollup-kernel/src/lib.rs:549-562`).
- `/refs/<hash>`: u32;
- `/meta/bytes`: u64.

**u128.** The standalone kernel uses u64 for pools. Aggregated pools,
claims and supply can exceed `u64` even though every circuit value is
`u64`, so these are widened to u128.

### 4.3 Initial state (activation migration in `migration.rs`)

- `tree/size = 0`;
- `tree/root = zero[48]`;
- the root ring holds `zero[48]` at the activation block;
- `auth_domain` (§10.3);
- `supply/0 = 0`;
- predeploy the vaults (§6.1).

### 4.4 `TzelJournal`

**Why.** Only NAC writes can be rolled back by a caller frame: deposits and
claim releases inside an EVM call or a Michelson operation that later
reverts. Blueprint operations (§3) never run inside another runtime's
frame. They run under one checkpoint (step 8) and the block safe copy.

**Design: write-through with an undo log.** This avoids a flush phase.

```text
TzelJournal { frames: Vec<Vec<(Key, Option<Vec<u8>>)>> }   // previous value, recorded on first write per frame
```

| Operation | Effect |
|---|---|
| `checkpoint()` | Push an empty frame. |
| `commit()` | Pop the top frame and merge it into the parent, keeping the parent's older pre-image per key. At the outermost level, drop it. |
| `revert(rk)` | Pop the top frame and restore each pre-image, in reverse order. |

The writes cover `/tzel/state`.

**Changes to `tezosx-journal/src/tezosx_journal.rs`:**

- add the field `pub tzel: TzelJournal` (`:263-280`) and initialize it in
  `new` (`:300-314`);
- `global_checkpoint` (`:365-369`) also calls `self.tzel.checkpoint()`;
- `global_commit` (`:386-393`) and `global_revert` (`:401-408`) also
  commit or revert TzEL;
- `GlobalCheckpointDepths` (`:18-21`) gains `tzel: usize`.

**Write discipline.** TzEL `serve` MUST write only through the journal's
handle. Writing directly to the keyspace while a frame is open is a bug.

### 4.5 State hash

- **Today.** `state_hash.rs:1-45` hashes `/evm/eth_accounts` and
  `/tez/tez_accounts` together with a `blueprint_hash` that commits EVM,
  delayed and Michelson transaction hashes.
- **Decided (2026-12-03):**
  - `tzel_state_root = keccak256(h_keyspace(/tzel/state) || blueprint_hash)`,
    stored at `/tzel/world_state/state_root` and exposed by
    `tzel_getStateRoot`;
  - add `tzel_ops_commitment = keccak256(concat(tx_hash of applied TzEL ops))`
    to `blueprint_hash` (`state_hash.rs:63-84`). This changes the formula
    for the EVM and Tez roots too, once, and keeps the invariant that two
    different blueprints never share a root on any runtime;
  - TzEL transaction hashes are **not** pushed into `valid_txs`, so they
    never appear in the EVM transactions root or EVM tooling.
- Staging is excluded by construction.

---

## 5. NAC interface served by `tzel`

### 5.1 Caller identity (gateway change, F3)

**Gateway rule.** When the target host is `tzel`, both gateways MUST skip
alias resolution and inject:

| Header | Value |
|---|---|
| `X-Tezos-Sender` | `<caller_runtime_host>:<caller address in its own runtime>`. EVM: `ethereum:0x` + 40 lowercase hex characters, from `inputs.caller`. Michelson: `tezos:` + b58check of `ctx.sender()`. |
| `X-Tezos-Source` | `<runtime_host>:<address>` of the `OriginalSource` (`tezosx-types/src/lib.rs:338-370`), taken verbatim: no `translate_original_source`. |
| `X-Tezos-Source-Runtime` | Unchanged: the decimal `RuntimeId` of the source. |
| Others | Unchanged (`runtime_gateway.rs:873-915`). |

**Code sites:**

- EVM: `runtime_gateway.rs:1296-1312` (POST: `resolve_aliases`) and
  `:1271-1294` (GET: `translate_original_source`, readonly alias);
- Michelson: `enshrined_contracts.rs:1355-1470`.

**Why this is trustworthy.** Users cannot forge `X-Tezos-*` headers: EVM
rejects them (`ERR_FORBIDDEN_TEZOS_HEADER`, `runtime_gateway.rs:968`), and
the Michelson gateway rejects all user headers
(`enshrined_contracts.rs:1119-1124`). So TzEL may trust `X-Tezos-Sender`.

**Gas.** No `ALIAS_LOOKUP_COST` is charged on this path.

**Effect on `RoutingDecision::Transitive`.** It stays **unreachable**: TzEL
never asks for or creates aliases, and no `Origin::Alias` record names
TzEL. The doc comment at `tezosx-types/src/lib.rs:365-369` still holds.

### 5.2 Routes

All routes require these headers. A missing or malformed header is
`HeaderError`, which gives 500 (`tezosx-types/src/lib.rs:179-181`).

- `X-Tezos-Sender`, `X-Tezos-Source`, `X-Tezos-Source-Runtime`;
- `X-Tezos-Amount`, `X-Tezos-Gas-Limit`;
- `X-Tezos-Timestamp`, `X-Tezos-Block-Number`;
- `X-Tezos-Cross-Runtime-Call-ID`, `X-Tezos-Cross-Runtime-Call-Depth`.

`Depth > MAX_CRAC_DEPTH` (32, `tezosx-types/src/lib.rs:79`) gives 400.

| Method, path | Caller | Body in | 200 body | Gas (EVM gas) |
|---|---|---|---|---|
| `POST /deposit/<pkh felt hex>` | any | empty | new pool balance, uint256 BE (32 B) | `TZEL_NAC_DEPOSIT_GAS` |
| `POST /vault/register` | ERC-20 vault or FA2 vault | §6.3 | the 32-byte `asset_id` | `TZEL_NAC_ASSET_REGISTER_GAS` |
| `POST /vault/deposit` | ERC-20 vault or FA2 vault | §6.3 | `r`, the base units to refund, uint256 BE | `TZEL_NAC_VAULT_DEPOSIT_GAS` (+ `TZEL_NAC_ASSET_REGISTER_GAS` on first use) |
| `POST /vault/claim` | ERC-20 vault or FA2 vault | §6.3 | `amt · 10^k`, the base units to pay, uint256 BE; 404 if no claim | `TZEL_NAC_CLAIM_GAS` |
| `GET /root` | any | — | felt (32 B LE) | `TZEL_NAC_READ_GAS` |
| `GET /root/<felt>` | any | — | uint256 BE: 1 valid, 0 not | read |
| `GET /nullifier/<felt>` | any | — | uint256 BE: 1 spent, 0 not | read |
| `GET /pool/<asset felt>/<pkh felt>` | any | — | uint256 BE | read |
| `GET /claim/<asset felt>/<recipient_id felt>` | any | — | uint256 BE | read |
| `GET /tree_size` | any | — | uint256 BE | read |
| `GET /asset/<asset felt>` | any | — | `asset_ref` (`token_ref ";k=" k`) UTF-8; 404 if unknown | read |
| `GET /supply/<asset felt>` | any | — | uint256 BE, units | read |
| `GET /claims_total/<asset felt>` | any | — | uint256 BE, units | read |

**Body encoding.** Integers are 32-byte big-endian words, so EVM callers
can `abi.decode(..., (uint256))` and Michelson callers can use `NAT`.

**Mapping to tezosx.md §4.** `/deposit/<pkh>/<asset>` and `/claim/...`
became `/vault/deposit` and `/vault/claim` with binary bodies (F7), and
`/vault/register` was added. The bodies and answers are those of §6.3.

### 5.3 Route semantics

**`POST /deposit/<pkh>`** (tez):

- **Path.** `pkh` must be exactly 64 lowercase hex characters (32 bytes,
  any value: a `pubkey_hash` is a full Keccak-256 digest). Otherwise 400.
- **Amount.** `X-Tezos-Amount` is a TEZ decimal. It must be > 0 and a whole
  number of mutez, else 400: an EVM caller's amount with a sub-mutez
  remainder is refused rather than truncated and its remainder burned.
- **Effect.** `pool[(TEZ, pkh)] += amount`; `supply[TEZ] += amount`. This
  route credits tez only; token deposits go through the vaults
  (`/vault/deposit`).
- **Accounting (revised during implementation, 2026-12-03).** TzEL is a
  ledger of its own, like each Tezos X runtime: value crossing between
  runtimes is burned on the caller's side and minted on the callee's
  (the EVM runtime credits an inbound amount directly, `revm/src/lib.rs`
  `TransactionOrigin::CrossRuntime { credit }`; `tezosx-token` only covers
  moves inside the EVM ledger). So a deposit adds to `pool` and
  `supply[TEZ]`, an unshield mints in the recipient's runtime, and a burned
  fee just leaves `supply`. The earlier decision (an `EvmHolder::TzelPool`
  holder) assumed a single cross-runtime ledger that does not exist.

**`/vault/*`, common rules** (normative detail in §6.3):

- **Caller.** `X-Tezos-Sender` must equal `"ethereum:" + lower(TZEL_ERC20_VAULT)`
  or `"tezos:" + TZEL_FA2_VAULT`. Otherwise **403**.
- **Amount header.** `X-Tezos-Amount` must be 0. Otherwise 400.
- **Bodies.** From the ERC-20 vault, the exact-length ABI encoding of the
  route's arguments; from the FA2 vault, the strict `PACK` of nested pairs.
  Both name the token, the exponent `k` (`k <= 57`) and the route's
  arguments; an FA2 token is a KT1 without entrypoint and a `token_id <
  2^256`. Anything else is 400.
- **Asset.** TzEL builds `token_ref` from the body **and the calling
  vault** (`ethereum:` references from the ERC-20 vault only, `tezos:` from
  the FA2 vault only), then `asset_ref = token_ref ";k=" k` and `asset_id =
  H("tzel:asset:" ‖ asset_ref)` (§6.2).

**`POST /vault/register`:** body `(token, k)`. Registers `/asset/<asset_id>`
if absent (idempotent; a different record at the id, `asset_id = 0` and the
reserved all-`0xff` id are refused) and answers the 32-byte `asset_id`.

**`POST /vault/deposit`:** body `(token, k, amount, pkh)`, `amount` being
what the vault actually received, in base units.

- **Checks:** `amount < 2^256`; `pkh` is 32 bytes.
- **Effect:**
  - register the asset if absent;
  - split `amount = v · 10^k + r` with `r < 10^k`, and require
    `1 <= v <= 2^64 - 1`, else 400;
  - `pool[(asset_id, pkh)] += v`; `supply[asset_id] += v`.
- **Answer.** `r`, the base units the vault refunds to the depositor in the
  same operation: dust below one unit never enters the zone.

**`POST /vault/claim`:** body `(token, k, recipient)`. From the ERC-20
vault the recipient string is `"ethereum:" + lower(recipient)`, from the FA2
vault `"tezos:" + b58(recipient)` (an address without entrypoint).

- **Effect.** `recipient_id = H(recipient_string)`. If
  `claim[(asset_id, recipient_id)]` is 0 or absent, return 404. Otherwise
  set the claim to 0, `claims_total[asset_id] -= amt`, and answer
  `amt · 10^k`, the base units to pay.
- **Atomicity.** The vault transfers exactly that in the **same**
  operation. If that transfer fails, the caller's frame reverts and
  `TzelJournal` restores the claim (§4.4).

### 5.4 Status codes and gas

These follow the gateway classification (`runtime_gateway.rs:273-345`) and
the Michelson `build_response` (`tezosx-tezos-runtime/src/lib.rs:114-166`).

| Status | When | Caller sees |
|---|---|---|
| 200 | success; `X-Tezos-Gas-Consumed` set | return data |
| 400 | malformed path, body, header value or depth | catchable revert |
| 403 | non-vault caller on `/vault/*` | catchable revert |
| 404 | unknown route, unknown asset, no claim | catchable revert |
| 405 | wrong method | catchable revert |
| 429 | `X-Tezos-Gas-Limit` < route cost; body `OOG` | catchable revert, gas drained |
| 500 | storage error, missing `X-Tezos-*` header | block abort (`runtime_gateway.rs:336-343`) |

- **Unit.** TzEL gas is denominated in **EVM gas** (§8). On the wire it is
  milligas through `Gas::new(x, RuntimeId::Tzel).to_string()` (F10).
- **Charging.** The route cost is charged before any write. 4xx responses
  report the gas actually consumed. A failure before metering reports the
  operation limit, as the Michelson runtime does
  (`tezosx-tezos-runtime/src/lib.rs:1386-1393`).

### 5.5 Reentrancy

- TzEL `serve` makes **no outgoing calls** in v1. Blueprint operations make
  no NAC: payouts are direct ledger writes (§7.3).
- So no call can re-enter TzEL from TzEL. `ERR_SAME_RUNTIME_NAC` handling
  (`tezosx-types/src/lib.rs:103`) needs no TzEL case beyond refusing
  `host == "tzel"` when the caller is TzEL, which is unreachable.
- Vaults call tokens before or after their TzEL call (§6). Vault
  reentrancy is the vault's concern: a `nonReentrant` lock.

---

## 6. Vaults

Implemented in the Tezos X repository: the ERC-20 vault and the FA2 vault,
TzEL's `/vault/*` routes, per-asset supply checks, claims, and end-to-end
tests of both vaults (register, deposit, shield, private transfer, unshield
to a claim, claim payout, and the hostile-token cases of §6.6). Only FA2
tokens are supported on the Michelson side (no FA1.2), and only ERC-20
tokens on the EVM side. Registration is permissionless.

This section is normative for the vault routes; §4.2 and §5.2–5.3 summarize
it.

### 6.1 Placement

Both vaults are ordinary, **non-upgradeable** contracts, installed by the
kernel the first time TzEL is active (the marker `/tzel/state/config/vaults`
makes it once only). They are not enshrined: their code is visible and
auditable, and neither holds tez (they refuse any amount).

| Vault | Address |
|---|---|
| ERC-20 | `TZEL_ERC20_VAULT = 0xff00000000000000000000000000000000000020`, in the system range, so it is already refused as a tez recipient (§7.2). Runtime bytecode written directly, empty storage (the lock at slot 0 starts unlocked). |
| FA2 | `TZEL_FA2_VAULT = KT1TFoKCSiXprwLDx6cSsvtZmzuADgbkpkUP`, the KT1 of `BLAKE2b-160("tzel:fa2-vault:v1")` (`ccd3f24c3c3831d80662a2d4d06decac23bb7fba`). No origination produces this hash. Code and storage `Pair <gateway KT1> None` written directly. |

TzEL holds both addresses as constants and serves `/vault/*` only to them:
the `X-Tezos-Sender` the gateway sets must be one of the two vaults,
otherwise the answer is **403** (a catchable failure for the caller), and
any `X-Tezos-Amount` other than 0 is refused.

### 6.2 Assets: token reference, exponent, `asset_id`

```text
token_ref   = fa2_ref / erc20_ref
fa2_ref     = "tezos:" KT1 "#" dec_nat        ; KT1 = canonical b58check, dec_nat < 2^256, no leading zeros
erc20_ref   = "ethereum:0x" 40LOWERHEX        ; lowercase only
asset_ref   = token_ref ";k=" dec(k)          ; 0 <= k <= K_MAX = 57
asset_id    = H("tzel:asset:" || UTF8(asset_ref))   ; core::derive_asset_id
ASSET_TEZ   = 0
```

- **Units.** Notes, pools, supply and claims of an asset count **units** of
  `10^k` base units of the token. A note value is at most `2^64 - 1` units,
  so `k` lets an 18-decimal token carry useful amounts. The bound `K_MAX =
  57` keeps `(2^64 - 1) · 10^k < 2^256`: a payout in base units never
  overflows a `uint256` or a `nat` as a word.
- **The exponent is part of the asset.** `(token, k)` and `(token, k')` are
  different assets with different ids, pools and notes; nothing converts
  between them. Wallets choose one `k` per token by convention.
- **Who builds the reference.** TzEL builds `token_ref` from the decoded
  vault body **and the calling vault**: the ERC-20 vault's bodies name an
  EVM address and give `ethereum:` references only; the FA2 vault's bodies
  name a KT1 and give `tezos:` references only. A vault therefore cannot
  credit or release an asset of the other runtime (§6.6).
- **Home runtime.** `Tezos` for `fa2_ref`, `Ethereum` for `erc20_ref`.
- **Registry.** `/tzel/state/asset/<asset_id>` holds RLP
  `[home:u8 (0 tezos, 1 ethereum), token_ref:bytes, k:u8]`, written by the
  first `register` or `deposit` of the asset and never deleted.
  Registration is permissionless and idempotent. A different record already
  at the id (a hash collision) is refused, and so is `asset_id = 0` or the
  reserved all-`0xff` id.
- **No migration.** The earlier FA2 rule, `H("tzel:asset:" ‖ ticketer_kt1)`,
  is retired.

### 6.3 Routes

All three are `POST`, `X-Tezos-Amount: 0`, sender a vault (§6.1). Integers
in answers are 32-byte big-endian words (`abi.decode(..., (uint256))` on
the EVM side, `NAT` on the Michelson side).

| Route | Body from the ERC-20 vault (ABI, exact length) | Body from the FA2 vault (`PACK`, strict) | 200 answer |
|---|---|---|---|
| `/vault/register` | `(address token, uint8 k)` | `Pair token (Pair token_id k)` | the 32-byte `asset_id` |
| `/vault/deposit` | `(address token, uint8 k, uint256 amount, bytes32 pkh)` | `Pair token (Pair token_id (Pair k (Pair amount pkh)))` | `r`, the base units to refund |
| `/vault/claim` | `(address token, uint8 k, address recipient)` | `Pair token (Pair token_id (Pair k recipient))` | `amt · 10^k`, the base units to pay; 404 if no claim |

The packed decoder accepts only the nested-pair form above, canonical
naturals below `2^256`, a KT1 token without entrypoint, an address
recipient without entrypoint and a 32-byte `pkh`; anything else is 400.

- **`deposit`.** `amount` is what the vault actually received, in base
  units. TzEL registers the asset if needed, splits `amount = v · 10^k + r`
  with `r < 10^k`, requires `1 <= v <= 2^64 - 1`, credits pool
  `(asset_id, pkh)` and `supply[asset_id]` with `v` units, and answers `r`.
  The vault refunds `r` to the depositor in the same operation, so dust
  below one unit never enters the zone.
- **`claim`.** TzEL looks up `claim[(asset_id, H(recipient))]`, deletes it,
  subtracts it from `claims_total[asset_id]`, and answers it in base units.
  The vault transfers exactly that to the recipient. Anyone may push a claim
  to its recipient. The vaults' `claimTo` / `%claim_to` (§6.4, §6.5) use
  the same route with the **caller** as the recipient, and pay another
  address.
- **Reads.** `GET /asset/<id>` (the `asset_ref`, 404 if unknown),
  `GET /claim/<id>/<recipient_id>`, `GET /supply/<id>` and
  `GET /claims_total/<id>` serve the auditor and the wallets.

### 6.4 ERC-20 vault (Solidity)

```solidity
function register(address token, uint8 k) external returns (bytes32 assetId);
function deposit(address token, uint8 k, uint256 amount, bytes32 pubkeyHash) external; // nonReentrant
function claim(address token, uint8 k, address recipient) external returns (uint256);  // nonReentrant
function claimTo(address token, uint8 k, address to) external returns (uint256);        // nonReentrant
```

**`deposit`:** lock; `b0 = balanceOf(this)`; `transferFrom(msg.sender, this,
amount)` accepting a `true` return or **no return data** and refusing
`false` or a revert; `got = balanceOf(this) - b0 > 0` (the balance delta,
not the nominal amount); `r = gateway.call(/vault/deposit, (token, k, got,
pkh))`; if `r > 0`, `transfer(msg.sender, r)` with the same return rule and
a balance check that the vault kept at least `got - r`; unlock; emit
`Deposited(token, k, pkh, got - r, r)`.

**`claim`:** lock; `amt = gateway.call(/vault/claim, (token, k,
recipient))`; `transfer(recipient, amt)` with the same return rule; unlock;
emit `Claimed`. A failing transfer reverts the frame, and with it the
release in TzEL.

**`claimTo`** (selector `0x8549b7f0`): for a recipient the token refuses to
pay (a blocklist, a contract it cannot send to), whose claim `claim` could
never release. Only the recipient can redirect its claim: the vault asks
TzEL for the claim of `msg.sender`, `amt = gateway.call(/vault/claim,
(token, k, msg.sender))`, then `transfer(to, amt)` (`to` must not be the
vault itself); emit `ClaimedTo(token, k, msg.sender, to, amt)`.

**Atomicity.** TzEL's journal is checkpointed per EVM frame: a revert after
the gateway call rolls TzEL's credit or release back with the frame.

**Lock.** A persistent storage slot, not a transient one, so that the lock
is also seen by a frame entered back through another runtime within the
same operation. A token re-entering `deposit` or `claim` during its own
transfer hits the lock.

### 6.5 FA2 vault (Michelson)

| Entrypoint | Parameter | Behaviour |
|---|---|---|
| `%register` | `pair address (pair nat nat)` | `k <= 57`; gateway `%call` to `/vault/register` with `PACK(param)`, no callback. |
| `%deposit` | `pair address (pair nat (pair nat (pair nat bytes)))` (token, token_id, k, amount, pkh) | Nothing pending, `amount > 0`, `k <= 57`, `SIZE pkh = 32`. Stores the pending deposit and runs the state machine below. |
| `%claim` | `pair address (pair nat (pair nat address))` (token, token_id, k, recipient) | Nothing pending, `k <= 57`. Stores the pending claim; gateway `%call` to `/vault/claim`, callback `%_claim_cb`. |
| `%claim_to` | `pair address (pair nat (pair nat address))` (token, token_id, k, to) | As `%claim`, for the claim of `SENDER`, paid to `to`: for a recipient the token refuses to pay. Only the recipient can redirect its claim. |
| `%_on_balance` | FA2 `balance_of` answer | `SENDER` = the pending token, exactly one entry for `(SELF_ADDRESS, token_id)`. |
| `%_deposit_cb` | `bytes` | `SENDER` = gateway, 32-byte body, `r < got`. |
| `%_claim_cb` | `bytes` | `SENDER` = gateway, claim pending, 32-byte body, `amt > 0`. Clears the pending state, then `token%transfer` from the vault to the recipient. |
| `%_finish` | `unit` | `SENDER = SELF_ADDRESS`; fails if anything is still pending. |

Every entrypoint refuses a non-zero amount.

**Storage limit for callers.** TzEL charges the keys a vault call creates
in its state (an asset's record, a pool, a claim) to the gateway's caller as
delegated storage, which `octez-client`'s simulation does not see: its
storage estimate is too low and the operation fails. A caller of
`%register`, `%deposit`, `%claim` or `%claim_to` sets the storage limit by
hand, `--storage-limit 2000` (2,000 bytes cover any one vault call; only
what is used is burned), or `"storage-limit": "2000"` on the vault's
transfer in `multiple transfers`. The reference wallet prints its commands
so.

**Deposit state machine.** The FA2 vault credits the **balance delta**, like
the ERC-20 vault, through `balance_of` callbacks:

1. stage 0: `balance_of(vault)` → `b0`; emit `token%transfer(depositor →
   vault, amount)` then `balance_of(vault)`;
2. stage 1: `got = balance - b0 > 0`; gateway `%call` to `/vault/deposit`
   with `amount := got`, callback `%_deposit_cb`;
3. stage 2: `r < got`; if `r = 0` done, else emit `token%transfer(vault →
   depositor, r)` then `balance_of(vault)`;
4. stage 3: require `balance >= b0 + got - r`; done.

`%deposit` and `%claim` emit `%_finish` **last**. Internal operations run
depth-first (`execute_internal_operations` runs the batch an operation
emits before that operation's siblings), so `%_finish` runs after the whole
subtree of the public call and fails the operation if the state machine
did not complete (a token that never calls back cannot leave the vault
locked).

**Atomicity (verified).** The gateway callback is an internal operation of
the same manager operation. A non-2xx answer from TzEL fails the gateway
transfer; any failure in the subtree (token transfer, check, `%_finish`)
backtracks the whole manager operation, and the operation scope's safe copy
covers `/tzel/state`, so TzEL's credit or release is rolled back with it.
A failing claim transfer leaves the claim in place.

**Unsupported tokens.** FA2 tokens that call a receiver hook on the vault
fail (the vault has no `%default`); this fails safe.

### 6.6 Hostile tokens

| Case | Both vaults |
|---|---|
| Fee-on-transfer (receiver side) | Credits the balance delta. A refund larger than what the token lets through fails the deposit. In practice such a token deposits reliably only when the delta it delivers is a multiple of `10^k` (so `r = 0` and there is no refund transfer), or under `k = 0`. |
| Fee-on-transfer (sender side, vault pays more than it sends) | The post-refund balance check fails the deposit. |
| Reverting / `false`-returning transfer | The deposit fails; a claim fails and stays in place. |
| No return data (USDT-style ERC-20) | Accepted. |
| Lying `balanceOf` / `balance_of` | Can only inflate or deflate **its own** asset. A constant balance gives `got = 0`, refused. |
| Reentrant token | The re-entered `deposit` or `claim` hits the lock (ERC-20: the inner call fails, the outer credits once; FA2: the whole operation fails). |
| Rebase / blacklist / pause | Surplus stays in the vault unbacked; deficits make that asset's claims fail or come short. Other assets are unaffected. |

TzEL never runs token code. A token can at worst break its own asset.

### 6.6.1 Audit notes

- **Fee-on-transfer tokens.** A deposit's refund `r` is a second token
  transfer, out of the vault, and the vault then checks it kept at least
  `got - r`. A token that takes its fee on that transfer can fail the check
  or the refund; the deposit then fails as a whole and nothing is credited.
  Depositing such a token works when the received delta is a multiple of
  `10^k` (`r = 0`), or with `k = 0`. Wallets should say so.
- **The vaults are frozen.** Both are non-upgradeable (§6.1), installed once
  by the kernel. A fix to either needs a kernel migration that installs a
  new vault and moves its holdings and outstanding claims; there is no
  admin path.
- **FA2 callbacks.** The FA2 vault's callbacks (`%_on_balance`,
  `%_deposit_cb`, `%_claim_cb`) check their `SENDER` and that a deposit or
  claim is pending (§6.5). A zone change in progress hardens them further
  with a nonce per pending operation, which each callback must match, so
  that a callback can only complete the operation that requested it.

### 6.7 Trust boundary and invariants

- **Vault power.** A vault can credit any amount of any asset **of its own
  runtime** (`ethereum:` for the ERC-20 vault, `tezos:` for the FA2 vault)
  to any pool; it cannot name the other runtime's assets, because TzEL
  builds the reference from the caller (§6.2). A vault bug could mint
  unbacked notes of its runtime's tokens and drain other holders' claims of
  them.
- **What vaults cannot touch.** Tez: the only tez credit path is
  `/deposit/<pkh>` backed by `X-Tezos-Amount`, and vault routes refuse any
  amount. Nullifiers and the tree.
- **No token exit mints tez.** A token unshield never pays tez: it leaves a
  claim, and the kernel aborts the block rather than pay out a non-tez
  payout (§7.4).
- **Custody.** Only the vaults hold shielded tokens, and they release them
  only on `/vault/claim`, i.e. against claims that verified unshields left.
- **Auditable invariant.** For every token asset `A = (token, k)`:
  `vault.balanceOf(token) >= 10^k · (supply[A] + claims_total[A])`, summed
  over the `k` of a token. The node SHOULD monitor it.

---

## 7. Unshield recipients

### 7.1 Grammar

```text
recipient   = tez_rcpt / evm_rcpt
tez_rcpt    = "tezos:" b58                       ; b58 ∈ tz1 / tz2 / tz3 / tz4 / KT1, canonical b58check,
                                                 ; accepted by Contract::from_b58check
evm_rcpt    = "ethereum:0x" 40LOWERHEX           ; lowercase only; EIP-55 mixed case is REJECTED
recipient_id = H(UTF8(recipient))                ; core::hash (BLAKE2s-256, 251-bit truncated), unpersonalized
```

- **No trim.** Unlike the L1 rule (`core/src/lib.rs:636-644`),
  whitespace is not trimmed: any byte outside the grammar is rejected.
  Wallets MUST canonicalize before hashing.
- **Domain separation.** The `tezos:` / `ethereum:` prefixes keep these
  strings apart from the retired L1 encoding (spec.md "L1 Withdrawal
  Recipient Encoding"), which had no prefix. That satisfies spec.md's
  "MUST version explicitly". Recipient encoding version 2 is defined by
  this grammar.

### 7.2 Validation (step 1 and step 4)

- The grammar is checked in step 1. The kernel computes `recipient_id`
  when it rebuilds `outs`.
- **Rejected targets:**
  - EVM precompiles and system addresses: `0x00…01-0x00…ff`, `0xff00…`
    system range, the gateway precompile
    (`RUNTIME_GATEWAY_PRECOMPILE_ADDRESS`,
    `revm/src/precompiles/constants.rs:144`), the vaults;
  - enshrined KT1s (`enshrined_contracts::from_kt1`, `:165-176`);
  - a `KT1` with no contract.
- **As implemented** (`kernel/src/tzel.rs` `recipient_refused`,
  `token_recipient_refused` and `payout_refusal`), the kernel is stricter
  than the grammar:
  - **tez payouts** go to `tz1`, `tz2` or `tz3` accounts or to EVM
    accounts only. Every `tz4` (BLS-signed operations are not accepted yet,
    so the owner could not spend the credit) and every `KT1` (crediting a
    contract without running it is not supported) is refused, as are the
    cross-runtime source address, EVM precompiles and system addresses
    (the vaults among them), EVM aliases of Michelson accounts, and a
    payout that would overflow the recipient's balance;
  - **token unshields** pay nothing out: they leave a claim (§7.4), whose
    recipient must be in the token's home runtime and is not a vault, a
    precompile or system address, the cross-runtime source or an enshrined
    contract.

  These refusals come before the batch's root is checked, so no value is lost,
  but the client has proved for nothing and spent a one-time key: a wallet
  should pre-check them.

### 7.3 Tez payout: credit only, no code

1. **Alias recipients are rejected (decided, 2026-12-03).** Look the
   recipient up with `registry.read_origin(runtime, addr)`
   (`tezosx-interfaces/src/lib.rs` `Registry::read_origin`). If it is
   `Classification::Alias(_)`, the operation is `Invalid`.
   - **Why.** An alias forwarder only forwards when its code runs, and this
     payout runs no code, so crediting it would strand the tez. Rejecting
     keeps TzEL out of alias internals; the user unshields to the native
     account instead.
   - **Cost of a mistake.** An `Invalid` operation is dropped with no state
     change: nullifiers stay unspent and no fee is burned, so the user only
     re-proves. Wallets and sequencer prevalidation (§9.3) run the same
     check first.
   - **Race.** An address that is not yet an alias when the proof is made
     but becomes one before inclusion makes the operation invalid, with the
     same harmless outcome.
   - Lookup gas is part of `TZEL_GAS_PAYOUT`.
2. **Michelson** (`tezos:`): mint in the Michelson ledger, as an inbound
   NAC transfer does, to an implicit `tz1`, `tz2` or `tz3` account:
   `allocate`, then `add_balance(account, tez_accounts, v_pub)`
   (`tezos_execution/src/account_storage.rs:128-139`), as `tezlink_deposit`
   does (`bridge.rs:634-656`). `tz4` and originated (`KT1`) recipients are
   refused (§7.2): a contract would have to be credited without running
   its script, which the zone does not do.
3. **EVM** (`ethereum:`):
   `Token::transfer_wei(ledger, Giver::Mint(Source::TzelUnshield),
   Receiver::Holder(EvmHolder::Account(addr)), Wei(v_pub × 10^12))`
   (`tezosx-token/src/token.rs:108-160`). The ledger is the block scope's
   `EvmLedger` (`revm/src/storage/block_scope.rs:181`). No call frame, no
   code, no `receive()`.
4. **Supply.** `supply[TEZ] -= v_pub`.

### 7.4 Token payout: claims

- **Registered asset.** `asset_pub` must be registered (§6.2); otherwise
  the operation is `Invalid`. The reserved ids (§6.2) are `Invalid` too.
- **Home-runtime rule (decided, 2026-12-03).** `home_runtime(asset_pub)`
  MUST equal the recipient's runtime: an FA2 claim needs a `tezos:`
  recipient, an ERC-20 claim an `ethereum:` one. Otherwise the operation is
  `Invalid`.
  - **Why.** The vault would otherwise have to deliver tokens to an alias.
    Users who want the token in the other runtime move it afterwards with
    the ordinary cross-runtime tools.
- **Recipients refused.** The vaults themselves, the null address, the
  gateway, enshrined KT1s, and the EVM addresses §7.2 refuses for tez.
- **Alias recipients.** For token claims the recipient is **not**
  redirected: the claim is keyed by the literal recipient string. The
  token ledger lives in that runtime, so an alias address may legitimately
  hold tokens there.
- **Supply.** `supply[asset_pub] >= v_pub` and `supply[TEZ] >= fee` are
  checked per asset before any write.
- **Effect.** `supply[asset_pub] -= v_pub`;
  `claim[(asset_pub, recipient_id)] += v_pub`;
  `claims_total[asset_pub] += v_pub`. A claim is capped at `2^64 - 1`
  units per `(asset, recipient)`: an unshield that would exceed it is
  `Invalid`, so a release always fits the vault's arithmetic.
- **No tez.** Nothing is credited to the recipient in any ledger; the
  receipt reports the claim `[recipient, amount, asset_id]`. A payout of a
  non-tez asset reaching the tez payout path aborts the block.
- **Redemption.** Anyone may push a claim to its recipient through the
  vault's `claim` (§6.3–6.5), which pays `amt · 10^k` base units. That
  avoids stranding claims of contracts that cannot call the vault.
- **Wallets.** A wallet must derive `asset_id` from `asset_ref` (with `k`),
  allow non-tez unshields, and offer vault `register`/`deposit`/`claim`
  calls. `tzel-wallet` does (`apps/README.md`, "Tokens"); the end-to-end
  tests of the Tezos X repository drive the zone through fixtures.

---

## 8. RuntimeId integration checklist

Paths are relative to `etherlink/kernel_latest/`. There are 636
`RuntimeId::` occurrences outside tests (grep); the exhaustive matches are
listed below.

| File:line | Change |
|---|---|
| `tezosx-types/src/lib.rs:220-226` | `#[encoding(tag = 2)] Tzel = 2` |
| `tezosx-types/src/lib.rs:240-245` | `canonicalize_native_address`: `Tzel => addr.to_string()` (no native addresses) |
| `tezosx-types/src/lib.rs:388-408` | `From<RuntimeId> for u8`, `TryFrom<u8>`: add 2 |
| `tezosx-types/src/lib.rs:413-419`, `:424-429` | `from_host("tzel")`, `as_host` |
| `tezosx-types/src/gas.rs:25-45` | Replace `_ => gas` with a unit map: `unit(Tezos) = Milligas`, `unit(Ethereum) = unit(Tzel) = EvmGas`, then convert between units. Tests at `:285-380`. Optionally a `TzelGas` native unit (`:196-197`). |
| `tezosx-types/src/lib.rs:28-30` (`pricing`) | None, if TzEL uses EVM gas |
| `tezosx-interfaces/src/lib.rs` | No trait change. Add `TzelRuntime: RuntimeInterface` in the new crate `tezosx-tzel-runtime`. Alias methods: `create_alias` → `Err(Custom("unsupported"))`; `alias_exists` → `Ok(false)`; `compute_alias` / `address_from_string` / `public_key_from_string` → `Err`; `read_origin` → `Ok((Unknown, ZERO))`; `check_is_native_address` → `Err(NotProvablyNative)`. |
| `kernel/src/registry_impl.rs:1-19` | Add the `tzel: TzelRuntime` field |
| `kernel/src/registry_impl.rs:60-189` | Every match gets a `Tzel` arm: `ensure_alias` → Err; `alias_exists` → false; `compute_alias` → Err; `read_origin` → Unknown; `check_is_native_address` → Err |
| `kernel/src/registry_impl.rs:204-218` | `serve`: route `host == "tzel"` |
| `revm/src/precompiles/runtime_gateway.rs:1240-1320` | TzEL short-circuit for sender and source (§5.1), GET and POST. `reject_same_runtime_target` (`:434-446`) unchanged. |
| `tezos_execution/src/enshrined_contracts.rs:1286-1306`, `:1355-1475`, `:1502-1530` | Same short-circuit (POST, and the read-only resolver used by GET) |
| `revm/src/journal.rs:946-1000` | The alias-derivation match gets a `Tzel` arm that returns an error |
| `revm/src/lib.rs:1400-1570` | Test-registry matches (testing feature): add arms |
| `kernel/src/evm_node_entrypoint.rs:1117-1120` | `compute_alias` "other runtime" match: `Tzel` → error result |
| `kernel/src/parsing.rs:513-540` | `delayed_chunked_transaction::Transaction::Tzel(TzelTx)` arm |
| `kernel/src/parsing.rs:686-698` | Map it to `TransactionContent::TzelDelayed` |
| `kernel/src/inbox.rs:228-238` | Stage-one DAL import for `TzelDelayed` (§2.3) |
| `kernel/src/transaction.rs:27-39` (+ Decodable) | `TzelDelayed(TzelTx)`, tag 6; `is_delayed` true |
| `kernel/src/delayed_inbox.rs:111-200`, `:229-290` | `DelayedTransaction::Tzel`, RLP tag, save arm |
| `kernel/src/fees.rs:103-118` | `da_fee`: `TzelDelayed => ZERO` |
| `kernel/src/chains.rs:318-321` | `TezosXTransaction::Tzel(Box<TzelTransaction>)` (hash + `TzelTx`) |
| `kernel/src/chains.rs:323-362` | RLP decode and encode arms (tag 2) |
| `kernel/src/chains.rs:365-384` | `is_delayed`, `tx_hash`, `data_size` |
| `kernel/src/chains.rs:388-391`, `:422-456` | `TezosXBlockConstants.tzel_runtime_block_constants: TzelBlockConstants { base_fee_per_gas, da_fee_per_byte_mutez, block_number, timestamp }` |
| `kernel/src/chains.rs:475-517` | Tag `2` parses `TzelTx`, gated by `is_tzel_runtime_enabled(level)` |
| `kernel/src/chains.rs:534-557` | `can_fit_in_reboot`: `Tzel =>` the batch's priced gas (§9.1) |
| `kernel/src/chains.rs:559-645` | `apply_transaction` arms: `Tzel(tx)` and `Ethereum(TransactionContent::TzelDelayed)`; `CracId::new(2, index)` (`tezosx-journal/src/tezosx_journal.rs:33-46`; update the doc comment "0 = Tezos, 1 = Ethereum") |
| `kernel/src/block.rs:226-268` | Stage payloads; new `BlueprintValidity` variant (`blueprint_storage.rs`) |
| `kernel/src/block_in_progress.rs:48-200`, `:397`, `:502-600` | `tzel_receipts`, `tzel_staged` (RLP, which changes the BIP encoding); register the gas; store `/tzel/world_state/current_receipts`; `tzel_state_root` |
| `kernel/src/state_hash.rs:63-84` | `blueprint_hash` gains `tzel_ops_commitment`; new `tzel_state_root` (§4.5) |
| `kernel/src/evm_node_entrypoint.rs` | New `populate_tzel_payload` (pattern at `:83-104`) |
| `kernel/src/migration.rs` | Activation: initialize `/tzel/state` and predeploy the vaults |
| `runtime/src/runtime_keyspaces.rs:76-120`, `:813-860`, `:869-960` | `/tzel/state`, `/tzel/world_state` names and fields; `/tzel/staging` loader |
| `tezosx-journal/src/tezosx_journal.rs:18-21`, `:263-314`, `:365-408` | `TzelJournal` (§4.4) |
| `tezosx-token/src/token.rs:24-44` | `Source::TzelUnshield` for EVM payouts. |
| `kernel/src/apply.rs:1137-1140` | `RuntimeExecutionInfo::Tzel(TzelExecutionInfo)` |
| New crate `tezosx-tzel-runtime/` | Depends on `tzel-core` (hash, felts, frontier) and `tzel-verifier`. Workspace `Cargo.toml`. wasm32 build: the guest is kept out of verifier builds since `8330012` (this repo), so tezosx.md §6 risk 5 is resolved; re-verify in the kernel workspace. |

**Routing.** `RoutingDecision::Transitive` stays unreachable (§5.1).

**Kernel tick model.** The kernel charges each batch's root verification
its worst-case cost against the run budget (§9.1). The block loop reboots
before any TzEL operation that would not fit the remaining run budget. A
root takes over two thirds of a run, so two roots never share one.

### 8.0 Native verifier substitution (node optimisation, no protocol change)

The verifier stays ordinary WASM in the kernel and is the reference for
disputes (tezosx.md §6.1). Tick accounting and the fee do not depend on
this section: the kernel charges the WASM cost whatever a node runs. The
kernel verifies aggregate roots only (§1.9), about 1.25e10 PVM ticks for an
honest root (§9.1). As an optimisation, the fast execution paths may replace
the verifier with native code:

| Where | Change |
|---|---|
| Kernel (`tezosx-tzel-runtime`) | Put root verification behind one exported, non-inlined WASM function, `tzel_verify_root(input_ptr, input_len, out_ptr) -> i32` (the root and the members' rebuilt statements in, the verdict out), with a fixed memory contract: it reads only its input range and writes only its output range, and does no host calls. |
| `src/lib_scoru_wasm/fast` (rollup node) and `etherlink/lib_wasm_runtime` (EVM node) | When the kernel module is compiled, look up `tzel_verify` and check a hash of its code against a list of known verifier builds. On a match, call the native leanVM verifier (Rust, linked into the node) instead, reproducing the same memory writes and return value. On no match, run the WASM as usual (slower but correct). |
| Tests | Native and WASM agree on return value and output bytes, for valid roots, each kind of malformed root, and fuzzed inputs. Disagreement is a node bug that costs the operator its dispute bond, so it must be caught here. |
| Debugger / replay | `octez-smart-rollup-wasm-debugger` keeps running the WASM: the reference behaviour. |

Open: whether the code hash is taken over the WASM function body or the
whole module (a kernel upgrade that does not touch the verifier should keep
the fast path), and how the known-build list is shipped with the nodes.
Not implemented yet: nodes currently run the WASM verifier.

A STARK-verification host function in the PVM may come later. It is a
protocol change: the reference interpreter and its proof of a step must
support it, with a fixed tick cost. The kernel would then switch to it by
upgrade, and the gas price of verification (§9.1) would drop to match.

### 8.1 EVM node (`etherlink/bin_node/lib_dev/`)

| File | Change |
|---|---|
| `sequencer_blueprint.ml:114-121` | `tzel_runtime_id = "\002"`; `Tzel raw -> "\002" ^ raw` |
| `blueprint_decoder.ml:60-75` | Accept tag `\002`, giving `Broadcast.Tzel` |
| `broadcast.ml:15-35` | `common_transaction` gains `Tzel of string` |
| `tx_queue*.ml` | The queue is keyed by `(address, nonce)` (`tx_queue_types.mli:36-80`). Add a separate `Tzel_pool`, keyed by each nullifier and by `(shield, cm_new)`, at most one pending operation per key (§9.3). |
| `tezosx.ml:8-35` | `known_runtimes` adds `("tzel", Tzel)`; feature flag path |
| `durable_storage_path.ml` | `/tzel/state/*`, `/tzel/world_state/*`, `/tzel/staging/*` |
| `rpc_encodings.ml`, `services.ml`, `tezosx_rpc.ml` | `tzel_*` methods (below) |
| `evm_context.ml` / block application | Call `populate_tzel_payload` before applying blueprints that reference payloads; fetch payloads (§2.2) |
| New prevalidator | Native verifier via the Rust FFI of `wasm_runtime` **(inferred feasible)**, or a kernel entrypoint `tzel_prevalidate` (Q9); it verifies batch roots |

### 8.2 `tzel_*` JSON-RPC

**Status.** Only `tzel_sendRawOperation` and `tzel_getPayload` (a payload by
its 64-hex hash) are implemented. The other methods below are the planned
surface; until they exist a client must derive `auth_domain` itself
(§10.3), price the fee from the kernel constants (for the batch it expects
to join, before proving, since the fee is a public output of the proof;
§9.2), and follow blueprints and `tzel_getPayload` to sync.

Encodings: felts are 64-hex strings (spec.md "Reference JSON Mapping");
amounts are decimal strings; `block` is the usual block parameter.

| Method | Params | Result |
|---|---|---|
| `tzel_getConfig` | — | `{auth_domain, program_hashes{shield,transfer,unshield}, tree_depth:48, max_inputs:5, max_batch_members:16, root_window_blocks, vaults{erc20, fa2}, gas{…constants}, wire_version:2}` |
| `tzel_getTreeState` | `block` | `{size, root, frontier:[felt;48]}` |
| `tzel_getCommitments` | `from:u64, limit:u32` | `[{index, cm}]` |
| `tzel_getNotes` | `from:u64, limit:u32` | `[{index, cm, enc:hex, block_number, tx_hash}]` (NoteMemo feed, from the node index) |
| `tzel_getNotesByBlock` | `block` | as above |
| `tzel_isRootValid` | `root, block` | `{valid, recorded_block}` |
| `tzel_getNullifierStatus` | `[felt]` | `[bool]` |
| `tzel_getNullifiers` | `from:u64, limit:u32` | `[{nf, block_number, tx_hash}]` |
| `tzel_getPool` | `asset_id, pubkey_hash, block` | amount |
| `tzel_getClaim` | `asset_id, recipient` (string) | amount |
| `tzel_getAsset` | `asset_id` | `{token_ref, home_runtime, supply, claims_total}` |
| `tzel_requiredFee` | `kind, n_inputs, n_members` | `{fee_mutez, gas, base_fee_per_gas}` at the current head for a member of a batch of `n_members` (its own gas and its share of a root), with the mempool margin |
| `tzel_sendRawOperation` | `hex(RLP TzelTx)`, `payload_hex` | `tx_hash`. Implemented. Both parameters are required: the node checks the payload against `payload_hash`, checks that its pages are attested on the DAL (published after the TzEL origination level and at most 2,000 levels old), prevalidates the batch with the kernel (every member's checks, the coverage rule in full, §9.2), and keeps the payload. The sequencer needs a configured DAL node. |
| `tzel_getOperationReceipt` | `tx_hash` (a member's, §1.7) | `TzelReceipt` as JSON or null |
| `tzel_getStateRoot` | `block` | 32-byte hex |
| `tzel_subscribe` (ws) | `"notes"` / `"nullifiers"` | stream |

**Privacy.** No method returns a Merkle path for a given index, because it
would reveal which note the wallet owns. Wallets build paths from
`tzel_getCommitments` and the frontier.

---

## 9. Fees and gas

### 9.1 Gas

The kernel verifies one aggregate root per batch and no user proof, so a
batch's gas is its root's and its members':

```text
payload_gas(len)  = floor(len / 3) + 1                           // hashing and decoding payload bytes
member_apply_gas  = APPLY_GAS + NOTE_GAS × notes + GAS_PER_INPUT × N    // 100k, 60k, 40k
own(member)       = payload_gas(notes × (32,895 + 8)) + 2 × member_apply_gas
ROOT_COST(root)   = ROOT_VERIFY_GAS + payload_gas(len(root))     // ROOT_VERIFY_GAS = 20,289,320
```

- **Unit.** TzEL gas is EVM gas: 1 TzEL gas = 1 EVM gas = 22 milligas
  (`tezosx-constants/src/lib.rs:41`).
- **A member is applied twice**: its state checks on a scratch overlay
  before the root, then for real (§1.9), hence `2 × member_apply_gas`. A
  shield's own gas is 461,936, a two-input transfer's 883,871. `NOTE_GAS`
  covers a note's memo hash, checked twice, its leaf append and its bytes in
  the receipt (3.9e7 ticks measured for the three, 1.5x margin).
- **Root verification is priced at its worst-case WASM cost**, whatever
  verifier a node runs: the WASM verifier is the reference, and a node's
  native substitution (§8.0) only saves that node time. Measured in PVM
  ticks, release kernel, cold (a fresh instance per run), at TzEL and
  leanVM's pinned revisions (the Tezos X repository's `BATCHES.md`):

  | Root | PVM ticks |
  |---|---|
  | honest, 1 member | 1.2525e10 |
  | honest, 16 members | 1.2876e10 to 1.296e10 |
  | adversarial, worst found (an announced shape larger than any honest root's, every check passing to the end) | 1.321e10 |
  | junk-padded, truncated or flipped | at most 0.71x an honest root |

  The search covered over 700 announced shapes, padding, claims,
  truncations and byte flips, on a fail-open copy of leanVM's verifier
  whose checks count failures and go on (which bounds any input of a
  shape), measured as wasmtime fuel at 7.2 ticks per instruction,
  calibrated on the honest roots. Cost hardly depends on shape: fixed guest
  loading and bytecode evaluation dominate. `TICKS_ROOT_VERIFY_WORST` =
  1.4e10 is 6% over the worst found. `ROOT_VERIFY_GAS` prices it at 983
  ticks per gas with a 1.4x margin (1.48x over the worst found), plus the
  decoding of the largest root: 19,939,000 + 350,320 = 20,289,320 gas,
  1.99e10 ticks. A 1.5x margin would leave no room in a run for the largest
  batch's member checks.
- **What the kernel charges.** A batch's run records its payload's gas
  (by the declared length), `ROOT_VERIFY_GAS` once the root is attempted
  (valid or not), and each member's `member_apply_gas` per application. The
  block counts, and each applied member's receipt reports, its `own` gas
  and its share of `ROOT_COST` (over the members applied). Fees are per
  member (§9.2).
- **Tick budget.** The per-run budget is `MAX_TICKS` = 30e9
  (`tick_model.rs:28`), `MAX_TZEL_RUN_GAS` = 30,518,819 gas at 983 ticks
  per gas:

  | Run | Gas | Ticks charged |
  |---|---|---|
  | A batch of one transfer (inline) | 21.25e6 | 2.09e10 |
  | The largest batch's own run, members queued (`MAX_BATCH_GAS`: the largest payload, the root, 16 members' checks of the most notes and inputs) | 29.98e6 | 2.95e10 |
  | The largest forced batch (1 MiB payload, root, 4 members checked and applied, `MAX_FORCED_BATCH_GAS`) | 24.96e6 | 2.45e10 |
  | 16 queued members of the most notes and inputs | 8.64e6 | 8.5e9 |

  Two roots never share a run. A block of `MAX_PER_BLUEPRINT` (4) batches
  takes a staging run (reveals of up to 4 MiB), then a run per batch, plus
  member runs for a batch too large to be inline: at most 9 runs. Forced
  batches take a run each, at most 6 admitted per L1 level.
  `MAX_BATCH_MEMBERS` = 16 is the most for which the largest batch's own
  run fits `MAX_TZEL_RUN_GAS` (a compile-time assertion).
- **Worst case, not honest roots.** `TICKS_ROOT_VERIFY_WORST` MUST be the
  **worst case over adversarial inputs**, since anyone can make the kernel
  verify a root through the forced lane (§2.3), not the cost of an honest
  root.
- **Throughput.** One batch per run, so up to 16 members per run where a
  single-proof kernel verified two or three operations. Proving a 1-member
  root takes about 9 s and 0.9 GB on a desktop CPU.
- **Historical: single-proof verification.** Before the zone took batches
  only, it verified each operation's own zk proof and priced it from
  `TICKS_VERIFY_WORST` = 4.9e9 ticks (`GAS_VERIFY_BASE` = 7.5M gas,
  `RUN_GAS` = 10M per operation): a two-input transfer with a 1 MiB payload
  was 10,429,526 gas, about 10,100 to 10,430 mutez at 1 gwei. Earlier
  measurements (the RISC-V guest: 1.49e9 WASM instructions for an honest
  proof, 1.087e10 PVM ticks for the worst case found before the SIMD
  verifier, 4.33e9 with it; then plain proofs of the zkDSL guest, 2.7e9 to
  3.1e9 ticks) are how those bounds were derived; the kernel's build
  profile alone moved them 1.6x (§10.9).

### 9.2 Required burned fee

```text
base           = sequencer path: block base_fee_per_gas (wei/gas)  (gas_price.rs:44-59; chains.rs:466-475)
                 forced admission: MINIMUM_BASE_FEE_PER_GAS = 1 gwei  (fees.rs:49)
fee(g)         = ceil(g × base / 10^12)                  // mutez; 1 mutez = 10^12 wei
surplus(member) = member.fee - fee(own(member))         // must be >= 0
```

All fees are burned from shielded value, per member; nobody pays for the
batch itself. A user fixes its fee in its signed statement before
aggregation, without knowing the batch it will join, so the rule is one of
**coverage**:

- **Admission** (the sequencer's prevalidation, `tzel_sendRawOperation`,
  and stage one for a forced batch at the minimum base fee): every member
  pays its own fee, and `Σ surplus >= fee(ROOT_COST(root))`: the batch pays
  its root in full.
- **Application:** the root is verified only if the members that still
  apply then have `4 × Σ surplus >= 3 × fee(ROOT_COST(root))`; else the
  batch is invalid and nothing applies. A member that no longer applies
  (its note spent meanwhile, say) is skipped and burns nothing. Requiring
  the whole root would let one user sink the others; requiring nothing
  would leave the root unpaid. Admission requires it whole, so sinking an
  admitted batch takes its users paying for a quarter of a root between
  them.
- **What a wallet pays.** Alone, `fee >= fee(own) + fee(ROOT_COST)`; in a
  batch of `n`, about `fee(own) + fee(ROOT_COST) / n`. Per member, at
  1 gwei, for a two-input transfer (`own` 883,871 gas): 21,246 mutez alone,
  11,067 in a batch of 2, 5,976 of 4, 2,158 of 16; a shield (`own` 461,936)
  20,824 alone. The reference wallet sends a batch of one and quotes the
  worst member (4 notes, 5 inputs) and the largest root (1,050,959 B):
  21,764 mutez at 1 gwei, before its margin.
- **Burning.** The **whole** `fee` of each applied member is burned: no
  refund, no tip, nothing to the sequencer or the aggregator (who is paid by
  the producer-fee note).
- **No DA fee yet.** The kernel charges no fee per blueprint byte for
  sequenced TzEL operations. EVM transactions pay one
  (`DA_FEE_PER_BYTE_MUTEZ`, 4 mutez/B, `fees.rs:74`). A batch member puts
  at most 640 bytes in the blueprint (530 for an unshield of five inputs). The notes and the root are not
  among them: they travel in the DAL payload, whose publisher pays for it.
  A DA fee on the sequencer path is future work.
- **DAL cost.** The DAL publisher (the aggregator) pays for the payload (L1
  publish operations plus DAL fees) and is paid by the members'
  `producer_fee`.
- **Mempool margin.** The base fee can rise between submission and
  inclusion. Wallets SHOULD pay `required_fee × TZEL_FEE_MARGIN` (TBD,
  suggest 1.5; the reference wallet's default). `tzel_requiredFee` returns
  the margined value.

### 9.3 Mempool anti-spam (sequencer)

Checks run in order, cheapest first. Each rejection is final for that
submission.

1. **Static checks** (step 1); size ≤ `MAX_BATCH_TX_BYTES`.
2. **Fee check** at the current base fee: every member's own fee, and the
   root covered in full (§9.2).
3. **Note-tree roots and nullifiers**, per member. The note-tree root is
   valid. No nullifier is spent or **already pending in `Tzel_pool`** (a
   batch's conflict keys are the union of its members'). For shield: the
   marker is absent and the pools are funded net of pending shields on the
   same pool. Replacement is allowed only with `fee >= 1.25 × pending.fee`
   (TBD).
4. **Payload.** Every segment is attested, and the hash matches. This
   forces a spammer to pay for DAL slot publications (L1 operations) per
   attempt: three for a batch of one.
5. **Root verification**, last, by the kernel's prevalidation.
   - On failure, penalise the submitting connection and the **DAL
     publisher** of the referenced slots, which the node learns from
     `DalAttestedSlots.slots_by_publisher` (`parsing.rs:945-1005`).
   - Ban a publisher after `TZEL_MAX_BAD_PROOFS_PER_PUBLISHER` (TBD)
     failures in a window.
6. **Limits.** Per-connection rate limit `TZEL_RPC_RATE` (TBD) and a
   global cap on concurrent root verifications.

---

## 10. Security considerations

### 10.1 Nullifier races and ordering

- Two pending operations that share a nullifier are excluded by the pool
  (§9.3). If both reach a blueprint, the second is `Invalid` at apply.
- The sequencer can reorder or censor, but it cannot redirect: the
  sighash binds every output.
- Front-running a shield with a dust deposit only donates to the pool
  (spec.md "Aggregated Deposit Pools").

### 10.2 Root window versus latency and forced inclusion

- `TZEL_ROOT_WINDOW_BLOCKS` must exceed, in wall time, the sum of:
  - proving time;
  - the DAL attestation lag;
  - the sequencer queue.
- **Forced inclusion.** A forced operation is valid against any root the
  tree ever had (§3.4), so a censoring sequencer cannot wait out its root,
  and the window does not depend on the delayed-inbox timeout.
- **Remaining race.** Between enqueue and consumption, the sequencer can
  include another operation that spends the same nullifier. That is not
  censorship: only the note's owner can produce that proof.

### 10.3 Replay across Tezos X networks: `auth_domain`

```text
auth_domain = H( "tzel:tezosx:auth-domain:v1"
               || u256_be(evm_chain_id) || michelson_chain_id(4 B)
               || TZEL_DEPLOYMENT_SALT(32 B) )        // core::hash, 251-bit felt
```

- **How it is fixed.** It is computed and stored at activation (§4.3).
  It is never reconfigurable: the one-shot rule of spec.md "Verifier
  configuration" becomes "kernel constant".
- **What it covers:**
  - the circuits fold `auth_domain` into every sighash (guest `lib.rs:665`,
    `:811`, `:942`);
  - shield's `pubkey_hash` binds it too (`lib.rs:657`).

  So proofs, signatures and deposit pools do not transfer between
  networks or forks with different chain ids or salts.
- **Not covered by the circuit:** the `tezos:` / `ethereum:` recipient
  strings. They are network-agnostic, which is harmless once the sighash
  binds `auth_domain`.

### 10.4 Sequencer privacy and timing

- **What the sequencer sees:**
  - the submitting connection;
  - submission time;
  - the DAL publisher of each payload, an L1 key.
- **Recommendation.** Submit through a relayer that publishes the DAL
  payload (and earns `producer_fee`), or through the forced path.
- **Leak.** The DAL publisher identity links all operations it publishes.
  Users who self-publish link their own operations to their L1 key.
- **Inclusion timing.** Timing correlates with root choice and with
  deposit-pool shields. Wallets SHOULD pick a root a random number of
  blocks old within the window.

### 10.5 Vault trust boundary

See §6.6. The vaults are the only path for token credits. They hold
everything in their runtime, so their correctness is consensus-critical for
token assets. They should be formally reviewed and immutable.

### 10.6 DAL availability

- **Sequencer path.** The rollup must import the payload before
  `attested_slots_validity_lag` (protocol constant, TBD for the target
  network) expires. Otherwise the blueprint is invalid (§2.2). This only
  bites when the rollup lags a long way. `TZEL_MAX_DAL_AGE` keeps a margin.
- **Forced path.** The payload is copied at stage one. The user must post
  the delayed message within the validity lag.
- **Delivery to observers (decided, 2026-12-03).** The sequencer ships
  each payload alongside the blueprint that references it in its blueprint
  feed. Observer nodes check it against `payload_hash` and stage it before
  applying the block. If it is missing, they fetch it from a DAL node
  within the validity lag. The rollup node imports it from the DAL as the
  kernel does today.
- **Archival.** Nodes do not keep payloads after apply by default; an
  archive mode keeps them (~0.5 MB per private operation). The notes remain
  in receipts and the node index. Re-executing old blocks from scratch
  needs an archive node or a DAL archive.

### 10.7 Determinism and divergence

- **Kernel-side divergence.** Staging is outside the state hash, and any
  import failure invalidates the whole blueprint. So EVM nodes and the
  rollup cannot diverge through payload availability. They can only
  diverge through kernel bugs.
- **Node-side stall.** An EVM node that cannot fetch a payload must stall,
  not skip.

### 10.8 Resource exhaustion

- A batch's root is at most `MAX_BATCH_ROOT_BYTES` (1,050,959 B), its
  payload at most `MAX_BATCH_PAYLOAD_BYTES` (1 MiB if forced), and a block
  stages at most 4 MiB of payloads (§1.8, §2.2).
- Payload, staging and per-blueprint byte caps are listed in §2.4 and §2.5.
- Payout credits cannot overflow: u128 internally, and the target ledgers
  check overflow (`account_storage.rs:133-136`).

### 10.9 Verification ticks and the refutation game

Root verification is the most expensive thing the kernel does, so its
tick cost needs a bound. That bound protects two different things, and
they need different levels of care.

**1. Replay time in the reference interpreter (practical; errors are
tolerable).** In a dispute, the honest node must produce PVM states at
arbitrary ticks inside the disputed `kernel_run`. Fast execution cannot
give intermediate states, so this runs on the reference interpreter, at
about 2M ticks/s.
- The kernel's budget per run, `MAX_TICKS` = 30e9 (`tick_model.rs`), keeps
  that replay to about 4 hours, against a dispute window of about two
  weeks.
- An underestimate of the verification cost only lengthens replay. A
  several-fold error stays well inside the window. For instance, the 6.6x
  error found in December 2026, when WASM instructions were mistaken for
  PVM ticks, would have meant about 9 hours at worst.
- So measure in PVM ticks, add a margin, and do not chase precision.

**2. The refutation game itself (structural; holds whatever the
estimate).** The game cannot be broken by a tick limit:
- Every `kernel_run` is padded to exactly `ticks_per_snapshot` = 5e13 PVM
  ticks (`sc_rollup_wasm.ml`), whatever it really used.
- A run that would exceed that is cut off deterministically: the PVM goes
  to `Stuck Too_many_ticks` and waits for the next input. The dissection
  rules handle an interrupted run explicitly (`check_dissection`). The
  kernel loses that run's work, but refutation still works.
- After 1,000 reboots on one input, the PVM forces a yield, again
  deterministically.
- A commitment's `number_of_ticks` is an int64. Since each run counts as a
  full 5e13 ticks, that allows about 184,000 runs per commitment. This
  depends on how many runs the kernel uses, not on how accurate its
  estimates are. TzEL adds tens of runs per level at most (one per batch
  root, member runs for a batch too large to be inline, and one per staged
  blueprint: at most 9 runs for a blueprint of `MAX_PER_BLUEPRINT` = 4
  batches, plus one per forced batch, at most 6 per L1 level).

For TzEL to reach the 5e13 cap, one run would need about 1,700 times its
30e9 budget. No measurement error gets there; only an **unbounded cost**
would. So the property that matters is that verification cost is bounded
by fixed caps, whatever the input.

**Why the cost is bounded.** Every input-dependent quantity is capped
before work starts:
- the root section is at most `MAX_BATCH_ROOT_BYTES` (1,050,959 B), with
  one claim, its proof at most `MAX_ROOT_PROOF_BYTES` (1 MiB);
- a batch has at most `MAX_BATCH_MEMBERS` = 16 members, whose statements
  the kernel rebuilds itself, and each member spends at most
  `MAX_INPUTS` = 5 notes;
- the root's rate is read from its header and must be the root's
  (`BATCH_ROOT_LOG_INV_RATE`); the proof's shape is capped by the verifier
  (leanVM's `MAX_LOG_N`).

Verification work grows polynomially with the shape, so these caps bound
it, and the measurements agree (§9.1): an honest root takes 1.2525e10 PVM
ticks for one member and up to 1.296e10 for sixteen; the costliest input
found in an adversarial search of over 700 announced shapes, padding,
claims, truncations and byte flips (an announced shape larger than any
honest root's, every check passing to the end) takes 1.321e10; junk-padded,
truncated or flipped roots take at most 0.71x an honest root. Cost hardly
depends on shape, and every forged worst shape needs at most about 313 KB.
The zone prices a root from `TICKS_ROOT_VERIFY_WORST` = 1.4e10, 6% over the
worst found, with a 1.4x margin (`ROOT_VERIFY_GAS`, §9.1).

These figures are measured as WASM instructions under wasmtime fuel, on a
fail-open copy of leanVM's verifier (its checks count failures and go on,
which bounds any input of a shape), at 7.2 ticks per instruction calibrated
on honest roots under the reference interpreter with the kernel's build
profile. The single-proof verifier the zone used before had other bounds
(§9.1, "Historical").

**What must hold when the verifier changes.** Any change to the leanVM
fork, `tzel-verifier`, the guest program or the kernel's build profile
can move the cost: the build profile alone moved it 1.6x. Before such a
change ships:
1. **Bounds.** Every length or count the verifier reads from the root is
   checked against a fixed cap before it drives a loop or an allocation. A
   new decoding path needs this review.
2. **Worst cases in PVM ticks.** Re-measure the adversarial cases under the
   reference interpreter with the kernel's profile:
   - honest roots of 1 and 16 members;
   - the largest announced shapes, every check passing to the end;
   - roots padded with junk up to the size cap;
   - truncations and late corruption;
   - altered member statements.
   Update `TICKS_ROOT_VERIFY_WORST` and `ROOT_VERIFY_GAS` if the worst case
   moves. Measure with `octez-smart-rollup-wasm-debugger`, on a kernel
   whose `kernel_run` verifies one embedded root: `load inputs`, then
   `profile --no-reboot`, which reports the `kernel_run` ticks.
3. **Runs per level.** Keep the number of runs per level bounded, as
   `MAX_PER_BLUEPRINT`, `MAX_BLOCK_PAYLOAD_BYTES` and the forced-batch
   limits do now.

A CI check can catch drift between measurements. The PVM charges a flat 6
ticks per plain WASM instruction, plus a little for blocks and calls and
about 45 ticks per byte of bulk-memory copy. So the wasmtime instruction
count of the worst-case roots, times about 7.2, is a usable proxy, as long
as bulk copies stay rare.

---

## 11. Open questions

| # | Question |
|---|---|
| Q1 | **Note carriage.** Decided: notes travel only in the DAL payload (§1.4). |
| Q2 | **Phase-0 constants.** Set in the zone: `TICKS_ROOT_VERIFY_WORST` (1.4e10), `ROOT_VERIFY_GAS` (20,289,320), `APPLY_GAS`, `NOTE_GAS`, `GAS_PER_INPUT` and ticks per EVM gas (983), measured at a pinned revision (see the Tezos X repository; §9.1). Historical measurements of the RISC-V guest: honest transfer 1.49e9 WASM instructions, worst case found 1.60e9, 1.63e9 in the kernel build, 1.087e10 PVM ticks at about 6.6 ticks per instruction; 21.2e9 before the carry-less multiply rewrite; OCaml replay time of one verification over 14,000 s (timed out). Still open: ticks per page reveal. |
| Q3 | **Root window.** Revised: forced operations are valid against any past root (`/roots/ever`), sequencer operations against the window (§3.4, §10.2). The zone uses `ROOT_WINDOW_BLOCKS` = 172,800 and `ROOT_RING` = 4,096 for now. |
| Q4 | **Asset-to-runtime rule.** Decided: a token unshield must name a recipient in the token's own runtime (§7.4). |
| Q5 | **Alias recipients.** Decided: tez unshields to an alias are `Invalid` (§7.3). |
| Q6 | **State hash.** Decided: `tzel_ops_commitment` folds into `blueprint_hash`, TzEL gets its own state root, and TzEL hashes stay out of `valid_txs` (§4.5). |
| Q7 | **Undecodable tag-2 transaction.** Follow existing behaviour: `transactions_from_bytes` propagates the decode error with `?` (`blueprint_storage.rs:629-640`, `:668`), as for an undecodable EVM or Michelson transaction. No TzEL-specific rule. |
| Q8 | **Native-token accounting.** Revised: TzEL is its own ledger (burn on entry, mint on exit), as every Tezos X runtime is (§5.3). |
| Q9 | **EVM-node verification.** Settled: the node prevalidates through the kernel, so with the WASM verifier today and with the native substitution once its fast path has it (§8.0). |
| Q10 | **Payload delivery.** Decided: in the sequencer's blueprint feed, DAL node as fallback; archive mode optional (§10.6). |
| Q11 | **FA2 vault.** Confirm the Michelson internal-operation ordering and the gateway callback being same-operation. Do FA2 tokens with on-chain `get_balance` views justify measuring the balance delta, as for ERC-20? |
| Q12 | **tz4 recipients.** Does `Contract::from_b58check` in Tezos X accept them, and can such accounts receive tez? |
| Q13 | **DAL protocol parameters.** Concrete values of `attestation_lag`, `attested_slots_validity_lag`, `slot_size`, `page_size` and `number_of_slots` on the target network. Is a short reveal on an unattested slot guaranteed to be empty (§1.5)? |
| Q14 | **Copy cost.** Durable cost of copying `/tzel/state` into the safe copy each block as the nullifier set grows (§4.1). |
| Q15 | **Producer fee per proof.** Decided: each batch member pays its own `producer_fee` to the address its user chose, by convention its aggregator; no kernel rule. |

---

## Appendix A. New constants

Values as the zone sets them now (`wire.rs`, `state.rs`, `asset.rs`,
`runtime.rs` of `tezosx-tzel-runtime`, and the kernel's `tzel.rs`, in the
Tezos X repository); the zone's code is authoritative and may change them.

| Name | Value | Source |
|---|---|---|
| `RuntimeId::Tzel` | 2, host `"tzel"` | §8 |
| `TransactionContent::TzelDelayed` RLP tag | 6 | `transaction.rs:35-39` |
| `MAX_INPUTS` | 5 | the guest's input count |
| Tree depth | 48 | spec.md |
| `TX_VERSION` | 2: every operation a batch; version 1 (lone operations) retired | §1.2 |
| `MIN_BATCH_MEMBERS`, `MAX_BATCH_MEMBERS` | 1, 16 | §1.9 |
| `MAX_FORCED_BATCH_MEMBERS` | 4 | §2.3 |
| `MAX_BATCH_SEGMENTS` | 50 | §1.5 |
| `MAX_BATCH_TX_BYTES` | 14,336 (`MAX_TX_BYTES` = 2048 for a member the kernel queues) | §1.8 |
| `MAX_BATCH_ROOT_BYTES` | 1,050,959 | §1.6 |
| `MAX_BATCH_PAYLOAD_BYTES` | 3,160,847; a forced batch's `MAX_PAYLOAD_BYTES` = 1 MiB | §1.8 |
| Payloads per block | `MAX_PER_BLUEPRINT` = 4 batches, `MAX_BLOCK_PAYLOAD_BYTES` = 4 MiB | §2.2 |
| Forced batches | `MAX_FORCED_PER_LEVEL` = 6 per L1 level; slots at most `MAX_FORCED_DAL_AGE_LEVELS` = 2,000 levels old; `FORCED_TZEL_PER_FLUSH_RUN` = 16 | §2.3 |
| `ROOT_WINDOW_BLOCKS`, `ROOT_RING` | 172,800 blocks, 4,096 roots | §3.4 |
| `TICKS_ROOT_VERIFY_WORST`, `ROOT_VERIFY_GAS` | 1.4e10 ticks, 20,289,320 gas | §9.1 |
| `APPLY_GAS`, `NOTE_GAS`, `GAS_PER_INPUT` | 100k, 60k, 40k gas per application | §9.1 |
| `NAC_DEPOSIT_GAS`, `NAC_READ_GAS` | 30k, 3k gas | §5.2 |
| `NAC_VAULT_REGISTER_GAS`, `NAC_VAULT_DEPOSIT_GAS`, `NAC_VAULT_CLAIM_GAS` | 20k, 40k, 30k gas | §5.2 |
| `TZEL_STAGING_MAX_BYTES`, `TZEL_FEE_MARGIN`, `TZEL_RPC_RATE`, `TZEL_MAX_BAD_PROOFS_PER_PUBLISHER` | TBD (node policy) | §2.4, §9.3 |
| `TZEL_ERC20_VAULT`, `TZEL_FA2_VAULT` | `0xff00000000000000000000000000000000000020`, `KT1TFoKCSiXprwLDx6cSsvtZmzuADgbkpkUP` | §6.1 |
| `K_MAX` | 57 | §6.2 |
| `TZEL_DEPLOYMENT_SALT` | per network | §10.3 |
