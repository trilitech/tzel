# TzEL as a Tezos X runtime: detailed specification

This document specifies the TzEL zone as it is built in the Tezos X
repository: the runtime crate `tezosx-tzel-runtime`, the kernel's `tzel.rs`
and the EVM node's `tzel_pool.ml`. It makes the decisions of
`specs/tezosx.md` concrete. The runtime's `BATCHES.md` (in the Tezos X
repository) explains the design of batches. For constants and limits, the
zone's code is authoritative.

Conventions:

- Paths of kernel code are relative to `etherlink/kernel_latest/` of the
  Tezos X repository; paths of EVM node code to `etherlink/bin_node/`.
- MUST/SHOULD are normative. **TBD** marks node policy or a constant not
  fixed yet.

What the circuits give the zone:

- every statement hash is a Keccak-256 role (`circuit/HASHES.md`);
- a proof's public input is the sighash, one hash of its public outputs;
- a proof is checked against one of 11 programs, one per kind and input
  count;
- user proofs are zero-knowledge (leanVM's zk mode), at rate 1/16;
- a batch of user proofs is proved by one plain aggregate root
  (`specs/aggregation.md`). The zone takes **only** batches (§1.9) and
  verifies roots only, never a user's own proof: the kernel links
  `tzel-verifier` without its single-proof verifier.

The circuits take `recipient_id`, `asset_new`, `asset_pub` and
`auth_domain` as opaque public values: they only fold them into the sighash
or a commitment, and never hash a recipient string or a token reference.
The asset-id derivation (§6.2) and the recipient grammar (§7) are therefore
rules of the zone, outside the circuits.

---

## 1. Transaction wire format

The wire format is `tezosx-tzel-runtime`'s `wire.rs`.

### 1.1 Carriage in blueprints

- **Blueprint v1.** A blueprint v1 transaction is `tag:u8 || bytes`
  (`TezosXChainConfig::transaction_from_bytes`, `kernel/src/chains.rs`).
  TzEL uses `tag = 0x02 = RuntimeId::Tzel`, and `bytes = RLP(TzelTx)`; it
  becomes `TezosXTransaction::Tzel`. Only v1 blueprints carry TzEL
  operations, and the node produces v1 blueprints only with the Michelson
  runtime enabled.
- **Activation.** A TzEL operation is invalid until the TzEL state is
  active (§4.3). The kernel activates it (`tzel::activate_if_needed`) at the
  first block where `/base/feature_flags/enable_tzel_runtime` and the
  Michelson runtime's flag are both set, at or after the Michelson
  runtime's sunrise level, and `/base/feature_flags/tzel_deployment_salt`
  holds a non-zero 32-byte salt (§10.3); without a valid salt TzEL stays
  inactive. Activation is one-way: once a block left the state active,
  `/base/tzel/activated` is set and stage one keeps taking forced
  operations (§2.3) whatever the flags say afterwards
  (`tzel::accepts_forced`), so that clearing a flag cannot close the forced
  exit.

### 1.2 `TzelTx`

```text
TzelTx := RLP list [
  version     : u8            = 2          (TX_VERSION)
  op          : Batch                      (§1.9): [0x03, [member; 1..=16]]
  proof_ref   : PayloadRef                 (§1.5)
]
```

Every operation is a batch (§1.9), whose members are the shields,
transfers and unshields of §1.3. Version 1 (lone operations, each with its
own zk proof) is refused, and so is a shield, transfer or unshield at the
top level ("a lone operation is not accepted: send it as a batch of one").

Encoding rules:

- `u8`, `u16`, `u32` and `u64` are RLP unsigned integers: big-endian,
  minimal, with zero as the empty string.
- `felt` is a 32-byte RLP string of any bit pattern: commitments,
  nullifiers, Merkle roots and deposit `pubkey_hash`es are full 256-bit
  Keccak-256 digests.
- `bytes32` is a 32-byte RLP string.
- A decoder MUST reject trailing data, a list of the wrong length, a
  non-minimal integer and a 32-byte value of another length.

### 1.3 `TzelOperation` (batch members)

A shield, transfer or unshield is only ever a batch member (§1.9). Not
carried, because the zone supplies them:

- `auth_domain`, from the state (§10.3);
- `program_hash`, the canonical leanVM program hash of the member's
  circuit (`tzel_verifier::leanvm_program_hashes`);
- the bootloader framing `[1, 3+k, program_hash, k]`.

| Variant | RLP layout |
|---|---|
| Shield | `[0x00, asset_id:felt, pubkey_hash:felt, v:u64, fee:u64, producer_fee:u64, cm_new:felt, cm_producer:felt, mh_new:felt, mh_producer:felt]` |
| Transfer | `[0x01, root:felt, nfs:[felt; 1..=5], fee:u64, cms:[felt; 4], mhs:[felt; 4]]` |
| Unshield | `[0x02, root:felt, nfs:[felt; 1..=5], v_pub:u64, asset_pub:felt, fee:u64, recipient:bytes(UTF-8, ≤ 64 B), cm_c1:felt, mh_c1:felt, cm_c2:felt, mh_c2:felt, cm_fee:felt, mh_fee:felt]` |

The zone rebuilds, for each member, the public-output vector `outs` in the
order the guest writes it (`apply::statement`), and checks the batch's
root against exactly these vectors, in member order (§1.9):

- **Shield:** `outs = [auth_domain, pubkey_hash, v, fee, producer_fee,
  cm_new, cm_producer, mh_new, mh_producer, asset_id]`.
- **Transfer**, with `N` nullifiers: `outs = [auth_domain, root,
  nf_0..nf_{N-1}, fee, cm_1..cm_4, mh_1..mh_4]`.
- **Unshield:** `outs = [auth_domain, root, nf_0..nf_{N-1}, v_pub,
  asset_pub, fee, recipient_id, cm_c1, mh_c1, cm_c2, mh_c2, cm_fee,
  mh_fee]`, where `recipient_id = H(UTF8(recipient))` (§7.1). The zone
  computes it, so a recipient string that does not hash to the proved
  value fails the root's verification.
- **Framing:** each vector is framed as `[1, 3+k, program_hash, k, outs..]`
  with `k = len(outs)`.
- **Integers** are `u64_to_felt`: the value little-endian in the low 8
  bytes, zero elsewhere.

**Stateless rules** (`apply::core_preconditions`, checked before any state
is read): a shield has `v > 0`, `producer_fee > 0` and non-zero `cm_new`
and `cm_producer`; a transfer or unshield has 1 to 5 pairwise distinct
nullifiers; an unshield has `v_pub > 0`, a non-zero `cm_fee`, and a zero
`mh_c1` (`mh_c2`) when `cm_c1` (`cm_c2`) is zero.

### 1.4 Notes (always in the DAL payload)

```text
PublishedNoteBytes := RLP string = TDE PublishedNote (spec.md "Canonical Binary Wire Format"):
                      cm(32) || ct_d(15792) || tag(2) || ct_v(15792) || nonce(12) || enc(1080) || out_ct(185)
                      = 32,895 bytes (PUBLISHED_NOTE_BYTES)
```

Each member's notes come in a fixed order, one per published output
(`apply::expected_notes`):

| Op | Order (n) | Notes |
|---|---|---|
| Shield | `[new, producer]` (2) | |
| Transfer | `[cm_1, cm_2, cm_3, cm_4]` (4) | All four outputs are real commitments, possibly of value 0. |
| Unshield | `[c1?, c2?, fee]` (1..3) | `c1` / `c2` are absent when their `cm` is 0. |

- **Integrity.** For each note: the note's commitment equals the member's
  `cm_k`, and `tzel_core::memo_ct_hash` of its ciphertext equals `mh_k`
  (spec.md "Memo-Hash Preimage").
- **Carriage.** Notes travel **only** in the DAL payload (§1.6); `TzelTx`
  has no note field. The `mh_k` values are proved public outputs, so this
  loses no integrity. A note is 32.9 KB, so inline notes would make
  blueprints large, and a forced-inclusion message could not carry them at
  all. The zone keeps no encrypted note in its state: wallets read the
  notes from the per-block receipts (§3.5).

### 1.5 `PayloadRef` and `DalRef`

A payload reference is a list whose first item names its scheme. Only the
DAL scheme, `0x00` (`PAYLOAD_SCHEME_DAL`), exists; any other tag is
refused, so a later scheme (a ZODA-based DAL, say) can be added without
ambiguity. The zone trusts only the payload's length and hash, never the
availability layer.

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

- **Reassembly** (`tzel::fetch_payload_from_dal`): `payload =
  concat(for each segment s, pages s.first_page ..
  s.first_page+s.page_count of slot (s.published_level,
  s.slot_index))[0 .. payload_len]`.
- **Sharing slots.** Several payloads may share a slot, so bytes after
  `payload_len` are not required to be zero.
- **Validity:**
  - `published_level <= i32::MAX`;
  - the page size is the one the first page reveals (the DAL parameters
    may have changed since publication); the reference must name exactly
    `ceil(payload_len / page_size)` pages, and every page must reveal
    exactly `page_size` bytes. An empty reveal (a page outside its slot, or
    not attested) makes the payload unavailable;
  - the reassembled payload's length and BLAKE2b-256 hash match the
    reference.
- **Hash choice.** BLAKE2b-256 is already in the kernel
  (`tezos_crypto_rs`). It is unrelated to the statement hashes.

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
  own proof. The zone rebuilds each member's `outs` from its public values
  in `TzelTx` (§1.3) and verifies the root against those (§1.9), so a root
  grafted from another batch, or onto other public values, fails.
- **Notes.** Member `i`'s list holds exactly the notes its kind publishes
  (a shield two, a transfer four, an unshield its non-zero change notes then
  its fee note), each matching the member's commitment and memo hash
  (§1.4).
- **Queued members.** When the kernel queues the members of a large batch
  (§1.9), it keeps each member's notes in its own block in progress as a
  `TzelPayload` (`"TZELPAY1"`, an empty proof and the notes). This encoding
  never appears on the wire.

### 1.7 Transaction hash

`tx_hash = keccak256(RLP(TzelTx))`, without the runtime tag byte.

- **Why keccak of the untagged bytes.** This is what the EVM node computes
  for every blueprint transaction (`Ethereum_types.hash_raw_tx`).
- **Forced batches.** A batch forced through the delayed inbox (§2.3) is
  named by its delayed-inbox key, `keccak256(0x02 ‖ RLP(TzelTx))`, and
  keeps that hash wherever it is stored.
- **Members.** Member `i`'s receipt is named
  `keccak256(tx_hash ‖ u16_be(i))` (`tzel::member_hash`).
- **Replays.** A TzEL operation is unsigned. Resubmitting the same bytes
  gives the same hash, and the replay is then refused by its nullifiers
  (transfer, unshield) or by the applied-shield marker (§3.2).

### 1.8 Size limits

| Item | Size | Limit / constant |
|---|---|---|
| Batch `TzelTx` | each member's public values (at most 640 B; an unshield of 5 inputs takes 530 B) and the reference | `MAX_BATCH_TX_BYTES` = 4,096 + 16 × 640 = 14,336 B |
| Members | 1 to 16; a forced batch 1 to 4 | `MIN_BATCH_MEMBERS`, `MAX_BATCH_MEMBERS`, `MAX_FORCED_BATCH_MEMBERS` |
| Root | about 216 KB for one member, 252 KB for sixteen | `MAX_BATCH_ROOT_BYTES` = 1,050,959 B |
| `TzelBatchPayload` | root + each member's notes (32.9 KB each, up to 131.6 KB per member): about 282 KB for a shield alone, 348 KB for a transfer alone | `MAX_BATCH_PAYLOAD_BYTES` = 16 × 4 × 32,903 + 1,050,959 + 4,096 = 3,160,847 B; a forced batch's at most 1 MiB (`MAX_PAYLOAD_BYTES`) |
| Segments | one or more per 126,944-byte slot: three for a batch of one | `MAX_BATCH_SEGMENTS` = 2 × ⌈3,160,847 / 126,944⌉ = 50 |
| A member as the kernel queues it | its public values and a one-segment reference | `MAX_TX_BYTES` = 2,048 B |
| Recipient string | ≤ 51 B (`ethereum:0x` + 40) / ≤ 42 B (`tezos:` + 36) | 64 B hard cap (`MAX_RECIPIENT_BYTES`) |

### 1.9 Batches (tag 3)

Every operation is a batch: a list of members and one aggregate root
(`specs/aggregation.md`) that proves every member's zk proof valid at once.
The members' own proofs never reach the chain, and the kernel never
verifies one.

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
  over `decode_batch_root(root, n)` (`apply::verify_batch_root`). A root
  therefore cannot be grafted onto other public values.
- **Who submits it.** An aggregator: anyone who collects users' zk proofs
  and notes, proves the tree over 1 to 16 of them, publishes the payload on
  the DAL and sends the batch with `tzel_sendRawOperation` (§8.2). The
  batch is unsigned: its root and the members' signatures inside their
  statements authorize it. The sequencer's pool admits it with each
  member's checks, and its conflict keys are the union of its members'
  (each nullifier, each shield commitment). The aggregator is paid by each
  member's producer-fee note, which the user chose and signed at proving
  time; the kernel neither knows nor pays the aggregator.
- **Application** (`tzel::apply_tzel_batch`):
  1. stateless checks of every member (the member count, each member's
     preconditions, notes against the operation, assets, recipient grammar
     and payable kind, no shared nullifier or shield): any failure makes
     the whole batch invalid;
  2. each member's state checks, in order, on a scratch overlay that is
     then dropped (`apply::precheck_batch`: fee, funding, root window, or
     any past root for a forced batch, nullifiers, shield marker, supply,
     payout), then the fee coverage rule (§9.2);
  3. the root, verified once over every member, skipped ones included: a
     root that fails makes the batch invalid, and nothing applies;
  4. the members step 2 found applicable are applied in order, each with
     its receipt (§3.5). An **inline** batch
     (`TzelTransaction::is_inline`: `payload_gas + ROOT_VERIFY_GAS + 2 ×
     Σ member_apply_gas <= MAX_TZEL_RUN_GAS`, which holds for every batch of
     light members and every forced batch) applies them in the root's run,
     and can be preconfirmed. A larger batch hands its members to the block,
     which applies them in the runs after, before the rest of the block.
- **Member failure skips the member.** A member refused by a state check
  is skipped: it burns nothing and changes nothing, and the others apply.
  All-or-nothing would let one user sink a batch by spending the same note
  first. The whole batch is invalid, nothing applying, when the root does
  not verify, the payload is unavailable or malformed, a member fails a
  stateless check, or the members that would apply do not cover three
  quarters of the root's fee (§9.2).

**A batch of one with `tzel-aggregator`.** What a wallet does (the
reference wallet, `apps/wallet`, does it for every operation):

1. Prove the operation: a zk proof at rate 1/16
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

### 2.1 Payloads are imported by reference

- **The existing DAL import does not fit.** The kernel's
  `import_dal_attested_slots` imports whole slots of whitelisted
  publishers as sequencer blueprint chunks. TzEL payloads come from
  permissionless publishers, are not blueprint chunks, and matter only when
  an operation references them.
- **Rule.** TzEL reads **only the pages a `DalRef` names**, and only for a
  batch in a sequencer blueprint or a forced batch in a delayed-inbox
  message. The kernel never reads a page that no blueprint
  (sequencer-authenticated) or delayed message (paid on L1) names, which
  bounds spam. The blueprint publisher whitelist is unaffected.
- **Publisher identity.** The publisher of a slot is not checked. The root
  binds everything that matters; the publisher only collects
  `producer_fee`, by convention.

### 2.2 Sequencer path: staging at block construction

**Kernel.** A sequenced batch enters the block in progress with its payload
`Pending`. The run that builds the block in progress from its blueprint
stages every pending payload (`tzel::stage_payloads`):

- the rollup node reveals the DAL pages and checks length and hash
  (`tzel::fetch_payload`, §1.5);
- an EVM node instead reads the copy its node wrote in the `/tzel/staging`
  keyspace at `/tzel/staging/<operation hash hex>` (`read_staged_payload`);
  an empty value means unavailable. Staged payloads are keyed by
  operation, not by payload: two operations may name the same payload
  through different references, only one of them available.

The payload is then kept in the block in progress (`PayloadState::Available`
or `Unavailable`). A run that staged payloads verifies no root: it records
`STAGED_RUN_GAS`, more than a run allows, and the block's first TzEL batch
waits for the next run.

**Bounds.** A block reads the payloads of at most `MAX_PER_BLUEPRINT` = 4
sequenced batches, whose declared lengths total at most
`MAX_BLOCK_PAYLOAD_BYTES` = 4 MiB (counted in the block in progress as
`tzel_staged`, `tzel_staged_bytes`). A further batch's payload is not read,
and the batch is invalid. The EVM node counts the same way
(`Tzel_pool.stage_next`), and its block producer puts at most 4 TzEL
batches in a blueprint.

**Unavailable payload.** A batch whose payload is unavailable is invalid
(§3.6); the rest of the blueprint applies. The sequenced lane has no
recency bound in the kernel: an EVM node has neither the L1 level nor the
rollup's origination level when it applies a blueprint, and a bound only
the rollup applied would make it refuse operations the EVM nodes applied.
The sequencer prevents that divergence at admission instead (below).

**EVM node.** Before applying a blueprint, the node writes each referenced
payload to `/tzel/staging/<operation hash>` (`Tzel_pool.stage`, called from
`evm_context.ml`), and deletes it once the block is applied
(`Tzel_pool.unstage`). It takes the payload from its own store (the
sequencer keeps every admitted payload on disk) or, for an observer, from
the node it follows through `tzel_getPayload`. A node that cannot get a
payload fails the block rather than skip it.

**Sequencer admission rule.** The sequencer includes a batch only when its
DAL node reports every referenced slot attested at the rollup's level,
published after the rollup's origination level
(`/base/tzel/origination_level`, which the kernel records from the PVM
metadata) and at most 2,000 L1 levels old, and its pages hold the payload
(`Tzel_pool.check_attested`). The age bound keeps the payload revealable
when the rollup imports the blueprint. The sequencer needs a configured
DAL node (`tzel_dal_node`) to accept TzEL operations at all.

### 2.3 Forced inclusion (delayed inbox)

A user the sequencer censors forces a batch (usually a batch of one, §1.9)
through the rollup's L1 delayed transaction bridge. A forced batch has at
most **4 members** (`MAX_FORCED_BATCH_MEMBERS`) and a payload of at most
**1 MiB** (`MAX_PAYLOAD_BYTES`), published on the DAL first.

**L1 call.** The bridge is the rollup's `chunked_delayed_transaction_bridge`:
its default entrypoint takes `pair (address %evm_rollup) (bytes
%transaction)` and at least 1 tez, which it burns:

```text
octez-client transfer 1 from <source> to <delayed bridge KT1> \
  --arg 'Pair "<sr1 rollup address>" 0x02<tx hex>' --burn-cap 1
```

`transaction` is `0x02` (the TzEL runtime tag) followed by the `TzelTx`
bytes. In the same L1 operation, the bridge sends the rollup an
announcement `0x00 ‖ bytes(n_chunks)` (the nat as Michelson `BYTES`,
big-endian, minimal), then `n_chunks` messages `0x01 ‖ chunk` of 4,000
bytes (the last shorter), all as `Left (Right bytes)` of the rollup's type
(the usual delayed chunk framing, `kernel/src/parsing.rs`). The kernel joins
the chunks; the forced batch's hash is `keccak256(0x02 ‖ tx)` (§1.7). If
stage one reboots between the chunks, the open chunk buffer is stored and
carried into the next run of the same level. The reference wallet builds
the call (`prepare_forced` in `apps/wallet/src/zone.rs`).

The same bytes work whether or not the Michelson runtime flag is on. With
it off, the legacy parser tries the bytes as an Ethereum transaction first;
only if that fails, and only once TzEL has been activated, does it read
them as a TzEL operation. A `TzelTx` is a 3-item RLP list, while EIP-1559
needs 9 or 12 items, so the two cannot be confused.

**Admission (stage one).** In `Mode::handle_input`'s delayed-input arm
(`kernel/src/inbox.rs`), where `HostReveal` is available, the message is
kept only if, in this order:

1. stage one takes forced TzEL operations (`accepts_forced`, §1.1), and the
   bytes decode as a version-2 batch (§1.2);
2. the batch has at most 4 members and declares `payload_len <= 1 MiB`
   (`forced_shape_ok`), within the ticks the run reserved for it;
3. no pending delayed item has its hash, and fewer than
   `MAX_FORCED_PER_LEVEL` = 6 forced batches were admitted at this L1
   level;
4. every DAL slot it names was published after the rollup's origination
   and at most `MAX_FORCED_DAL_AGE_LEVELS` = 2,000 L1 levels before the
   current one (`forced_reference_is_recent`);
5. every member pays its own fee and the members' surpluses cover a root
   at the minimum base fee (§9.2), the root's bytes not yet counted
   (`forced_fee_ok`);
6. every unshield's recipient can be paid, as far as can be told without
   state (`forced_recipient_ok`: §7.2 for tez, §7.4 for a token);
7. its payload reveals, matches its length and hash, decodes, fits the
   members (their notes, the root's shape for `n` members), and the
   members' fees cover the root at its actual length
   (`forced_payload_fits`).

The batch is then saved, **with its revealed payload**, as a delayed item
(`TransactionContent::TzelDelayed`, RLP tag 6 in the transaction encoding,
tag 5 among delayed transactions) through `DelayedInbox::save_transaction`,
and `Event::NewDelayedTransaction` is emitted. Anything refused is dropped
and logged, as for any unparsable delayed message; nothing is stored, and
the user can retry with a new message (at a new L1 level if the quota was
full). Stage one reserves, before each input, the ticks the largest forced
operation can take to read (`TICKS_FOR_FORCED_TZEL_MAX`: 300 ticks per
payload byte, `tick_model.rs`); the ticks of a message dropped before its
reveal are given back.

Stage one does not verify the root. A batch kept and later refused at its
root (or whose members are skipped) still used its slot of the level's
quota. Filling a level's quota keeps nobody out of the next level, so
keeping an honest exit out takes outbidding it at every level, at an L1
operation (and 1 tez) per slot.

**Counters.** Two `/base` keys sit beside the delayed inbox
(`kernel/src/delayed_inbox.rs`):

- `/base/tzel/forced_at_level`: the L1 level that last admitted a forced
  batch and how many it admitted (two `u32` LE), which rule 3 reads;
- `/base/tzel/pending_forced`: a `u32` LE count of the forced TzEL batches
  in the delayed inbox, incremented when one is saved and decremented when
  one is removed. The EVM node deletes it with the delayed inbox when it
  rebuilds that (`Evm_state.clear_delayed_inbox`). No admission or
  application rule reads it.

**Inclusion.** The sequencer must include a forced batch; after the
delayed-inbox timeout the kernel flushes it into a forced blueprint, at
most `FORCED_TZEL_PER_FLUSH_RUN` (16) per kernel run and at most
`MAX_PER_BLUEPRINT` (4) per forced blueprint (`stage_one.rs`). The
delayed-inbox timeout rules are the kernel's usual ones
(`DelayedInbox::first_has_timed_out`): the configured timeout and
`min_levels`. The 14-day floor (`DELAYED_INBOX_TIMEOUT_FLOOR`) applied only
before `DELAYED_INBOX_TIMEOUT_FLOOR_SUNSET` (2026-11-27) and has lapsed.

**Consumption.** Each forced batch is applied in a fresh kernel run of its
own, members included (a forced batch is always inline, §1.9), as in §3:

- the fee coverage rule uses the block's base fee at application (§9.2);
- any past note-tree root is accepted for its members, not only the
  sequencer's window (§3.4);
- a member invalid at apply (for example a nullifier spent meanwhile) is
  skipped; a batch whose root fails is consumed, nothing applied.

**Availability window.** Copying the payload at stage one makes forced
inclusion independent of DAL retention after the message is processed. The
user MUST send the message once the payload's slots are attested, and
within 2,000 L1 levels of their publication.

### 2.4 Where payloads are kept

- **Sequenced batches.** In the block in progress only, from the staging
  run to the end of the block. The `/tzel/staging` keyspace is written by
  the EVM node alone, outside block execution, read through the live
  handle (no safe copy covers it), and cleared by the node after each
  block. It is in no state hash.
- **Forced batches.** In their delayed-inbox item, deleted with the item
  when it is consumed, valid or not.
- **Nodes.** The sequencer keeps each admitted payload on disk
  (`tzel_payloads/` in its data directory); nodes keep the payloads they
  staged for `tzel_payload_retention_days` (30 by default).

### 2.5 Spam bounds (kernel side)

| Vector | Bound |
|---|---|
| Sequencer blueprint references | Sequencer trust, the sequencer's admission checks (§9.3), and at most 4 payloads of at most 4 MiB in total per block (§2.2). |
| Delayed messages | 1 tez burned and L1 fees per message, plus a DAL publication (three slots for a batch of one), plus the forced bounds (4 members, 1 MiB); at most `MAX_FORCED_PER_LEVEL` = 6 admitted per L1 level, each read within stage one's tick reservation. |
| Invalid roots in a forced batch | Stage one does not verify the root, so a forced batch with a bad root costs one root verification (`ROOT_VERIFY_GAS`, §9.1) in a run of its own. Its members must still pay their own fees and cover a root at the minimum base fee to be admitted, but a bad root burns nothing: the cost is bounded by the L1 cost above and the per-level quota. |

---

## 3. Apply semantics

### 3.1 Pipeline

`TezosXChainConfig::apply_transaction` (`kernel/src/chains.rs`) applies
`TezosXTransaction::Tzel` (sequenced) and
`TransactionContent::TzelDelayed` (forced) through
`tzel::apply_tzel_transaction`. Every operation is a batch (§1.9); the
steps below run per batch, with the member checks per member. A failure in
steps 1–5 or 7 returns `ExecutionResult::Invalid` for the whole batch,
with no state change and no receipt; a member that fails step 6 or 8 is
skipped.

| Step | Check | Notes |
|---|---|---|
| 0 | Runtime | The TzEL state is active (§4.3). A forced batch is within the forced bounds. |
| 1 | Run fit | Checked before the batch runs, by `can_fit_in_reboot` through `tzel::fits_in_run`: a fresh run always takes a batch; otherwise the run must keep room for its priced gas (`TzelTransaction::priced_gas`: payload, root, members' checks and, if inline, applications) within both the configured per-run budget and `MAX_TZEL_RUN_GAS` (30,518,819, the run's tick budget in gas). No per-transaction EVM gas limit applies: the gas stands for ticks. A forced batch takes a fresh run only (`forced_fits_in_run`). |
| 2 | Payload | The payload was staged (§2.2) or stored with the forced item (§2.3): an unavailable one makes the batch invalid. Decode `TzelBatchPayload`. |
| 3 | Static | Per member, the stateless rules of §1.3; note count, order and integrity (§1.4); the root's shape for `n` members; recipient grammar and payable kind (§7.2, §7.4); no two members share a nullifier or a shield commitment (`apply::check_batch`, `tzel::batch_recipients_ok`). |
| 4 | Asset | **Shield:** `asset_id == ASSET_TEZ`, or `asset_id` registered (§6.2). **Unshield:** if `asset_pub != ASSET_TEZ`, the asset is registered and `home_runtime(asset_pub) == runtime(recipient)` (§7.4). |
| 5 | Fee | Every member pays its own fee, and the surpluses of the members that would apply cover three quarters of the root's fee at the block's base fee (§9.2). |
| 6 | Member state | On a scratch overlay, in member order, each member's effects applied as it goes: **transfer / unshield:** `root` valid (§3.4); no nullifier in `/nf/`. **Shield:** `/shield_applied/<cm_new>` absent; pools cover the debits (§3.2). **Unshield:** `supply[asset_pub] >= v_pub` and `supply[TEZ] >= fee` (`+ v_pub` for tez); the payout can be made (§7.3) or the claim fits (§7.4). A member that fails is skipped. |
| 7 | Root | `validate_aggregate_batch` checks the root against every member's `outs` (§1.3), skipped members included. Once per batch, after the cheaper checks. |
| 8 | Writes | For each applicable member, in order: its writes go to an overlay of `/tzel/state` committed only if all of its checks pass again (`apply::apply`), then its tez payout or claim (§7.3, §7.4). In the root's run for an inline batch, in the runs after for a larger one (§1.9). A member refused here (a payout before it changed what its own may be) is skipped. A storage error, or a non-tez payout reaching the tez path, aborts the block. |

The block counts each applied member's gas (its own and its share of the
root's, §9) in its cumulative execution gas, so TzEL load feeds the
base-fee backlog.

### 3.2 Writes per operation

**Shield** (the debit split of `core`'s `prepare_shield`; the burned fee is
tez):

1. **Tez shield** (`asset_id == ASSET_TEZ`): debit
   `pool[(TEZ, pkh)] -= v + fee + producer_fee`.
2. **Token shield:** debit `pool[(A, pkh)] -= v` and
   `pool[(TEZ, pkh)] -= fee + producer_fee`. A pool that reaches zero is
   deleted.
3. Set `/shield_applied/<cm_new>`. A shield has no nullifier, so this
   marker is the only thing that stops a replay while the pool is still
   funded.
4. Append `cm_new` and `cm_producer`.
5. `supply[TEZ] -= fee` (burn: the value leaves TzEL's ledger and no other
   runtime mints it).

**Transfer:**

1. Insert `nf_0..nf_{N-1}` (each increments `/nf_count`).
2. Append `cm_1..cm_4`.
3. `supply[TEZ] -= fee` (burn).

**Unshield:**

1. Insert the nullifiers.
2. Append `cm_c1` (if not 0), `cm_c2` (if not 0) and `cm_fee`.
3. `supply[TEZ] -= fee`.
4. `supply[asset_pub] -= v_pub`.
5. Payout:
   - **tez:** credit only, in the recipient's runtime (§7.3);
   - **token:** `claim[(asset_pub, recipient_id)] += v_pub` and
     `claims_total[asset_pub] += v_pub` (§7.4).

The tree's root is recorded once per block, not per operation (§3.4).

### 3.3 Tree

- Depth 48 (spec.md "Position and Index Canonicalization"),
  `MAX_LEAVES = 2^48`.
- An incremental frontier (`state::TzelState::append_leaf`): zero hashes
  `zero[d+1] = hash_merkle(d, zero[d], zero[d])`, where
  `tzel_core::hash_merkle` is the level-tagged Keccak-256 node hash of
  `circuit/HASHES.md`. Every leaf is also stored (`/tree/leaf/<index>`), so
  the tree can be rebuilt from durable state.
- The capacity check runs before any write. A full tree fails step 6.

### 3.4 Root window

- **Recording** (`state::record_block_root`, called by
  `tzel::store_block_outputs` at the end of every block once TzEL is
  active). If the tree's root changed during the block, the new root is
  recorded with the block number: `roots/ring/<i mod ROOT_RING> = root`,
  `roots/by_key/<root> = block_number ‖ i mod ROOT_RING`, and
  `roots/ever/<root>`. The previous tip's `by_key` block number is set to
  this block, so its window starts when it stops being the tip. Roots the
  tree passed through between two operations of one block are never
  recorded: no wallet sees them but at the tip.
- **Eviction.** When a ring slot is reused, the root it held loses its
  `by_key` entry, unless it was recorded again since (its entry then names
  another slot).
- **Validity for a sequenced operation** (`state::root_in_window`): the
  current root (the tip) is always valid; another root is valid iff
  `by_key[root]` exists and `block_number - recorded <=
  ROOT_WINDOW_BLOCKS`.
- **Sizing.** `ROOT_WINDOW_BLOCKS` = 172,800 (24 h at two blocks a second)
  and `ROOT_RING` = 4,096 (`state.rs`). The ring bounds the window under
  load: a root stays valid for 4,096 tree-changing blocks after it stopped
  being the tip (34 minutes when every block changes the tree), less than
  the window. The window must cover wallet sync, proving, aggregation, DAL
  publication and attestation, and sequencer queueing (§10.2). TBD: the
  ring size.
- **Forced operations: any past root.** A forced batch's members are valid
  against any root in `/roots/ever` (`state::root_ever_recorded`), which is
  never pruned (one entry per tree-changing block). A censoring sequencer
  therefore cannot wait out a forced operation's root (§10.2); nullifiers
  still prevent double spends.
- **The gateway.** `GET /root/<r>` answers with the sequenced rule at the
  caller's block (§5.2).

### 3.5 Receipts and events

**Per member.** Each applied batch member gets a `TzelReceipt`; a skipped
member gets none. At the end of every block (`tzel::store_block_outputs`),
the block's receipts are written as one RLP list to
`/common_world_state/tzel/current_receipts`, overwritten every block, and
the TzEL state root (§4.5) to `/common_world_state/tzel/state_root`.

```text
TzelReceipt := RLP [
  tx_hash:bytes32,          // the member's: keccak256(batch tx_hash ‖ u16_be(index))
  kind:u8,                  // 0 shield, 1 transfer, 2 unshield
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
the canonical `NoteMemo` feed (spec.md "NoteMemo"). The zone does **not**
keep encrypted notes in durable state: 33 KB per note forever would bloat
it. The blueprint, the DAL payload and the receipts are the data
availability for them; only `cm` leaves stay in the state (§4.2). The
reference wallet reads a node's receipts of every block that grew the tree,
through the node's `stateValue` RPC on its private endpoint (see
`apps/wallet/src/zone.rs`).

**No TzEL events.** NAC deposits and claim releases write only TzEL's state
(rolled back with the journal, §4.4); they emit no TzEL event. The vaults
emit their own events in their runtimes (§6.4).

### 3.6 Failure handling summary

| Failure | Result |
|---|---|
| Undecodable tag-2 bytes in a sequencer blueprint | Reading the blueprint fails (`transactions_from_bytes` propagates the error), as for an undecodable EVM or Michelson transaction. |
| TzEL inactive; payload unavailable or malformed; steps 3–5, 7 | `Invalid`: the whole batch dropped, no state change, no fee burned. A forced item is consumed. |
| Step 6 or 8 refusal | The member is skipped: no receipt, nothing burned; the others apply. |
| Storage error; a payload that does not match its reference after staging; a non-tez payout on the tez path | The block aborts. |

---

## 4. Storage layout

### 4.1 Where TzEL writes

| Location | Held by | Content |
|---|---|---|
| `/tzel/state` | the `tzel_state` keyspace of `RuntimeKeyspaces` (`runtime/src/runtime_keyspaces.rs`), covered by the block's and the operation scopes' safe copies | the consensus state (§4.2); hashed into the TzEL state root (§4.5) |
| `/common_world_state/tzel/current_receipts`, `/common_world_state/tzel/state_root` | the common world state, written by `tzel::store_block_outputs` | the last block's receipts (§3.5) and TzEL state root (§4.5) |
| `/tzel/staging/<operation hash hex>` | the `/tzel/staging` keyspace, loaded through the live handle | payloads an EVM node staged (§2.2, §2.4) |
| `/base/feature_flags/enable_tzel_runtime`, `/base/feature_flags/tzel_deployment_salt` | installer configuration | §1.1, §10.3 |
| `/base/tzel/activated`, `/base/tzel/origination_level` | the kernel | §1.1, §2.2 |
| `/base/tzel/forced_at_level`, `/base/tzel/pending_forced` | the delayed inbox | §2.3 |

### 4.2 Paths (`/tzel/state`)

`<hex>` is the lowercase hex of the 32 bytes (`state::path`). Integers are
little-endian. A `u128` value is deleted when it reaches 0.

| Path | Value | Notes |
|---|---|---|
| `/config/version` | u16 = 2 | `STATE_VERSION`. Version 2: Keccak-256 tree and 32-byte values. A state of another version is not read: TzEL operations and routes are refused. |
| `/config/auth_domain` | 32 B | Written at activation, immutable (§10.3) |
| `/config/vaults` | `[0x01]` | Written when the vaults are installed, so they are installed once (§6.1) |
| `/tree/size` | u64 | |
| `/tree/root` | 32 B | the tip |
| `/tree/frontier/<lvl:02x>` | 32 B | 0 ≤ lvl < 48 |
| `/tree/leaf/<index:016x>` | 32 B | every `cm` leaf |
| `/roots/by_key/<hex>` | u64 block number ‖ u64 ring slot | §3.4 |
| `/roots/ring/<i:08x>` | 32 B | |
| `/roots/next` | u64 | next ring index |
| `/roots/ever/<hex>` | `[0x01]` | every recorded root, never pruned (§3.4) |
| `/nf/<hex>` | `[0x01]` | presence = spent |
| `/nf_count` | u64 | incremented with every nullifier inserted (`TzelState::insert_nullifier`); no rule reads it |
| `/shield_applied/<cm_new hex>` | `[0x01]` | |
| `/pool/<asset hex>/<pkh hex>` | u128 | A token pool counts units of `10^k` base units (§6.2). |
| `/claim/<asset hex>/<recipient_id hex>` | u128 | Units; at most `2^64 - 1` per `(asset, recipient)` (§7.4). |
| `/asset/<asset hex>` | RLP `[home:u8 (0 tezos, 1 ethereum), token_ref:bytes, k:u8]` | Written by the first vault `register` or `deposit` of the asset (§6.2). Never deleted. |
| `/supply/<asset hex>` | u128 | Value held inside TzEL: pools plus notes, in units. Tez is `asset = 0`. |
| `/claims_total/<asset hex>` | u128 | Outstanding claims, in units, for the vault-solvency audit (§6.7) |

Pools, claims and supply are `u128`: aggregates can exceed `u64` even
though every circuit value is a `u64`.

### 4.3 Initial state

`TzelRuntime::activate` (`state::initialize`), run once by
`tzel::activate_if_needed` (§1.1), writes:

- `config/version = 2` and `config/auth_domain` (§10.3);
- `tree/size = 0`, `tree/root = zero[48]`, `roots/next = 0`;
- `zero[48]` recorded as a root at the activation block (§3.4).

Supplies start absent (0). Once the state is active, the kernel installs
the vaults (`tzel::install_vaults_if_needed`, §6.1) and sets
`config/vaults`.

### 4.4 `TzelJournal`

**Why.** NAC writes can be rolled back by a caller's frame: deposits and
claim releases inside an EVM call or a Michelson operation that later
reverts. Blueprint operations (§3) never run inside another runtime's
frame: each member's writes go through an overlay committed whole (§3.1
step 8), under the block's safe copy.

**Design: write-through with an undo log** (`tezosx-journal/src/tzel_journal.rs`).

| Operation | Effect |
|---|---|
| `checkpoint()` | Push an empty frame. |
| `commit()` | Pop the top frame and merge it into the parent, keeping the parent's older pre-image per key. At the outermost level, drop it. |
| `revert(...)` | Pop the top frame and restore each pre-image, in reverse order. |

`TezosXJournal` holds a `tzel: TzelJournal`; `global_checkpoint`,
`global_commit` and `global_revert` include it, and
`GlobalCheckpointDepths` counts its depth. A Michelson operation scope
(`tezos_execution/src/scope.rs`) checkpoints it too, so a deposit made
under a scope is undone with it.

**Write discipline.** TzEL's `serve` writes only through the journal
(`runtime::JournaledStore`). Blueprint application writes the keyspace
directly (`runtime::KeySpaceStore`).

### 4.5 State hash

From `kernel/src/state_hash.rs`:

- `tzel_state_root = keccak256(h_keyspace(/tzel/state) || blueprint_hash)`
  (`tzel_state_hash`), written each block to
  `/common_world_state/tzel/state_root` (§3.5);
- the `blueprint_hash` every runtime's state root uses is
  `blueprint_hash_with_tzel`: for a block with applied TzEL members,
  `keccak256(blueprint_hash || "tzel" || u32_le(n) || concat(member
  tx_hashes))`; a block without one keeps the plain `blueprint_hash`. Two
  different blueprints therefore never share a root on any runtime;
- TzEL hashes are not in `valid_txs`, so they never appear in the EVM
  transactions root or EVM tooling;
- staging is in no state hash.

No kernel or node rule reads `/common_world_state/tzel/state_root` back;
it is exposed through `stateValue`.

---

## 5. NAC interface served by `tzel`

TzEL serves `http://tzel/...` through its `RuntimeInterface::serve`
(`tezosx-tzel-runtime/src/runtime.rs`).

### 5.1 Caller identity

TzEL has no accounts, so no aliases. When the target host is `tzel`, both
gateways skip alias resolution and inject the caller's native,
runtime-qualified addresses:

| Header | Value |
|---|---|
| `X-Tezos-Sender` | EVM gateway: `ethereum:0x` + 40 lowercase hex characters of the caller. Michelson gateway: `tezos:` + b58check of the sender. |
| `X-Tezos-Source` | `<runtime host>:<address>` of the original source, taken verbatim (no alias translation). |
| `X-Tezos-Source-Runtime` | The decimal `RuntimeId` of the source. |
| Others | As for any runtime. |

Code: the TzEL branch of the EVM gateway's call handler
(`revm/src/precompiles/runtime_gateway.rs`) and of the Michelson gateway
(`tezos_execution/src/enshrined_contracts.rs`). No alias-lookup gas is
charged on this path. Users cannot forge `X-Tezos-*` headers (the EVM
gateway rejects them, and the Michelson gateway rejects all user headers),
so TzEL trusts `X-Tezos-Sender`. Through the EVM gateway a GET carries no
value and a POST is refused under `STATICCALL`.

`TzelRuntime` hosts no alias and is no address's native runtime: alias
creation, `compute_alias`, `address_from_string` and
`public_key_from_string` fail, `alias_exists` is false, `read_origin` is
`Unknown`, and `check_is_native_address` is `NotProvablyNative`. No
`Origin::Alias` record names TzEL, so `RoutingDecision::Transitive` stays
unreachable.

### 5.2 Routes

Every route reads `X-Tezos-Gas-Limit` and `X-Tezos-Amount`; the vault
routes also read `X-Tezos-Sender`, and `GET /root/<r>` reads
`X-Tezos-Block-Number`. A missing or malformed required header is a
`HeaderError` (500). `X-Tezos-Cross-Runtime-Call-Depth` above
`MAX_CRAC_DEPTH` (32) gives 400. Before activation every route answers 404.
Only the vault routes take a body; any other route with a body gives 400.
Read routes refuse a non-zero amount (400).

| Method, path | Caller | Body in | 200 body | Gas (EVM gas) |
|---|---|---|---|---|
| `POST /deposit/<pkh hex>` | any | empty | new pool balance, uint256 BE (32 B) | `NAC_DEPOSIT_GAS` = 30,000 |
| `POST /vault/register` | a vault | §6.3 | the 32-byte `asset_id` | `NAC_VAULT_REGISTER_GAS` = 20,000 |
| `POST /vault/deposit` | a vault | §6.3 | `r`, the base units to refund, uint256 BE | `NAC_VAULT_DEPOSIT_GAS` = 40,000 (registration included) |
| `POST /vault/claim` | a vault | §6.3 | `amt · 10^k`, the base units to pay, uint256 BE; 404 if no claim | `NAC_VAULT_CLAIM_GAS` = 30,000 |
| `GET /root` | any | — | the tip, 32 B | `NAC_READ_GAS` = 3,000 |
| `GET /root/<hex>` | any | — | uint256 BE: 1 if valid for a sequenced operation at the caller's block (§3.4), else 0 | read |
| `GET /nullifier/<hex>` | any | — | uint256 BE: 1 spent, 0 not | read |
| `GET /pool/<asset hex>/<pkh hex>` | any | — | uint256 BE | read |
| `GET /claim/<asset hex>/<recipient_id hex>` | any | — | uint256 BE | read |
| `GET /tree_size` | any | — | uint256 BE | read |
| `GET /asset/<asset hex>` | any | — | `asset_ref` (`token_ref ";k=" k`) UTF-8; 404 if unknown | read |
| `GET /supply/<asset hex>` | any | — | uint256 BE, units | read |
| `GET /claims_total/<asset hex>` | any | — | uint256 BE, units | read |

A path value is exactly 64 lowercase hex characters (any bit pattern);
otherwise 400. Integers are 32-byte big-endian words, so EVM callers can
`abi.decode(..., (uint256))` and Michelson callers can read a `nat`. The
FA2 vault's answers are prefixed with the BLAKE2b-256 of the request body
(§6.5).

**Storage cost.** A route that creates keys under `/tzel/state` (a tez
deposit's pool; a vault's asset, pool and supply) charges
`STORAGE_COST_PER_BYTE_MUTEZ` = 1 mutez per byte of path and value of each
new key through `X-Tezos-Storage-Cost`. The EVM gateway converts it to gas
at the base fee; the Michelson gateway adds it to the operation's storage
burn, as for the Michelson runtime's own storage.

**Relation to tezosx.md §4.** Michelson cannot turn an `address` or a
`nat` into a string, and the Michelson gateway rejects user headers, so
the FA2 vault could not build a URL such as `/deposit/<pkh>/tezos:KT1…#id`.
Token deposits and claims are therefore `/vault/deposit` and
`/vault/claim` with binary bodies, plus `/vault/register` (§6.3).

### 5.3 Route semantics

**`POST /deposit/<pkh>`** (tez):

- **Amount.** `X-Tezos-Amount` is a TEZ decimal. It must be > 0 and a whole
  number of mutez, else 400: an EVM caller's amount with a sub-mutez
  remainder is refused rather than truncated and its remainder burned.
- **Effect.** `pool[(TEZ, pkh)] += amount`; `supply[TEZ] += amount`. This
  route credits tez only; tokens go through the vaults.
- **Accounting.** TzEL is a ledger of its own, like each Tezos X runtime:
  value crossing between runtimes is burned on the caller's side and
  minted on the callee's. So a deposit adds to `pool` and `supply[TEZ]`, an
  unshield mints in the recipient's runtime (`Source::TzelUnshield`), and a
  burned fee just leaves `supply`.

**`/vault/*`, common rules** (`runtime::vault_route`; detail in §6.3):

- **Caller.** `X-Tezos-Sender` must be `"ethereum:" + lower(ERC20_VAULT)`
  or `"tezos:" + FA2_VAULT`. Otherwise **403**.
- **Amount.** `X-Tezos-Amount` must be 0. Otherwise 400.
- **Bodies.** From the ERC-20 vault, the exact-length ABI encoding of the
  route's arguments; from the FA2 vault, the strict `PACK` of nested pairs
  (`asset::decode_request`). Both name the token, the exponent `k`
  (`k <= 57`) and the route's arguments; an FA2 token is a KT1 without
  entrypoint and a `token_id < 2^256`. Anything else is 400.
- **Asset.** TzEL builds `token_ref` from the body **and the calling
  vault** (`ethereum:` references from the ERC-20 vault only, `tezos:` from
  the FA2 vault only), then `asset_ref = token_ref ";k=" k` and `asset_id =
  H("tzel:asset:" ‖ asset_ref)` (§6.2).

**`POST /vault/register`:** body `(token, k)`. Registers `/asset/<asset_id>`
if absent (idempotent; a different record at the id, and the reserved ids
`0` and all-`0xff`, are refused) and answers the 32-byte `asset_id`.

**`POST /vault/deposit`:** body `(token, k, amount, pkh)`, `amount` being
what the vault actually received, in base units.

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
  `claim[(asset_id, recipient_id)]` is 0 or absent, 404. Otherwise delete
  the claim, `claims_total[asset_id] -= amt`, and answer `amt · 10^k`, the
  base units to pay.
- **Atomicity.** The vault transfers exactly that in the **same**
  operation. If that transfer fails, the caller's frame reverts and
  `TzelJournal` restores the claim (§4.4).

### 5.4 Status codes and gas

| Status | When | Caller sees |
|---|---|---|
| 200 | success; `X-Tezos-Gas-Consumed` set | return data |
| 400 | malformed path, body, header value, amount or depth | catchable revert |
| 403 | non-vault caller on `/vault/*` | catchable revert |
| 404 | TzEL inactive, unknown route, unknown asset, no claim | catchable revert |
| 405 | a method other than GET or POST | catchable revert |
| 429 | `X-Tezos-Gas-Limit` below the route's cost; body `OOG` | catchable revert, the whole limit consumed |
| 500 | storage error, missing required header | block abort (the gateways treat anything but 2xx and 4xx as fatal) |

- **Unit.** TzEL gas is **EVM gas** (`tezosx-types/src/gas.rs`: TzEL and
  EVM gas are one unit). On the wire it is milligas, through
  `Gas::new(x, RuntimeId::Tzel).to_string()`; 1 EVM gas = 22 milligas.
- **Charging.** The route's cost is checked against the limit before any
  write. A failed call other than 429 reports the smaller of the limit and
  `NAC_READ_GAS`.

### 5.5 Reentrancy

- TzEL's `serve` makes **no outgoing calls**. Blueprint operations make no
  NAC: payouts are direct ledger writes (§7.3).
- So no call can re-enter TzEL from TzEL.
- Vaults call tokens before or after their TzEL call (§6). Vault
  reentrancy is the vault's concern: a lock (§6.4, §6.5).

---

## 6. Vaults

Tokens enter and leave TzEL through two vaults: the ERC-20 vault for
ERC-20 tokens of the EVM runtime and the FA2 vault for FA2 tokens of the
Michelson runtime (no FA1.2). Registration is permissionless. The Tezos X
repository has end-to-end tests of both (register, deposit, shield, private
transfer, unshield to a claim, claim payout, and the hostile-token cases of
§6.6).

This section is normative for the vault routes; §4.2 and §5.2–5.3
summarize it.

### 6.1 Placement

Both vaults are ordinary, **non-upgradeable** contracts, installed by the
kernel once TzEL is active (`tzel::install_vaults_if_needed`; the marker
`/tzel/state/config/vaults` makes it once only). They are not enshrined:
their code is visible and auditable, and neither holds tez (they refuse any
amount).

| Vault | Address |
|---|---|
| ERC-20 | `ERC20_VAULT = 0xff00000000000000000000000000000000000020`, in the system range, so it is already refused as a tez recipient (§7.2). Runtime bytecode (`revm/contracts/predeployed/tzel_erc20_vault.sol`) written directly, empty storage (the lock at slot 0 starts unlocked). |
| FA2 | `FA2_VAULT = KT1TFoKCSiXprwLDx6cSsvtZmzuADgbkpkUP`, the KT1 of `BLAKE2b-160("tzel:fa2-vault:v1")` (`ccd3f24c3c3831d80662a2d4d06decac23bb7fba`). No origination produces this hash. Code (`tezosx-tzel-runtime/contracts/fa2_vault.tz`) and storage `Pair "<gateway KT1>" None` written directly. |

TzEL holds both addresses as constants (`asset.rs`) and serves `/vault/*`
only to them (§5.3).

### 6.2 Assets: token reference, exponent, `asset_id`

```text
token_ref   = fa2_ref / erc20_ref
fa2_ref     = "tezos:" KT1 "#" dec_nat        ; KT1 = canonical b58check, dec_nat < 2^256, no leading zeros
erc20_ref   = "ethereum:0x" 40LOWERHEX        ; lowercase only
asset_ref   = token_ref ";k=" dec(k)          ; 0 <= k <= K_MAX = 57
asset_id    = H("tzel:asset:" || UTF8(asset_ref))   ; tzel_core::derive_asset_id
ASSET_TEZ   = 0
```

- **Units.** Notes, pools, supply and claims of an asset count **units** of
  `10^k` base units of the token. A note value is at most `2^64 - 1` units,
  so `k` lets an 18-decimal token carry useful amounts. `K_MAX = 57` keeps
  `(2^64 - 1) · 10^k < 2^256`: a payout in base units never overflows a
  `uint256` or a `nat` as a word.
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
  at the id (a hash collision) is refused, and so are the reserved ids,
  `asset_id = 0` and all-`0xff` (`asset::reserved_asset_id`).

### 6.3 Routes

All three are `POST`, `X-Tezos-Amount: 0`, sender a vault (§6.1). Integers
in answers are 32-byte big-endian words.

| Route | Body from the ERC-20 vault (ABI, exact length) | Body from the FA2 vault (`PACK`, strict) | 200 answer |
|---|---|---|---|
| `/vault/register` | `(address token, uint256 k)` | `Pair token (Pair token_id k)` | the 32-byte `asset_id` |
| `/vault/deposit` | `(address token, uint256 k, uint256 amount, bytes32 pkh)` | `Pair token (Pair token_id (Pair k (Pair amount pkh)))` | `r`, the base units to refund |
| `/vault/claim` | `(address token, uint256 k, address recipient)` | `Pair token (Pair token_id (Pair k recipient))` | `amt · 10^k`, the base units to pay; 404 if no claim |

The packed decoder accepts only the nested-pair form above, canonical
naturals below `2^256`, a KT1 token without entrypoint, an address
recipient without entrypoint and a 32-byte `pkh`; anything else is 400. To
the FA2 vault, TzEL answers `BLAKE2b-256(body) ‖ word`, so that the vault's
callback can tell which request an answer is for (§6.5); the ERC-20 vault
gets the word alone.

- **`deposit`.** TzEL registers the asset if needed, splits `amount = v ·
  10^k + r`, credits pool `(asset_id, pkh)` and `supply[asset_id]` with `v`
  units, and answers `r` (§5.3).
- **`claim`.** TzEL looks up `claim[(asset_id, H(recipient))]`, deletes it,
  subtracts it from `claims_total[asset_id]`, and answers it in base units.
  The vault transfers exactly that to the recipient. Anyone may push a claim
  to its recipient. The vaults' `claimTo` / `%claim_to` (§6.4, §6.5) use
  the same route with the **caller** as the recipient, and pay another
  address.
- **Reads.** `GET /asset/<id>`, `GET /claim/<id>/<recipient_id>`,
  `GET /supply/<id>` and `GET /claims_total/<id>` serve the auditor and the
  wallets (§5.2).

### 6.4 ERC-20 vault (Solidity)

```solidity
function register(address token, uint8 k) external returns (bytes32 assetId);
function deposit(address token, uint8 k, uint256 amount, bytes32 pubkeyHash) external; // nonReentrant
function claim(address token, uint8 k, address recipient) external returns (uint256);  // nonReentrant
function claimTo(address token, uint8 k, address to) external returns (uint256);        // nonReentrant
```

Every function requires `token` to have code and `k <= 57`. Token calls
accept a `true` return or **no return data** and refuse `false` or a
revert.

**`deposit`:** `amount > 0`; `b0 = balanceOf(this)`;
`transferFrom(msg.sender, this, amount)`; `got = balanceOf(this) - b0 > 0`
(the balance delta, not the nominal amount); `r = gateway.call(/vault/deposit,
(token, k, got, pkh))`, `r < got`; if `r > 0`, `transfer(msg.sender, r)`
and a balance check that the vault kept at least `got - r`; emit
`Deposited(token, k, pkh, got - r, r)`.

**`claim`:** `amt = gateway.call(/vault/claim, (token, k, recipient))`;
`transfer(recipient, amt)`; emit `Claimed`. A failing transfer reverts the
frame, and with it the release in TzEL.

**`claimTo`:** for a recipient the token refuses to pay (a blocklist, a
contract it cannot send to), whose claim `claim` could never release. Only
the recipient can redirect its claim: the vault asks TzEL for the claim of
`msg.sender`, then `transfer(to, amt)` (`to` must not be the vault itself);
emit `ClaimedTo(token, k, msg.sender, to, amt)`.

**`register`** calls `/vault/register` and emits `Registered`.

**Atomicity.** TzEL's journal is checkpointed per EVM frame: a revert after
the gateway call rolls TzEL's credit or release back with the frame.

**Lock.** A persistent storage slot (slot 0), not a transient one, so that
the lock is also seen by a frame entered back through another runtime
within the same operation. A token re-entering `deposit`, `claim` or
`claimTo` during its own transfer hits the lock.

### 6.5 FA2 vault (Michelson)

| Entrypoint | Parameter | Behaviour |
|---|---|---|
| `%register` | `pair address (pair nat nat)` (token, token_id, k) | `k <= 57`; the token has an FA2 `%transfer`; gateway `%call` to `/vault/register` with `PACK(param)`, no callback. |
| `%deposit` | `pair address (pair nat (pair nat (pair nat bytes)))` (token, token_id, k, amount, pkh) | Nothing pending, `amount > 0`, `k <= 57`, `SIZE pkh = 32`. Stores the pending deposit and runs the state machine below. |
| `%claim` | `pair address (pair nat (pair nat address))` (token, token_id, k, recipient) | Nothing pending, `k <= 57`. Stores the pending claim with the hash of its body; gateway `%call` to `/vault/claim`, callback `%_claim_cb`. |
| `%claim_to` | `pair address (pair nat (pair nat address))` (token, token_id, k, to) | As `%claim`, for the claim of `SENDER`, paid to `to`: for a recipient the token refuses to pay. Only the recipient can redirect its claim. |
| `%_on_balance` | FA2 `balance_of` answer | `SENDER` = the pending token, exactly one entry for `(SELF_ADDRESS, token_id)`. |
| `%_deposit_cb` | `bytes` | `SENDER` = gateway, deposit pending at stage 2, body `BLAKE2b(request) ‖ r` with the hash the pending deposit expects, `r < got`. |
| `%_claim_cb` | `bytes` | `SENDER` = gateway, claim pending, body `BLAKE2b(request) ‖ amt` with the hash the pending claim expects, `amt > 0`. Clears the pending state, then `token%transfer` from the vault to the payee. |
| `%_finish` | `unit` | `SENDER = SELF_ADDRESS`; fails if anything is still pending. |

Every entrypoint refuses a non-zero amount.

**Storage limit for callers.** TzEL charges the keys a vault call creates
in its state (an asset's record, a pool, a supply) to the gateway's caller
(§5.2), which `octez-client`'s simulation does not see: its storage
estimate is too low and the operation fails. A caller of `%register`,
`%deposit`, `%claim` or `%claim_to` sets the storage limit by hand,
`--storage-limit 2000` (2,000 bytes cover any one vault call; only what is
used is burned), or `"storage-limit": "2000"` on the vault's transfer in
`multiple transfers`. The reference wallet prints its commands so.

**Deposit state machine.** The FA2 vault credits the **balance delta**, like
the ERC-20 vault, through `balance_of` callbacks:

1. stage 0: `balance_of(vault)` → `b0`; emit `token%transfer(depositor →
   vault, amount)` then `balance_of(vault)`;
2. stage 1: `got = balance - b0 > 0`; gateway `%call` to `/vault/deposit`
   with `amount := got`, callback `%_deposit_cb`, the request's hash kept
   as expected;
3. stage 2: `r < got`; if `r = 0` done, else emit `token%transfer(vault →
   depositor, r)` then `balance_of(vault)`;
4. stage 3: require `balance >= b0 + got - r`; done.

`%deposit` and `%claim` emit `%_finish` **last**. Internal operations run
depth-first (the operations an operation emits run before its siblings),
so `%_finish` runs after the whole subtree of the public call and fails the
operation if the state machine did not complete: a token that never calls
back cannot leave the vault locked.

**Atomicity.** The gateway callback is an internal operation of the same
manager operation. A non-2xx answer from TzEL fails the gateway transfer;
any failure in the subtree (token transfer, check, `%_finish`) backtracks
the whole manager operation, and the operation scope covers `/tzel/state`
(§4.4), so TzEL's credit or release is rolled back with it. A failing
claim transfer leaves the claim in place.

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
| Reentrant token | The re-entered call hits the lock (ERC-20: the inner call fails, the outer credits once; FA2: the whole operation fails). |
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
  by the kernel; a kernel that ships new vault code does not install it
  over a state with the `config/vaults` marker. A fix to either needs a
  kernel migration that rewrites the vault's code at its address, keeping
  its storage (the ERC-20 vault's lock, the FA2 vault's gateway and pending
  state) and the tokens it holds, and keeping its requests' bodies and
  answers compatible with the routes. There is no admin path.
- **FA2 callbacks.** The FA2 vault's callbacks check their `SENDER`, the
  pending state, and (for the gateway callbacks) the hash of the request
  they answer, so a callback can only complete the operation that
  requested it.

### 6.7 Trust boundary and invariants

- **Vault power.** A vault can credit any amount of any asset **of its own
  runtime** to any pool; it cannot name the other runtime's assets, because
  TzEL builds the reference from the caller (§6.2). A vault bug could mint
  unbacked notes of its runtime's tokens and drain other holders' claims of
  them. The vaults are the only path for token credits and hold everything
  of their runtime, so their correctness is consensus-critical for token
  assets.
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
  over the `k` of a token. A node SHOULD monitor it.

---

## 7. Unshield recipients

### 7.1 Grammar

```text
recipient   = tez_rcpt / evm_rcpt
tez_rcpt    = "tezos:" b58                       ; tz1 / tz2 / tz3 / tz4 / KT1, canonical b58check
evm_rcpt    = "ethereum:0x" 40LOWERHEX           ; lowercase only; EIP-55 mixed case is REJECTED
recipient_id = H(UTF8(recipient))                ; tzel_core::hash (BLAKE2s-256, 251-bit truncated), unpersonalized
```

(`tezosx-tzel-runtime/src/recipient.rs`, at most `MAX_RECIPIENT_BYTES` =
64 bytes.)

- **No trim.** Whitespace is not trimmed: any byte outside the grammar is
  rejected. Wallets MUST canonicalize before hashing.
- **Domain separation.** The `tezos:` / `ethereum:` prefixes keep these
  strings apart from the retired L1 encoding (spec.md "L1 Withdrawal
  Recipient Encoding"), which had no prefix. That satisfies spec.md's
  "MUST version explicitly". Recipient encoding version 2 is defined by
  this grammar.

### 7.2 Validation

- The grammar is checked with the batch's stateless checks (§3.1 step 3).
  The zone computes `recipient_id` when it rebuilds `outs`.
- **Tez payouts** (`tzel::recipient_refused` and `payout_refusal`) go to
  `tz1`, `tz2` or `tz3` accounts or to EVM accounts only. Refused:
  - every `tz4` (the Michelson runtime does not accept BLS-signed
    operations yet, so the owner could not spend the credit);
  - every `KT1` (crediting a contract without running it is not
    supported);
  - the cross-runtime source address (`NULL_PKH`);
  - EVM precompiles and system addresses: every address below `0x10000`,
    the `0xff…` system range (the gateway, the ERC-20 vault), the Tezos X
    caller address and the rescue guard;
  - a materialized EVM alias of a Michelson account (§7.3);
  - a payout that would overflow the recipient's balance, or a Michelson
    amount outside the mutez range.
- **Token unshields** pay nothing out: they leave a claim (§7.4), whose
  recipient must be in the token's home runtime (§7.4) and is not a vault,
  a vault's alias in the other runtime, a precompile or system address,
  the cross-runtime source or an enshrined contract
  (`tzel::token_recipient_refused`).

The stateless part of these refusals comes before the batch's root is
checked, so no value is lost, but the client has proved for nothing and
spent a one-time key: a wallet should pre-check them.

### 7.3 Tez payout: credit only, no code

1. **Alias recipients.** An EVM recipient is looked up with
   `registry.read_origin`. A materialized alias (`Classification::Alias`)
   is refused: an alias forwarder only forwards when its code runs, and
   this payout runs no code, so crediting it would strand the tez. The
   alias of a Michelson account that is not materialized yet is
   unclassified, hence accepted, as any EVM transfer to it is: nothing is
   stranded, since materialization keeps the balance and the forwarder
   sweeps it to the Michelson account on the next call to the alias. A
   refused member is skipped (§3.1), its nullifiers unspent and no fee
   burned, so the user only re-proves.
2. **Michelson** (`tezos:`, implicit `tz1`, `tz2` or `tz3`):
   `Token::transfer_mutez(AccountsLedger, Giver::Mint(Source::TzelUnshield),
   Receiver::Holder(TezosHolder::Account(contract)), v_pub)`.
3. **EVM** (`ethereum:`): `Token::transfer_wei(block scope,
   Giver::Mint(Source::TzelUnshield), Receiver::Holder(EvmHolder::Account(addr)),
   v_pub × 10^12 wei)`. No call frame, no code, no `receive()`.
4. **Supply.** `supply[TEZ] -= v_pub` (§3.2).

The counterpart burn of the mint is the decrease of TzEL's supply, which
TzEL's own state records (`Source::TzelUnshield` in both ledgers).

### 7.4 Token payout: claims

- **Registered asset.** `asset_pub` must be registered (§6.2); otherwise
  the member is invalid. The reserved ids (§6.2) are invalid too.
- **Home-runtime rule.** `home_runtime(asset_pub)` MUST equal the
  recipient's runtime: an FA2 claim needs a `tezos:` recipient, an ERC-20
  claim an `ethereum:` one. The vault would otherwise have to deliver
  tokens to an alias. Users who want the token in the other runtime move it
  afterwards with the ordinary cross-runtime tools.
- **Recipients refused.** §7.2.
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
  refused, so a release always fits the vault's arithmetic.
- **No tez.** Nothing is credited to the recipient in any ledger; the
  receipt reports the claim `[recipient, amount, asset_id]`. A payout of a
  non-tez asset reaching the tez payout path aborts the block.
- **Redemption.** Anyone may push a claim to its recipient through the
  vault's `claim` (§6.3–6.5), which pays `amt · 10^k` base units. That
  avoids stranding claims of contracts that cannot call the vault.
- **Wallets.** A wallet must derive `asset_id` from `asset_ref` (with `k`),
  allow non-tez unshields, and offer vault `register`/`deposit`/`claim`
  calls. `tzel-wallet` does (`apps/README.md`, "Tokens").

---

## 8. Where the zone lives

Kernel paths are relative to `etherlink/kernel_latest/`.

| Where | What |
|---|---|
| `tezosx-types/src/lib.rs` | `RuntimeId::Tzel = 2`, host `"tzel"`; `canonicalize_native_address` keeps TzEL strings as they are |
| `tezosx-types/src/gas.rs` | TzEL gas is EVM gas |
| `tezosx-tzel-runtime/src/wire.rs` | the wire format (§1) and its bounds |
| `tezosx-tzel-runtime/src/apply.rs` | statements (§1.3), batch checks and application (§1.9, §3) |
| `tezosx-tzel-runtime/src/state.rs`, `store.rs` | the state layout (§4.2), the tree, the root window (§3.4) |
| `tezosx-tzel-runtime/src/asset.rs` | token assets, vault requests, claims (§6, §7.4) |
| `tezosx-tzel-runtime/src/recipient.rs` | the recipient grammar (§7.1) |
| `tezosx-tzel-runtime/src/runtime.rs` | `TzelRuntime`: the routes (§5) and `RuntimeInterface` |
| `tezosx-tzel-runtime/contracts/fa2_vault.tz` | the FA2 vault (§6.5) |
| `revm/contracts/predeployed/tzel_erc20_vault.sol` | the ERC-20 vault (§6.4), installed by `revm/src/precompiles/initializer.rs` |
| `revm/src/precompiles/runtime_gateway.rs`, `tezos_execution/src/enshrined_contracts.rs` | the gateways' TzEL headers (§5.1) |
| `tezosx-journal/src/tzel_journal.rs` | `TzelJournal` (§4.4) |
| `kernel/src/tzel.rs` | activation and vault installation, payload staging, batch application, payouts, receipts, fees, `prevalidate` |
| `kernel/src/chains.rs` | `TezosXTransaction::Tzel`, tag 2, `can_fit_in_reboot`, `apply_transaction` |
| `kernel/src/transaction.rs`, `delayed_inbox.rs` | `TransactionContent::TzelDelayed`, `DelayedTransaction::Tzel`, the forced counters (§2.3) |
| `kernel/src/parsing.rs`, `inbox.rs`, `stage_one.rs`, `tick_model.rs` | the forced lane: parsing, admission, flush, tick reservation (§2.3) |
| `kernel/src/block_in_progress.rs` | `tzel_receipts`, `tzel_staged`, `tzel_staged_bytes`; queued members; the block's gas |
| `kernel/src/state_hash.rs` | `blueprint_hash_with_tzel`, `tzel_state_hash` (§4.5) |
| `kernel/src/evm_node_entrypoint.rs` | `tezosx_tzel_prevalidate`, the sequencer's kernel check (§9.3) |
| `tezosx-tzel-runtime/BATCHES.md` | the design of batches, fees and the tick budget |

**Kernel tick model.** The kernel charges each batch's root verification
its worst-case cost against the run budget (§9.1). The block loop reboots
before any TzEL operation that would not fit the remaining run budget. A
root takes over two thirds of a run, so two roots never share one.

### 8.0 Native verifier substitution (not implemented)

The verifier is ordinary WASM in the kernel and is the reference for
disputes (tezosx.md §6.1). Tick accounting and fees charge the WASM cost
whatever a node runs. Nodes currently run the WASM verifier. A possible
optimisation: put root verification behind one exported, non-inlined WASM
function with a fixed memory contract (it reads only its input range,
writes only its output range, makes no host calls), and let the fast
execution paths of the rollup node and the EVM node replace it with native
leanVM code when a hash of its code matches a known verifier build,
reproducing the same writes and return value. That needs tests that native
and WASM agree on valid, malformed and fuzzed roots, and a decision on what
the code hash covers. A STARK-verification host function in the PVM would
instead be a protocol change.

### 8.1 EVM node (`etherlink/bin_node/lib_dev/`)

| File | What |
|---|---|
| `sequencer_blueprint.ml`, `blueprint_decoder.ml`, `broadcast.ml` | tag `\002` TzEL transactions in v1 blueprints |
| `tzel_pool.ml` | the sequencer's pool of TzEL batches, admission checks, payload store, staging (§2.2, §9.3) |
| `services.ml`, `rpc_encodings.ml` | `tzel_sendRawOperation`, `tzel_getPayload` (§8.2) |
| `evm_context.ml`, `evm_ro_context.ml` | stage payloads before applying a blueprint; an observer fetches missing payloads from its upstream node |
| `block_producer.ml` | at most `MAX_PER_BLUEPRINT` (4) TzEL batches per blueprint, inline batches only in preconfirmed blocks |
| `durable_storage_path.ml` | TzEL's durable paths |

### 8.2 `tzel_*` JSON-RPC

**Implemented.**

| Method | Params | Result |
|---|---|---|
| `tzel_sendRawOperation` | `hex(RLP TzelTx)`, `payload_hex` | `tx_hash`. Both parameters are required. A sequencer with a configured DAL node checks the operation (§9.3) and keeps the payload; another node forwards the call to the node it follows. |
| `tzel_getPayload` | a payload's 64-hex BLAKE2b-256 hash | the payload hex, or null. Not batchable. |

**Planned, not implemented.** Until these exist a client derives
`auth_domain` itself (§10.3), prices the fee from the kernel constants
(for the batch it expects to join, before proving, since the fee is a
public output of the proof; §9.2), and syncs from the receipts in durable
storage (§3.5).

| Method | Params | Result |
|---|---|---|
| `tzel_getConfig` | — | `{auth_domain, program_hashes, tree_depth:48, max_inputs:5, max_batch_members:16, root_window_blocks, vaults{erc20, fa2}, gas{…constants}, wire_version:2}` |
| `tzel_getTreeState` | `block` | `{size, root, frontier:[felt;48]}` |
| `tzel_getCommitments` | `from:u64, limit:u32` | `[{index, cm}]` |
| `tzel_getNotes` | `from:u64, limit:u32` | `[{index, cm, enc:hex, block_number, tx_hash}]` (NoteMemo feed) |
| `tzel_isRootValid` | `root, block` | `{valid, recorded_block}` |
| `tzel_getNullifierStatus` | `[felt]` | `[bool]` |
| `tzel_getPool` | `asset_id, pubkey_hash, block` | amount |
| `tzel_getClaim` | `asset_id, recipient` (string) | amount |
| `tzel_getAsset` | `asset_id` | `{token_ref, home_runtime, supply, claims_total}` |
| `tzel_requiredFee` | `kind, n_inputs, n_members` | `{fee_mutez, gas, base_fee_per_gas}` at the head for a member of a batch of `n_members`, with the mempool margin |
| `tzel_getOperationReceipt` | `tx_hash` (a member's, §1.7) | `TzelReceipt` as JSON or null |

Encodings: felts are 64-hex strings (spec.md "Reference JSON Mapping");
amounts are decimal strings. No method should return a Merkle path for a
given index, because it would reveal which note the wallet owns: wallets
build paths from the commitments and the frontier.

---

## 9. Fees and gas

### 9.1 Gas

The kernel verifies one aggregate root per batch and no user proof, so a
batch's gas is its root's and its members' (`kernel/src/tzel.rs`):

```text
payload_gas(len)  = floor(len / 3) + 1                           // hashing and decoding payload bytes
member_apply_gas  = APPLY_GAS + NOTE_GAS × notes + GAS_PER_INPUT × N    // 100k, 60k, 40k
own(member)       = payload_gas(notes × (32,895 + 8)) + 2 × member_apply_gas
ROOT_COST(root)   = ROOT_VERIFY_GAS + payload_gas(len(root))     // ROOT_VERIFY_GAS = 20,289,320
```

- **Unit.** TzEL gas is EVM gas: 1 TzEL gas = 1 EVM gas = 22 milligas.
- **A member is applied twice**: its state checks on a scratch overlay
  before the root, then for real (§1.9), hence `2 × member_apply_gas`. A
  shield's own gas is 461,936, a two-input transfer's 883,871. `NOTE_GAS`
  covers a note's memo hash, checked twice, its leaf append and its bytes in
  the receipt (3.9e7 ticks measured for the three, 1.5x margin).
- **Root verification is priced at its worst-case WASM cost**, whatever
  verifier a node runs: the WASM verifier is the reference. Measured in PVM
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
  1.4e10 is 6% over the worst found. `ROOT_VERIFY_GAS` prices it at
  `TICKS_PER_GAS` = 983 ticks per gas with a 1.4x margin (1.48x over the
  worst found), plus the decoding of the largest root: 19,939,000 +
  350,320 = 20,289,320 gas, 1.99e10 ticks. A 1.5x margin would leave no
  room in a run for the largest batch's member checks.
- **What the kernel charges.** A batch's run records its payload's gas
  (by the declared length), each member's `member_apply_gas` for its
  checks, `ROOT_VERIFY_GAS` once the root is attempted (valid or not), and
  each member's `member_apply_gas` per application. The block counts, and
  each applied member's receipt reports, its `own` gas and its share of
  `ROOT_COST` (over the members applied). Fees are per member (§9.2).
- **Tick budget.** The per-run budget is `MAX_TICKS` = 30e9
  (`tick_model.rs`), `MAX_TZEL_RUN_GAS` = 30,518,819 gas at 983 ticks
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
  run fits `MAX_TZEL_RUN_GAS`, and `MAX_FORCED_BATCH_GAS` fits it too
  (compile-time assertions).
- **Worst case, not honest roots.** `TICKS_ROOT_VERIFY_WORST` MUST be the
  **worst case over adversarial inputs**, since anyone can make the kernel
  verify a root through the forced lane (§2.3).
- **Throughput.** One batch per run, so up to 16 members per run. Proving a
  1-member root takes about 9 s and 0.9 GB on a desktop CPU.

### 9.2 Required burned fee

```text
base            = sequencer path: the block's base_fee_per_gas (wei/gas)
                  forced admission: the minimum base fee (MINIMUM_BASE_FEE_PER_GAS = 1 gwei
                  unless the EVM world state sets another)
fee(g)          = ceil(g × base / 10^12)                  // mutez; 1 mutez = 10^12 wei
surplus(member) = member.fee - fee(own(member))           // must be >= 0
```

All fees are burned from shielded value, per member; nobody pays for the
batch itself. A user fixes its fee in its signed statement before
aggregation, without knowing the batch it will join, so the rule is one of
**coverage** (`tzel::root_covered`):

- **Admission** (the sequencer's prevalidation, and stage one for a forced
  batch at the minimum base fee): every member pays its own fee, and
  `Σ surplus >= fee(ROOT_COST(root))`: the batch pays its root in full.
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
  the producer-fee note, §1.9).
- **No DA fee on the sequenced path.** The kernel charges no fee per
  blueprint byte for TzEL operations (EVM transactions pay
  `DA_FEE_PER_BYTE`, 4 mutez per byte). A batch member puts at most 640
  bytes in the blueprint; the notes and the root travel in the DAL payload,
  whose publisher pays for it.
- **DAL cost.** The DAL publisher (the aggregator) pays for the payload (L1
  publish operations plus DAL fees) and is paid by the members'
  `producer_fee`.
- **Mempool margin.** The base fee can rise between submission and
  inclusion. Wallets SHOULD pay a margin over the required fee (the
  reference wallet's default is 1.5x).

### 9.3 Sequencer admission

`tzel_sendRawOperation` on the sequencer (`services.ml`,
`send_tzel_operation`, and `Tzel_pool`) runs, cheapest first, and refuses
the submission at the first failure:

1. **Bounds.** The inputs fit `MAX_BATCH_TX_BYTES` and
   `MAX_BATCH_PAYLOAD_BYTES`; the head has TzEL active and takes v1
   blueprints; at most 8 submissions are in their DAL checks and 8 wait
   for the kernel check.
2. **Cheap checks** (`Tzel_pool.precheck`): not already pending; fewer than
   256 operations pending; the batch's shape and stateless rules, as the
   kernel decodes them; page references bounded; **no conflict** with a
   pending operation (a shared nullifier or shield commitment: there is no
   replacement); the payload matches the reference's hash and has the
   batch's shape. An operation whose root the kernel rejected before is
   refused again without re-checking, and the failures of variants naming
   one payload are bounded.
3. **Payload** (`Tzel_pool.check_attested`): §2.2's admission rule on the
   sequencer's DAL node.
4. **Kernel prevalidation** (`tezosx_tzel_prevalidate`, `tzel::prevalidate`),
   one at a time: every rule of §3.1 against the head's state, root
   included, writing nothing; every member must apply, and the fees must
   cover the root in full (§9.2).
5. **Queue.** The operation and its payload are stored on disk; one that
   conflicts with an operation a block included since its check is
   refused. A pending operation is dropped after 1,800 s (its payload's DAL
   slots age).

Forced operations are not among the conflict keys: a pool operation
spending a note a forced one spends is refused by the kernel after the
forced one applies, which only the note's owner can cause.

The endpoint has no per-client limit; a public sequencer should sit behind
a proxy that limits requests per client. TBD: penalising the DAL publishers
of payloads whose roots fail.

---

## 10. Security considerations

### 10.1 Nullifier races and ordering

- Two pending operations that share a nullifier are excluded by the pool
  (§9.3). If both reach a block, the second's member is skipped.
- The sequencer can reorder or censor, but it cannot redirect: the
  sighash binds every output.
- Front-running a shield with a dust deposit only donates to the pool
  (spec.md "Aggregated Deposit Pools").

### 10.2 Root window versus latency and forced inclusion

- `ROOT_WINDOW_BLOCKS`, and the ring under load, must exceed, in wall
  time, the sum of proving and aggregation time, the DAL attestation lag,
  and the sequencer queue.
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
               || TZEL_DEPLOYMENT_SALT(32 B) )        // tzel_core::hash
```

- **How it is fixed.** It is computed and stored at activation (§4.3,
  `tzel::auth_domain`) and never changes: the one-shot rule of spec.md
  "Verifier configuration" becomes a constant of the state.
- **The salt.** `/base/feature_flags/tzel_deployment_salt`, 32 non-zero
  bytes chosen with the installer configuration; TzEL does not activate
  without one. Two deployments with the same chain ids (a clone of a
  network, a fork of its state) would otherwise share an auth domain;
  deployments must pick distinct salts, and a state fork a new one.
  Folding in the rollup's address instead would tell clones apart without
  a salt, but then no proof could be made before the rollup is originated.
- **What it covers.** The circuits fold `auth_domain` into every sighash,
  and the shield's `pubkey_hash` binds it too. So proofs, signatures and
  deposit pools do not transfer between networks or forks with different
  chain ids or salts.
- **Not covered by the circuit:** the `tezos:` / `ethereum:` recipient
  strings. They are network-agnostic, which is harmless once the sighash
  binds `auth_domain`.

### 10.4 Sequencer privacy and timing

- **What the sequencer sees:** the submitting connection, the submission
  time, and the DAL publisher of each payload, an L1 key.
- **Recommendation.** Submit through an aggregator that publishes the DAL
  payload (and earns `producer_fee`), or through the forced path.
- **Leak.** The DAL publisher identity links all operations it publishes.
  Users who self-publish link their own operations to their L1 key.
- **Inclusion timing.** Timing correlates with root choice and with
  deposit-pool shields. Wallets SHOULD pick a root a random number of
  blocks old within the window.

### 10.5 Vault trust boundary

See §6.6 and §6.7. The vaults should be formally reviewed; they are
immutable (§6.6.1).

### 10.6 DAL availability

- **Sequencer path.** The rollup reveals a sequenced batch's payload when
  it builds the block. The sequencer admits only payloads attested and at
  most 2,000 levels old (§2.2), so that the rollup can still reveal them;
  this only bites when the rollup lags a long way behind.
- **Forced path.** The payload is copied at stage one. The user must post
  the delayed message within 2,000 levels of the payload's publication.
- **Delivery to nodes.** The sequencer keeps every admitted payload; an
  observer fetches the payloads it lacks from the node it follows with
  `tzel_getPayload`, checks them against the reference, and stages them
  before applying the block. The rollup node reads the DAL.
- **Archival.** Nodes keep payloads for `tzel_payload_retention_days` (30
  by default). The notes remain in the receipts. Re-executing old blocks
  from scratch needs the payloads from an archive or a DAL archive.

### 10.7 Determinism and divergence

- **Payload availability.** An EVM node fails a block whose payload it
  cannot get, rather than skip it. The rollup, if it found a payload the
  EVM nodes had unavailable, would make that batch invalid where they
  applied it; the sequencer's admission rule (§2.2) exists to prevent
  that.
- **Staging** is in no state hash, so when each side writes it does not
  matter.

### 10.8 Resource exhaustion

- A batch's root is at most `MAX_BATCH_ROOT_BYTES` (1,050,959 B), its
  payload at most `MAX_BATCH_PAYLOAD_BYTES` (1 MiB if forced), and a block
  stages at most 4 MiB of payloads (§1.8, §2.2).
- The forced lane admits at most 6 batches per L1 level, each read within
  stage one's tick reservation (§2.3, §2.5).
- Payout credits cannot overflow: pools, claims and supplies are u128, and
  a payout that would overflow the recipient's balance is refused (§7.2).

### 10.9 Verification ticks and the refutation game

Root verification is the most expensive thing the kernel does, so its
tick cost needs a bound. That bound protects two different things, and
they need different levels of care.

**1. Replay time in the reference interpreter (practical; errors are
tolerable).** In a dispute, the honest node must produce PVM states at
arbitrary ticks inside the disputed `kernel_run`. Fast execution cannot
give intermediate states, so this runs on the reference interpreter, at
about 2M ticks/s.
- The kernel's budget per run, `MAX_TICKS` = 30e9, keeps that replay to
  about 4 hours, against a dispute window of about two weeks.
- An underestimate of the verification cost only lengthens replay. A
  several-fold error stays well inside the window.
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
profile.

**What must hold when the verifier changes.** Any change to leanVM,
`tzel-verifier`, the guest program or the kernel's build profile can move
the cost: the build profile alone moved it 1.6x. Before such a change
ships:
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
| Q1 | **Root ring size.** `ROOT_RING` = 4,096 bounds the window under load to 4,096 tree-changing blocks, about 34 minutes at two blocks a second, against a 24 h `ROOT_WINDOW_BLOCKS` (§3.4). |
| Q2 | **Native verifier substitution** (§8.0): what the code hash covers, and how the known-build list ships with the nodes. |
| Q3 | **Node RPCs.** The read methods of §8.2 are not implemented; wallets read durable storage through a node's private endpoint. |
| Q4 | **DA fee on the sequenced path** (§9.2). |
| Q5 | **Sequencer spam controls**: penalising the DAL publishers of payloads whose roots fail, per-client rate limits (§9.3). |
| Q6 | **tz4 and contract recipients.** Tez unshields to `tz4` wait for the Michelson runtime to accept BLS-signed operations; to `KT1`, for a way to credit a contract (§7.2). |
| Q7 | **Copy cost.** The durable cost of the safe copy of `/tzel/state` each block as the nullifier set grows (§4.1). |
| Q8 | **FA2 tokens with receiver hooks** fail against the FA2 vault (§6.5); FA1.2 is not supported. |

---

## Appendix A. Constants

Values as the zone sets them now (`wire.rs`, `state.rs`, `asset.rs`,
`runtime.rs`, `recipient.rs` of `tezosx-tzel-runtime`, the kernel's
`tzel.rs`, `stage_one.rs` and `tick_model.rs`, and the EVM node's
`tzel_pool.ml`); the zone's code is authoritative.

| Name | Value | Section |
|---|---|---|
| `RuntimeId::Tzel` | 2, host `"tzel"` | §1.1 |
| `TransactionContent::TzelDelayed` RLP tag | 6 (5 among delayed transactions) | §2.3 |
| `MAX_INPUTS` | 5 | §1.3 |
| Tree depth | 48 | §3.3 |
| `TX_VERSION` | 2: every operation a batch | §1.2 |
| `MIN_BATCH_MEMBERS`, `MAX_BATCH_MEMBERS` | 1, 16 | §1.9 |
| `MAX_FORCED_BATCH_MEMBERS` | 4 | §2.3 |
| `MAX_BATCH_SEGMENTS` | 50 | §1.5 |
| `MAX_BATCH_TX_BYTES` | 14,336 (`MAX_TX_BYTES` = 2,048 for a member the kernel queues) | §1.8 |
| `MAX_BATCH_ROOT_BYTES` | 1,050,959 | §1.6 |
| `MAX_BATCH_PAYLOAD_BYTES` | 3,160,847; a forced batch's `MAX_PAYLOAD_BYTES` = 1 MiB | §1.8 |
| `MAX_RECIPIENT_BYTES` | 64 | §7.1 |
| Payloads per block | `MAX_PER_BLUEPRINT` = 4 batches, `MAX_BLOCK_PAYLOAD_BYTES` = 4 MiB | §2.2 |
| Forced batches | `MAX_FORCED_PER_LEVEL` = 6 per L1 level; slots at most `MAX_FORCED_DAL_AGE_LEVELS` = 2,000 levels old; `FORCED_TZEL_PER_FLUSH_RUN` = 16; `TICKS_PER_TZEL_PAYLOAD_BYTE` = 300 | §2.3 |
| `ROOT_WINDOW_BLOCKS`, `ROOT_RING` | 172,800 blocks, 4,096 roots | §3.4 |
| `TICKS_ROOT_VERIFY_WORST`, `ROOT_VERIFY_GAS` | 1.4e10 ticks, 20,289,320 gas | §9.1 |
| `TICKS_PER_GAS`, `MAX_TZEL_RUN_GAS` | 983, 30,518,819 | §9.1 |
| `APPLY_GAS`, `NOTE_GAS`, `GAS_PER_INPUT` | 100k, 60k, 40k gas per application | §9.1 |
| `NAC_DEPOSIT_GAS`, `NAC_READ_GAS` | 30k, 3k gas | §5.2 |
| `NAC_VAULT_REGISTER_GAS`, `NAC_VAULT_DEPOSIT_GAS`, `NAC_VAULT_CLAIM_GAS` | 20k, 40k, 30k gas | §5.2 |
| `STORAGE_COST_PER_BYTE_MUTEZ` | 1 | §5.2 |
| `ERC20_VAULT`, `FA2_VAULT` | `0xff00000000000000000000000000000000000020`, `KT1TFoKCSiXprwLDx6cSsvtZmzuADgbkpkUP` | §6.1 |
| `K_MAX` | 57 | §6.2 |
| Sequencer pool | 256 pending, 1,800 s each; DAL age 2,000 levels | §9.3 |
| `tzel_payload_retention_days` | 30 (node configuration) | §2.4 |
| `TZEL_DEPLOYMENT_SALT` | per network, `/base/feature_flags/tzel_deployment_salt` | §10.3 |
