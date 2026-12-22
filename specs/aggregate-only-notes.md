# Aggregate-only zone: interface notes

Status: interface notes for wallets, aggregators and the specs' rewrite.
The Tezos X zone verifies **aggregate roots only**: it never verifies a
user's zk proof. A lone operation is a batch of one member under a root that
an aggregator (possibly the user) made over its one proof. These notes give
what a client must produce; the zone's `tezosx-tzel-runtime/BATCHES.md` (in
the Tezos X repository) explains the design.

Values below are those of the zone built against this branch
(`tzel-verifier` linked with `default-features = false`, i.e. without the
`single-proof` feature).

## 1. Wire format

### Operation (`TzelTx`), `TX_VERSION = 2`

RLP, canonical (minimal big-endian integers, the empty string for 0, no
leading zeros, exact list lengths). Felts are 32-byte strings.

```text
tx          = [version, batch, payload_ref]           version = 2 (0x02)
batch       = [3, [member_1, ..., member_n]]          1 <= n <= 16
member      = shield | transfer | unshield
shield      = [0, asset_id, pubkey_hash, v, fee, producer_fee,
               cm_new, cm_producer, mh_new, mh_producer]
transfer    = [1, root, [nf_1..nf_k], fee, [cm_1..cm_4], [mh_1..mh_4]]   1 <= k <= 5
unshield    = [2, root, [nf_1..nf_k], v_pub, asset_pub, fee, recipient,
               cm_c1, mh_c1, cm_c2, mh_c2, cm_fee, mh_fee]               1 <= k <= 5
payload_ref = [0, [segment_1..segment_s], payload_len, payload_hash]
segment     = [published_level, slot_index, first_page, page_count]
```

- `version` 1 (lone operations with a single proof under a `TZELPAY1`
  payload) is retired: refused. A shield, transfer or unshield at the top
  level is refused ("a lone operation is not accepted: send it as a batch of
  one"). A batch is never a member.
- Integers: `v`, `fee`, `producer_fee`, `v_pub` u64; `published_level` u32
  at most `i32::MAX`; `slot_index` u8; `first_page`, `page_count` u16,
  `page_count >= 1`; `payload_len` u32, `1 <= payload_len`.
- `recipient` is UTF-8, `"tezos:<tz1|tz2|tz3|tz4|KT1>"` or
  `"ethereum:0x<40 hex>"`.
- `payload_hash` is BLAKE2b-256 of the payload bytes.
- Bounds: the whole `tx` at most `MAX_BATCH_TX_BYTES = 4096 + 640 * 16 =
  14,336` bytes; at most `MAX_BATCH_SEGMENTS` segments (2 per 126,944-byte
  slot of the largest payload); `payload_len <= MAX_BATCH_PAYLOAD_BYTES`
  (below). No two members share a nullifier or a shield commitment.
- The operation's hash, which names it in the pool and blocks, is
  `keccak256(tx)`. A forced one is named by its delayed-inbox hash (§3).
  Member `i`'s receipt is named `keccak256(batch_hash ‖ u16_be(i))`.

### Payload (`TzelBatchPayload`), published on the DAL

```text
payload = RLP ["TZELBAT1", root, [notes_1, ..., notes_n]]
notes_i = [note, ...]     member i's published notes (32,895 bytes each)
```

- `root` is the batch message of `tzel_core::batch_wire` without its 7-byte
  header (`"TZAB"`, version 3, `n` as u16 little-endian): the root section,
  at most `MAX_BATCH_ROOT_BYTES` (1,050,959) bytes, non-empty. About 215 KB
  for one member, 252 KB for sixteen.
- Notes, per member, in this order and number: a shield `[cm_new note,
  cm_producer note]`; a transfer its four outputs in `cms` order; an
  unshield its change notes (`cm_c1`, then `cm_c2`, each only if non-zero)
  then its fee note. A note is the `PublishedNote` encoding (commitment then
  encrypted note); its commitment and memo hash must be the member's.
- The payload is published over the segments of `payload_ref`, in order,
  each segment `page_count` whole pages from `first_page` of the slot, the
  last page of the payload zero-padded; `payload_len` is the exact byte
  length.

## 2. Fees

All fees are burned from shielded value, in mutez, per member; nobody pays
for the batch itself. With `base_fee` the block's base fee in wei per gas:

```text
fee(g)            = ceil(g * base_fee / 10^12)                  mutez
payload_gas(len)  = floor(len / 3) + 1
member_apply_gas  = 100,000 + 60,000 * notes + 40,000 * inputs
own(member)       = payload_gas(notes * (32,895 + 8)) + 2 * member_apply_gas
surplus(member)   = member.fee - fee(own(member))                (must be >= 0)
ROOT_COST(root)   = ROOT_VERIFY_GAS + payload_gas(len(root))
ROOT_VERIFY_GAS   = 20,289,320
```

- **Admission** (the sequencer's `tzel_sendRawOperation`, and stage one for
  a forced batch at the minimum base fee): every member pays its own fee,
  and `sum(surplus) >= fee(ROOT_COST(root))`.
- **Application**: the root is verified only if the members that still
  apply then have `4 * sum(surplus) >= 3 * fee(ROOT_COST(root))`; else the
  batch is invalid and nothing applies. A member that no longer applies
  (its note spent meanwhile, say) is skipped and burns nothing.
- A member's receipt reports `own + its share of ROOT_COST` as gas.
- A user's fee is fixed in its signed statement before aggregation, so a
  wallet pays for the batch it expects: alone, `fee >= fee(own) +
  fee(ROOT_COST)`; in a batch of `n`, about `fee(own) + fee(ROOT_COST) / n`.
  At 1 gwei, a two-input transfer (four notes, `own` 883,871 gas) pays
  21,246 mutez alone, 11,067 in a batch of 2, 5,976 of 4, 2,158 of 16; a
  shield (`own` 461,936) 20,824 alone.

## 3. Forcing a batch through the L1 delayed bridge

A censored user forces a batch of at most **4 members** whose payload is at
most **1 MiB** (`MAX_PAYLOAD_BYTES`, 1,048,576 bytes), published on the DAL.

**L1 call.** The rollup's delayed transaction bridge
(`chunked_delayed_transaction_bridge`), default entrypoint, parameter
`pair (address %evm_rollup) (bytes %transaction)`, with at least 1 tez
(burned):

```text
octez-client transfer 1 from <source> to <delayed bridge KT1> \
  --arg 'Pair "<sr1 rollup address>" 0x02<tx hex>' --burn-cap 1
```

`transaction` is `0x02` (the TzEL runtime tag) followed by the `tx` bytes of
§1. The bridge sends the rollup an announcement `0x00 ‖ bytes(n_chunks)`
(the nat as Michelson `BYTES`, big-endian minimal) then `n_chunks` messages
`0x01 ‖ chunk` of 4,000 bytes (the last shorter), all as
`Left (Right bytes)` of the rollup's type, in one L1 operation. The kernel
concatenates the chunks; the forced batch's hash is
`keccak256(0x02 ‖ tx)`.

**Admission (stage one).** The message is kept only if, in this order:

1. TzEL has been activated; the bytes decode as §1 (version 2, a batch);
2. the batch has at most 4 members and declares `payload_len <= 1 MiB`;
3. no pending forced batch has its hash, and fewer than 6 forced batches
   were admitted at this L1 level (`MAX_FORCED_PER_LEVEL`);
4. every DAL slot it names was published after the rollup's origination and
   at most 2,000 L1 levels before the current one;
5. every member pays its own fee and the members' surpluses cover a root at
   the minimum base fee (§2, the root's bytes not yet counted);
6. every unshield's recipient can be paid (not a vault, a precompile, a
   system address; tez to a payable account kind);
7. its payload reveals, matches its length and hash, decodes, fits the
   members (notes, the root's shape for `n` members) and the members' fees
   cover the root at its actual length.

Stage one does not verify the root. A batch kept and later refused at its
root (or skipped members) still used its slot of the level's quota.

**Inclusion.** The sequencer must include it; after the delayed-inbox
timeout the kernel flushes it into a forced blueprint. Each forced batch is
applied in a kernel run of its own, members included, and any past note
tree root is accepted for it (not only the sequencer's window).

## 4. Payload and block limits

| Limit | Value |
|---|---|
| Members per batch | 1 to 16 |
| Members per forced batch | 1 to 4 |
| Batch payload (`MAX_BATCH_PAYLOAD_BYTES`) | 16 × 4 × 32,903 + 1,050,959 + 4,096 = 3,160,847 bytes |
| Forced batch payload | 1,048,576 bytes |
| Root section (`MAX_BATCH_ROOT_BYTES`) | 1,050,959 bytes |
| Batch operation (`MAX_BATCH_TX_BYTES`) | 14,336 bytes |
| Sequenced batches per block (`MAX_PER_BLUEPRINT`) | 4; further ones invalid, unread |
| Payload bytes per block (`MAX_BLOCK_PAYLOAD_BYTES`), by declared length | 4 MiB; a batch past it is invalid, unread |
| Forced batches admitted per L1 level | 6 |

A batch is applied whole in its root's kernel run, and may then be
preconfirmed, when `payload_gas(payload_len) + ROOT_VERIFY_GAS + 2 *
sum(member_apply_gas) <= 30,518,819`: every batch of light members is, a
batch of sixteen five-input transfers is not (its members are applied in
the runs after, in a blueprint of its own).

## 5. A batch of one with `tzel-aggregator`

1. Prove the operation as before: a zk proof at rate 1/16
   (`batch_wire::BATCH_USER_LOG_INV_RATE`), as the prover app's
   `ProofBundle`, with the fee of §2 in its statement.
2. Aggregate it alone:

   ```rust
   use tzel_aggregator::{aggregate_to_wire, Transaction};
   let tx = Transaction::from_bundle(&bundle)?;          // checks the proof
   let (wire, _members, _report) = aggregate_to_wire(&[tx])?;
   let root = wire[7..].to_vec();                        // drop "TZAB", 3, n (u16 LE)
   ```

   or `tzel-aggregate aggregate <dir with the bundle> <out>`, whose `<out>`
   is `wire`. Proving the root takes 4 to 7 s on a laptop. Optionally check
   it with `tzel_verifier::batch::verify_aggregate_batch_bytes(&[bundle
   output preimage], &wire)`.
3. Build the payload `RLP ["TZELBAT1", root, [[the operation's notes]]]`,
   publish it on the DAL, and build `tx = [2, [3, [operation]], payload_ref]`
   over the published segments.
4. Submit it with the EVM node's JSON-RPC `tzel_sendRawOperation`, params
   `["0x<tx hex>", "0x<payload hex>"]` (it returns `keccak256(tx)`), or
   force it (§3) if it has at most 4 members and its payload at most 1 MiB,
   which an honest batch of one always meets.

Several users' proofs go the same way, `aggregate_to_wire(&[tx_1, ...,
tx_n])` in member order, `notes` in the same order.
