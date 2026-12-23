# Proof aggregation: batches of zk TzEL transactions

Status: December 2026. The batch format, its verifier and the aggregator are
implemented and tested in this repository, and the Tezos X zone takes
batches only: a batch operation (tag 3) of 1 to 16 members carries their
public values, and its DAL payload carries one root over them, which the
zone's runtime verifies once (`verify_batch_root`, through
`validate_aggregate_batch`) before applying the members ("Batches in the
zone" below). The zone verifies no user proof: a lone operation is a batch
of one.

## Idea

Users prove their transactions in leanVM's zk mode. An aggregator collects
such transactions and proves one leanVM mixed aggregation tree over their
proofs, whatever their programs. It publishes a batch: the transactions'
operations and the tree's root. A verifier rebuilds each transaction's
statement from its operation and checks the root once against all of them,
instead of one zk proof per transaction, then applies each member.

The zone verifies roots only. A user who wants no aggregator aggregates its
own proof alone: a 1-member tree is a leaf root like any other, about
216 KB, proved in about 9 s and 0.9 GB on a desktop CPU (the zone's
fees and limits for batches are in `specs/tezosx-detailed.md` §1.9 and §9).

The root is a plain leanVM proof, not zk: their witness is the users' proofs,
which are public already, and every hint a tree takes is a function of them.
Only the users' proofs are zero-knowledge (`tzel_verifier::ZERO_KNOWLEDGE`).

The code:

| Part | Where |
|---|---|
| Wire format, tree shape, rates, program table size, pinned guest IVs | `core/src/batch_wire.rs` |
| Batch verifier | `verifier/src/batch.rs`, and `DirectProofVerifier::validate_aggregate_batch` in `verifier/src/lib.rs` |
| Programs padded to `2^15`, aggregation guests, compiled and embedded | `verifier/build.rs`, `circuit::compile` |
| Aggregator (library, `tzel-aggregate` binary, examples, tests) | `aggregator/` |
| WASM cost of verifying a batch | `tools/batch-wasm-bench` |

## Rates

Every TzEL user proof is made at rate 1/16 (`tzel_circuit::LOG_INV_RATE` =
`batch_wire::BATCH_USER_LOG_INV_RATE` = 4): leanVM's aggregation leaf admits
zk TzEL children at that rate only (`ZkShapes::TZEL`). The prover app
(`reprove`), and so the wallet, proves at it, and the single-proof verifier
(`ProofBundle::verify`, which wallets and aggregators run on a user's proof;
the zone does not) refuses a proof at any other rate. A proof it accepts can
therefore always be aggregated.

The tree's own proofs are at rate 1/2 (`BATCH_NODE_LOG_INV_RATE`), except the
root, which is at 1/4 (`BATCH_ROOT_LOG_INV_RATE`) to keep it smaller.

A leanVM proof announces its rate in its header (its eighth scalar, after the
memory's log size and the six tables' row counts), which both verifiers read
before running leanVM's verifier (`tzel_verifier::announced_log_inv_rate`): a
user proof or a root at another rate is refused without being verified, in
well under a millisecond. The rate in the verified summary is checked again
after verification.

## One root per batch

leanVM's mixed trees (`aggregation::tree::mixed`, its `doc/zk-aggregation.md`
section 2.1) aggregate zk proofs of up to 16 programs of one bytecode size in
one tree. A batch carries one root over all its members, in batch order,
whatever its mix of programs.

**Padding.** A mixed leaf verifies children of one bytecode size, so every
TzEL program is compiled padded to `2^15` instructions, the shield's own size
(`zkdsl_compiler::compile_padded`, in `circuit::compile` and in
`verifier/build.rs`; `tzel_circuit::PROGRAM_LOG_SIZE`, leanVM's `TZEL_KBC`).
The padding changes the transfers' and unshields' bytecodes and so their IVs,
and with them the program hashes `ProgramHashes::leanvm` pins (the padding
left the shield's unchanged; the shield's hash changed later, when the
Shield gained its in-guest range check of its amounts). Their in-guest cost
and their zk proofs' sizes stay as they were.

**The program table.** The tree's statements carry a fixed table of 16 slots
(`batch_wire::BATCH_TABLE_SLOTS`): slot `j < 11` holds the zk IV of the
verifier's `j`-th program (`tzel_verifier::programs::program_table`: transfers
of 1 to 5 inputs in slots 0 to 4, unshields of 1 to 5 in slots 5 to 9, the
shield in slot 10), the other slots zero. The build checks the 11 programs'
IVs are distinct. The aggregator builds the same table
(`ProgramTable::new` over the programs in that order) and gives each child its
program's slot; the verifier takes each member's slot from the program its
preimage names, never from the aggregator.

**One claim on a table polynomial.** A child of slot `j` defers a claim on its
program's stacked bytecode `B_j`; the mixed leaf restates it as a claim on
`P(b, x) = Σ_j eq(b, j) B_j(x)` (`b` the slot's 4 bits, `B_j = 0` for an unused
slot), so the claims of every program batch into one. The root carries one
claim on `P`, of `4 + 15 + 4 = 23` variables, whatever the mix.

## Tree shape

The shape is fixed (`batch_wire::BATCH_*`). A batch of `n` members is cut into
`ceil(n / 16)` leaves of consecutive members, their sizes differing by at
most one (`balanced_chunks`). While a level has more than one proof, it is cut
the same way into nodes of at most 16 children. The last level's one proof is
the root: a leaf if `n <= 16` (`root_is_leaf`), a node otherwise.

Below the root the shape is not visible to a verifier, and soundness does not
rest on it: every leaf and node guest checks its children whatever their
number (1 to 16 for a leaf, 2 to 16 for a node) and rate. The verifier checks
only what it can see: whether the root is a leaf or a node, and the root's
rate.

## Statement

The root is a plain leanVM proof of the mixed tree's leaf or node guest, on
the 32-byte public input

```text
leaf: H(T ‖ h_in ‖ h_out ‖ F)
node: H(T ‖ iv_L ‖ iv_I ‖ h_in ‖ h_out ‖ F ‖ L ‖ I)
```

where `H` is Keccak-256, and:

- `T = H(zkiv_0 ‖ … ‖ zkiv_15)` is the program table's digest, `zkiv_j =
  Keccak(ZK_TAG ‖ iv_j)` the zk IV of slot `j`'s program and 32 zero bytes for
  an unused slot;
- `iv_L` and `iv_I` are the mixed leaf's and node's IVs, pinned in
  `batch_wire::BATCH_GUEST_PINS` (one pair, for programs of `2^15`
  instructions);
- `h_in = 0`, and `h_out` is the chain `h_{i+1} = H(h_i ‖ zkiv_{s_i} ‖ pi_i)`
  over all the members in batch order, `s_i` the slot of member `i`'s program
  and `pi_i` its sighash;
- `F` is the root's deferred claim on `P`, and `L`, `I` its claims on the
  leaf's and the node's stacked bytecodes: a point and a value, each word 24
  bytes, zero-padded to a multiple of 16 bytes.

The guests give: every leaf verified each child, a zk proof of the program in
the slot its bits name, under that slot's IV, on the public input it chains
with that IV; every node verified its children, leaves or nodes of the same
guests under the same table, chaining them end to end. So the chain binds each
member's program as well as its sighash and its place: swapping two members,
of one program or of two, or relabelling one, changes `h_out`. No guest checks
the value of a deferred claim, so the verifier evaluates each of the root's
claims. A root is accepted only with all of them evaluated (leanVM's
`doc/zk-aggregation.md`, sections 2 and 2.1). Without that check a root is
forgeable.

## Wire format

`batch_wire` (magic `TZAB`, version 3), little-endian, every length bounded,
no trailing bytes:

```text
batch   = magic "TZAB" ‖ version u8 (= 3) ‖ n_members u16 ‖ root
root    = claim{n_claims} ‖ proof_len u32 ‖ proof bytes
claim   = n_vars u8 ‖ word{n_vars} (the point) ‖ word (the value)
word    = c0 u64 ‖ c1 u64 ‖ c2 u64                         an element of leanVM's field E
```

The message carries the root and the number of members, nothing else. The
members' statements (each a transaction's bootloader-framed output preimage,
`[1, 3 + k, program_hash, k, outputs…]`) are not on the wire: the verifier's
caller rebuilds each one from the public values of the operation it is about to
apply, and the root is checked against those.
A zone payload carries the `root` section alone (`encode_batch_root`,
`decode_batch_root`) beside its members' operations, which give `n_members`.
`n_claims` is not on the wire: the tree's shape fixes it, 1 (a leaf root) if
`n_members <= 16` and 3 (a node root) otherwise. The bounds: at most 256
members (`MAX_BATCH_MEMBERS`), 32 variables per claim and 1 MiB for the root
proof. Each value has one encoding. The decoder checks the format alone; what
the values mean is the verifier's business.

Version 1 carried one root per program, each prefixed by its program
(`kind ‖ n_inputs`) and its claim count, after an `n_roots` byte. Version 2
carried the members' output preimages (`n_felts u8 ‖ felt{n_felts}` each)
before the root, and the verifier checked the root against those: nothing tied
them to the operations the zone applied, so a caller that did not rebuild them
itself could apply operations other than the ones the root proves. Version 3
drops them, and the verifier only takes them from its caller. Rebuilding them
is cheap (the operation carries every public value) and keeping them on the
wire beside the operations would have carried each statement twice and still
required an equality check against the operations.

An aggregator also hands out the member list it proved, in order
(`encode_member_list`: `n_members u16 ‖ (n_felts u8 ‖ felt{n_felts})*`, at
most 21 felts per member), so its caller can check the batch is the one it
asked for. A member list is never consensus data.

## Verification

`batch::verify_aggregate_batch(expected, root)`, `expected` the members'
output preimages as the caller built them from the operations, in batch order:

1. The batch has 1 to 256 members, and each expected preimage parses to a
   statement (program and sighash), as for a single proof. Each member's
   slot is its program's place in the table.
2. The root must have 1 claim if the batch has at most 16 members and 3
   otherwise.
3. The root's header must announce rate 1/4 (checked before the guests are
   loaded); the root must verify (`verify_execution`, plain) against the leaf
   or node guest on the statement above, `h_out` computed from the expected
   statements, and its summary's rate be 1/4.
4. Then the deferred claims: `F` must have 23 variables, the slot's 4 bits `b`
   then `x`, and its value must be `Σ_j eq(b, j)·B_j(x)` over the 11 programs
   (`Bytecode::evaluate_many`, every program at `x` at once; `eq(b, j) =
   Π_k (b_k if bit k of j is set, else 1 + b_k)`); `L` and `I` must hold on the
   guests' bytecodes.
5. It returns each member's statement, in batch order.

`batch::verify_aggregate_batch_bytes(expected, message)` decodes a message
and requires its member count to be `expected.len()`.

`DirectProofVerifier::validate_aggregate_batch(expected, circuits, root)` is
the zone's entry point. It adds the per-member check a single proof's
verification makes: each expected preimage names the program hash of the circuit its
operation is for. Batches have no unverified form.

The guests are compiled at build time (`verifier/build.rs`, through leanVM's
`aggregation::tree::mixed::mixed_guests`), checked against the pinned IVs, and
embedded prepared and zstd-compressed. Each embedded bytecode, the programs'
and the guests', is read back at build time and checked against the compiled
one: its IV recomputed from the bytecode, and its value at a point, since
`Bytecode::from_prepared` trusts the IV stored beside the blocks. The verify path uses leanVM's portable verifier
and `sha3` only, so a wasm32 build pulls in no prover crate.

## Aggregator

`tzel-aggregator` (`aggregator/`):

- `Transaction::from_bundle` takes a proof bundle (the prover app's output)
  and checks it with the single-proof verifier, rate included.
- `aggregate` proves one mixed tree over the transactions in batch order
  (`program_table`, then `prove_leaf_mixed` with each child's slot,
  `prove_node_mixed`) in the canonical shape, and returns a `Batch`: the root
  and, separately, the members' output preimages it was proved over;
  `aggregate_to_wire` also encodes the message (`Batch::to_wire`, the root
  alone) and the member list (`Batch::members_to_wire`).
- `tzel-aggregate aggregate <dir> <out>` aggregates a directory of bundles
  into `<out>` (the message) and `<out>.members` (the member list), and
  `tzel-aggregate verify <batch> <members>` verifies a message's root against
  a member list, as the zone verifies it against the operations.
- `examples/prove_samples` writes sample bundles. `examples/batch_bench`
  measures prove time, sizes and native verification of batches against
  their members' single proofs, and writes the messages that
  `tools/batch-wasm-bench` measures in WASM.

## Applying a batch

Design points:

- **What a batch attests.** The roots attest only that each member has a
  valid zk proof of its program on its sighash. The zone still runs the state
  checks (root window, nullifiers, fees, pools, `memo_ct_hash`) per member,
  and a member that fails one fails alone: the roots say nothing about state.
  One invalid user proof makes the aggregator unable to prove, so it leaves
  that transaction out (`Transaction::from_bundle` refuses it first).
- **No censorship lever.** Anyone can aggregate: a user aggregates its own
  proof alone as a batch of one, and can force it through the delayed
  inbox (`specs/tezosx-detailed.md` §2.3), so an aggregator can only lower
  fees and add throughput, never gate access.
- **The producer fee is bound at proving time.** The producer-fee note is in
  the sighash and covered by the user's LMS signature, so the user picks
  who is paid when proving. Re-proving for another publisher costs one more
  LM-OTS index; whichever version lands first wins.

## Tests

`aggregator/tests/batch.rs` (about 6 minutes on a loaded box): a mixed batch of 20 of four
programs, interleaved (16 two-input transfers, two unshields, a shield, a
one-input transfer: a node root over two leaves), and one of 4 (a leaf root),
round-trip through the wire and `validate_aggregate_batch`. These are refused:
a valid root checked against expected members that differ from the proved ones
in any one public output,
members of one program or of two swapped, dropped or added members, altered
statements, each member relabelled to every other slot (used, unused and past
the table), a member of another program, each claim's value and coordinates
(the slot bits included) and length, tampered or resized root proofs, a leaf's
claims on a node root and a node's on a leaf, a root over a prefix of its
members, roots of another shape, rate or table (the programs reordered; ten
programs only), trailing bytes, a message over another number of members than
expected, and too many or no members. The verifier is
checked against leanVM's `TreeProof::verify_mixed`, table digest and slot IVs
included. `verifier/src/batch.rs` checks the table, the slots' bytecodes
against the compiled programs and claims of any length;
`core/src/batch_wire.rs` the format's round trip and bounds and the tree's
cut.

## Open points

- **Batches in the zone (built).** The Tezos X runtime
  (`tezosx-tzel-runtime`) takes a batch operation, `[3, members]`, each
  member a shield, transfer or unshield; it takes no other operation. Its
  DAL payload (`"TZELBAT1"`) carries the root section and each member's
  notes. The runtime rebuilds each member's statement from the member's
  operation and verifies the root against those with
  `validate_aggregate_batch` (`verify_batch_root`), once per batch, then
  applies the members (in the root's run when the batch is small enough,
  else in the runs that follow). A batch has 1 to 16 members (4 if forced
  through the delayed inbox). Each member pays its own gas, and the members
  together pay the root's verification (20,289,320 gas, from a worst case
  of 1.4e10 PVM ticks): for a two-input transfer at 1 gwei, 21,246 mutez
  alone, 11,067 / 5,976 / 2,158 mutez each in a batch of 2 / 4 / 16
  (`specs/tezosx-detailed.md` §9). Who aggregates (a publisher role, or the
  sequencer) is still open.
- **The table is fixed.** Adding a program, or changing one, changes the
  table's digest, the pinned program hashes and the batch format's meaning: a
  version bump. The table has 5 free slots.
- **Verification cost.** A batch verifier decompresses and prepares the
  guests' bytecodes (about 5.7 MB each, prepared) and the 11 programs' on
  first use. `tools/batch-wasm-bench` measures the cold and warm costs in
  WASM (December 2026, at TzEL e8bfdd5, before the Shield's range check:
  leanVM 1f341ba878, and the same on 5306b7e6e2 on upstream ce9d18fe26; not
  re-measured on 8b31aa7fd4): a mixed batch of 4 or 16 (a leaf root) takes 1.77e9 /
  1.79e9 instructions cold and 9.0e8 / 9.2e8 warm; of 64 (a node root) 2.15e9
  cold and 1.29e9 warm, whatever its mix of programs. A single proof takes
  about 5.4e8 to 5.6e8. The root is about 216 KB for one member and 252 KB
  for sixteen. In the zone's kernel, cold, an honest root takes about
  1.25e10 to 1.30e10 PVM ticks and the worst adversarial root found
  1.321e10 (`specs/tezosx-detailed.md` §9.1).
