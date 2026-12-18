# Proof aggregation: batches of zk TzEL transactions

Status: December 2026. The batch format, its verifier and the aggregator are
implemented and tested in this repository. The Tezos X zone does not take
batches yet: its TzEL runtime verifies each transaction's proof alone
(`DirectProofVerifier::validate`).

## Idea

Users prove their transactions in leanVM's zk mode, as for the single-proof
path. An aggregator collects such transactions and proves leanVM aggregation
trees over their proofs. It publishes a batch: the transactions' statements
and the trees' roots. A verifier checks the roots once for the whole batch,
instead of one zk proof per transaction, then applies each member as it
applies a proved transaction alone.

The roots are plain leanVM proofs, not zk: their witness is the users' proofs,
which are public already, and every hint a tree takes is a function of them.
Only the users' proofs are zero-knowledge (`tzel_verifier::ZERO_KNOWLEDGE`).

The code:

| Part | Where |
|---|---|
| Wire format, tree shape, rates, pinned guest IVs | `core/src/batch_wire.rs` |
| Batch verifier | `verifier/src/batch.rs`, and `DirectProofVerifier::validate_aggregate_batch` in `verifier/src/lib.rs` |
| Aggregation guests, compiled and embedded | `verifier/build.rs` |
| Aggregator (library, `tzel-aggregate` binary, examples, tests) | `aggregator/` |
| WASM cost of verifying a batch | `tools/batch-wasm-bench` |

## Rates

Every TzEL user proof is made at rate 1/16 (`tzel_circuit::LOG_INV_RATE` =
`batch_wire::BATCH_USER_LOG_INV_RATE` = 4): leanVM's aggregation leaf admits
zk TzEL children at that rate only (`ZkShapes::TZEL`). The prover app
(`reprove`), and so the wallet, proves at it, and the single-proof verifier
(`ProofBundle::verify`) refuses a proof at any other rate. A proof the zone
accepts alone can therefore always be aggregated.

The tree's own proofs are at rate 1/2 (`BATCH_NODE_LOG_INV_RATE`), except the
root, which is at 1/4 (`BATCH_ROOT_LOG_INV_RATE`) to keep it smaller.

## One root per program

leanVM's trees aggregate proofs of one foreign program: each node's
statement pins that program's IV. TzEL has 11 programs (transfers and
unshields of 1 to 5 inputs, and the shield). So a batch groups its members by
program, in batch order, and carries one root per program its members use, in
the program table's order (`tzel_verifier::programs`): at most 11 roots.

A single root over several programs is in progress in leanVM. When it lands,
a batch will carry one root whatever its mix of programs, and the format's
version will change.

## Tree shape

The shape is fixed (`batch_wire::BATCH_*`). A group of `n` members is cut into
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

A group's root is a plain leanVM proof of the tree's leaf or node guest, on
the 32-byte public input

```text
leaf: H(iv_F ‖ h_in ‖ h_out ‖ F)
node: H(iv_F ‖ iv_L ‖ iv_I ‖ h_in ‖ h_out ‖ F ‖ L ‖ I)
```

where `H` is Keccak-256, and:

- `iv_F = Keccak(ZK_TAG ‖ iv)` is the zk IV of the group's program;
- `iv_L` and `iv_I` are the leaf's and the node's IVs, pinned in
  `batch_wire::BATCH_GUEST_PINS` for programs of `2^14` instructions
  (transfers, unshields) and of `2^15` (the shield);
- `h_in = 0`, and `h_out` is the chain `h_{i+1} = H(h_i ‖ pi_i)` over the
  group's members' public inputs (their sighashes), in order;
- `F`, `L`, `I` are the root's deferred claims on the program's, the leaf's
  and the node's stacked bytecodes: a point and a value, each word 24 bytes,
  zero-padded to a multiple of 16 bytes.

The guests give: every leaf verified its children, zk proofs of the program
named by `iv_F` on the public inputs it chains; every node verified its
children, leaves or nodes of the same guests, chaining them end to end. No
guest checks the value of a deferred claim, so the verifier evaluates each of
the root's claims on its bytecode. A root is accepted only with all of them
evaluated (leanVM's `doc/zk-aggregation.md`, section 2). Without that check a
root is forgeable.

## Wire format

`batch_wire` (magic `TZAB`, version 1), little-endian, every length bounded,
no trailing bytes:

```text
batch   = magic "TZAB" ‖ version u8 (= 1) ‖ n_members u16 ‖ member{n_members} ‖ n_roots u8 ‖ root{n_roots}
member  = n_felts u8 ‖ felt{n_felts}                       felt = 32 bytes
root    = kind u8 ‖ n_inputs u8 ‖ n_claims u8 ‖ claim{n_claims} ‖ proof_len u32 ‖ proof bytes
claim   = n_vars u8 ‖ word{n_vars} (the point) ‖ word (the value)
word    = c0 u64 ‖ c1 u64 ‖ c2 u64                         an element of leanVM's field E
```

A member is a transaction's bootloader-framed output preimage, the statement
the single-proof path parses: `[1, 3 + k, program_hash, k, outputs…]`. It
carries no proof bytes. A root has one claim (a leaf) or three (a node). The
bounds: at most 256 members (`MAX_BATCH_MEMBERS`), 21 felts per member, 11
roots, 32 variables per claim and 1 MiB per root proof. Each value has one
encoding. The decoder checks the format alone; what the values mean is the
verifier's business.

## Verification

`batch::verify_aggregate_batch`:

1. The batch has 1 to 256 members, and each member's preimage parses to a
   statement (program and sighash), as in the single-proof path.
2. The members are grouped by program. The batch must carry exactly one root
   per group, in the program table's order, each naming its group's program.
3. For each group, the root must have 1 claim if the group has at most 16
   members and 3 otherwise; it must verify (`verify_execution`, plain)
   against the leaf or node guest on the statement above; it must be at rate
   1/4; and each deferred claim must hold on its bytecode.
4. It returns each member's statement, in batch order.

`DirectProofVerifier::validate_aggregate_batch` adds the per-member check the
single-proof path makes: each member's preimage names the program hash of
the circuit its operation is for. Batches have no trust-me-bro form.

The guests are compiled at build time (`verifier/build.rs`, through leanVM's
`aggregation::tree::zk_guests`), checked against the pinned IVs, and embedded
prepared and zstd-compressed. The verify path uses leanVM's portable verifier
and `sha3` only, so a wasm32 build pulls in no prover crate.

## Aggregator

`tzel-aggregator` (`aggregator/`):

- `Transaction::from_bundle` takes a proof bundle (the prover app's output)
  and checks it as the zone checks a single proof, rate included.
- `aggregate` groups the transactions by program and proves each group's tree
  (`prove_leaf_zk`, `prove_node_zk`) in the canonical shape;
  `aggregate_to_wire` also encodes the batch.
- `tzel-aggregate aggregate <dir> <out>` aggregates a directory of bundles,
  and `tzel-aggregate verify <batch>` verifies a batch message as the zone
  would.
- `examples/prove_samples` writes sample bundles. `examples/batch_bench`
  measures prove time, sizes and native verification of batches against
  their members' single proofs, and writes the messages that
  `tools/batch-wasm-bench` measures in WASM.

## Applying a batch

These design points carry over from the single-proof path:

- **What a batch attests.** The roots attest only that each member has a
  valid zk proof of its program on its sighash. The zone still runs the state
  checks (root window, nullifiers, fees, pools, `memo_ct_hash`) per member,
  and a member that fails one fails alone: the roots say nothing about state.
  One invalid user proof makes the aggregator unable to prove, so it leaves
  that transaction out (`Transaction::from_bundle` refuses it first).
- **No censorship lever.** The single-proof path stays valid, so an
  aggregator can only add throughput, never gate access.
- **The producer fee is bound at proving time.** The producer-fee note is in
  the sighash and covered by the user's LMS signature, so the user picks
  who is paid when proving. Re-proving for another publisher costs one more
  LM-OTS index; whichever version lands first wins.

## Tests

`aggregator/tests/batch.rs` (about 5 minutes): a mixed batch of 20 (17
two-input transfers under a node root, two unshields and a shield under leaf
roots) round-trips through the wire and `validate_aggregate_batch`. These
are refused: reordered, dropped or added members, altered statements, a
member or root of another program, wrong deferred values and points,
tampered or resized root proofs, swapped roots, roots of another shape or
rate, trailing bytes, and too many or no members. The verifier is checked
against leanVM's `TreeProof::verify_zk`. `core/src/batch_wire.rs` tests the
format's round trip and bounds and the tree's cut.

## Open points

- **The zone does not take batches.** The TzEL runtime has no batch
  operation yet. It needs a message kind, a fee rule for a batch's members,
  and a publisher role (or a sequencer that aggregates).
- **One root per program.** A mixed batch carries up to 11 roots, each
  verified separately, until leanVM's single cross-program root lands.
- **Verification cost.** A batch verifier decompresses and prepares the
  guests' bytecodes (about 5.7 MB each, prepared) on first use.
  `tools/batch-wasm-bench` measures the cold and warm costs in WASM.
