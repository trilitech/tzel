# Proof aggregation: design note and first benchmark

Status: December 2026. Benchmarked, and implemented in the operator and the
standalone kernel behind a feature flag (see Implementation).

## Idea

A DAL publisher (the aggregator) collects `k` user transactions, each with its
zero-knowledge leanVM proof. It proves one leanVM aggregation tree over the `k`
proofs and publishes the tree's root proof plus the `k` transactions' note
data. The kernel verifies the root once against the `k` public statements,
instead of verifying `k` proofs.

leanVM already has aggregation trees (`rec::tree` in the fork): first-level
nodes verify RISC-V leaf proofs, higher nodes verify node proofs, and only
the root is checked natively. It supports zero-knowledge leaves; the fork's
test `a_tree_over_zero_knowledge_leaves_verifies` covers this. The tree need
not be zero knowledge itself: its witness is the leaf proofs, which are
already zero knowledge.

## Benchmark

The bench is `programs/tzel/host/examples/aggregate.rs` in the fork; the WASM
harness is in the scratch tree. It used real TzEL transfer proofs (2 inputs,
distinct witnesses, same public shape, zero knowledge, rate `MIN`), on a
16-core x86 desktop. WASM costs are wasmtime fuel (WASM instructions) in a
`kernel_run` harness built like the TezosX kernel, with the SIMD verifier at
5be051f. For reference, one single-proof verification costs **5.9e8**
instructions (6.3e8 in the worst case found), which the PVM measures at about
4.0e9 ticks (4.33e9 worst), a ratio of about 6.8 ticks per instruction.

| Tree | Leaves `k` | Root size | Prove (desktop) | Root verify, WASM instr. | Per transaction |
|---|---|---|---|---|---|
| one node | 2 | 202 KiB | 0.8 s | 1.9e9 | 9.7e8 |
| one node | 8 | 218 KiB | 3.7 s | 6.2e9 | 7.8e8 |
| 2-to-1, then 4-to-1 | 8 | 202 KiB | 4.0 s | 5.45e9 | 6.8e8 |
| 2-to-1, then 4-to-1 | 32 | 201 KiB | 18 s | 5.45e9 | 1.7e8 |
| single proof (today) | 1 | 445 KiB | 0.22 s | 5.9e8 | 5.9e8 |

The table uses tree rate 2^-2. Rate 2^-3 gives roots of about 169–183 KiB with
the same verify cost, but proves 1.4× slower. Peak prover memory is 6.2 GB for
the one-node k = 8 tree and 1.7 GB for the k = 32 two-level tree.

What the numbers say:

1. **Root verification is constant in `k`** for the two-level tree. At k = 8
   and k = 32 it costs the same 5.45e9 instructions, so the per-transaction
   cost falls as 1/k. Break-even with single proofs is k ≈ 9. At k = 32 the
   per-transaction cost is 3.5× lower, at k = 128 about 14× lower.
2. **The root still costs too much for one kernel run.** 5.45e9 instructions
   is about 3.7e10 PVM ticks at the measured ratio, above the 3e10 budget per
   run. That figure is an estimate; a PVM run would confirm it. It splits into:
   - 1.6e9 to read the root proof;
   - **3.8e9 for `settle`**: the root's verifier evaluates the tree's fixed
     polynomials, including a dense table of 2^23 entries, at a random point.
3. **Tree setup is 1.1e10 instructions** (`Tree::new` builds the node
   circuits). It is deterministic in the tree shape, so it must be done once,
   off the critical path, and its result kept. The dense tables are 64 MiB,
   though, and `settle` reads all of them on every verification.

**Go/no-go:**
- **DAL bytes: go.** See the accounting below.
- **Verification ticks: no-go with the tree verifier as it is,** but there is
  a clear path. Replace `settle`'s dense evaluation with a preprocessed
  commitment to the fixed polynomials, opened by the aggregator's proof. The
  kernel then holds only a small verifying key (the commitment, plus the
  design without its tables), and the root costs about the 1.6e9 read cost,
  about 1.1e10 ticks, which fits in one run with room for two. At k = 32 that
  is about 60 transactions per run instead of 2–3. This is a change to the
  leanVM fork's tree, not to TzEL, and it is the next thing to prototype and
  measure.

## Kernel design points

**a. What aggregation attests.** The root attests only that each leaf proof
is valid for the pinned guest, with the leaf's output digest. Use a tree of
outputs: the root's statement is the digest of the `k` leaf outputs in order,
and the kernel recomputes each leaf output from that transaction's public
statement, as it does today for a single proof. The kernel then runs the
state checks (root window, nullifiers, fees, pools, `memo_ct_hash`) per
transaction and drops failures one by one. A transaction that fails a state
check does not invalidate the root, because the root says nothing about
state. One invalid leaf proof makes the aggregator unable to prove, so a bad
proof can't sink a batch: the aggregator leaves it out. leanVM's claim-set
trees, where any subset of leaves can be combined and declared, are an
alternative if subsets ever need to be re-aggregated without re-proving. They
are not needed for v1.

**b. No censorship lever.** Single-proof submissions and the forced
(delayed-inbox) path stay valid unchanged, so an aggregator can only add
throughput, never gate access.

**c. `producer_fee` is bound to a publisher, at proving time.** The producer
fee is a private note (`cm_4` in transfer, `cm_fee` in unshield,
`cm_producer` in shield) whose owner the user picks when proving. Its
commitment is in the sighash and covered by the user's LMS signature. So the
user picks the aggregator up front, by making the fee note payable to that
aggregator's address.
- **If the aggregator refuses to include the transaction,** the user falls
  back to the single-proof path or the forced path.
- **Re-proving with another publisher costs one more LM-OTS index.** The
  first signed statement stays valid until its nullifiers are spent, so
  whichever version lands first wins.

Decision for v1: keep the binding. This is the relayer model the spec already
recommends (§10.4), and it keeps the fee private. A "whoever includes it gets
paid" fee would need the kernel to know the publisher and to pay a public
amount. That is a protocol change with a privacy cost, and it is not needed
to start.

**d. Leaf shapes.** A tree verifies leaves of one shape: table heights and
rate. The guest is constant-flow, so all transactions of one circuit and one
input count `N` share a shape. Batches are therefore per (circuit, `N`): at
most 1 + 5 + 5 = 11 tree shapes, each with its own verifying key. Still to
check: whether table heights rounded to powers of two merge some values of
`N`. Wallets could also always prove at a few standard shapes.

**e. DAL bytes per transaction.** Notes are 32,895 bytes each, so the floor
is 131.6 KB for a transfer (4 notes), 98.7 KB for a fully-changed unshield
(3 notes) and 65.8 KB for a shield (2 notes).

| | Proof share | Transfer total |
|---|---|---|
| single proof | 445 KiB | ≈ 574 KiB |
| k = 8 | 25 KiB | ≈ 154 KiB (3.7× less) |
| k = 32 | 6.3 KiB | ≈ 135 KiB (4.3× less) |

After aggregation, notes are about 95% of the bytes. The next byte lever is
note size: the two FrodoKEM ciphertexts are about 31 KB of each note's 32.9 KB.

## Implementation (standalone rollup)

The operator and the standalone rollup kernel in this repository aggregate
end to end. The kernel path is behind a cargo feature, off by default,
because a root does not fit one PVM kernel run yet (see Go/no-go).

**Wire.** A new inbox message, `Batch` (tag 7), and a DAL payload kind,
`batch` (tag 5). The wire version is unchanged: the tags are new, and old
messages decode as before.
- `shape`: a *leaf stub*, then `arity_0`, `arity` and the tree rate. A stub
  is a leaf proof cut after the scalars announcing its shape: header,
  length, then `N_TABLES + 1` scalars, a few hundred bytes. leanVM reads a
  leaf shape only from a proof, and a verifier of the root holds no leaf
  proof. A wrong stub only makes the root fail.
- `padding`: a tree takes `arity_0 · arity^d` leaves. The operator repeats
  the last leaf to fill it, and the kernel repeats the last output. The
  repeated transaction is applied once.
- `root`: the tree proof.
- `members`: up to 64 shields, transfers or unshields, each a full message
  whose proof carries its output preimage and no proof bytes.

A batch payload may be up to 12 MiB; single payloads stay at 512 KiB. A
kernel built without aggregation keeps 512 KiB for batches too, so it never
reveals a large payload only to refuse it. A batch member that is itself a
batch is refused before its body is decoded, so decoding never recurses.

**Kernel** (`tzel-rollup-kernel`, feature `aggregation`):
1. Check each member's preimage names its circuit's program.
2. Verify the root once against the members' outputs, padded.
3. Apply each member with the single-proof code, minus the proof check. A
   member that fails a state check gets an error result and the others
   apply. A root that fails rejects the batch whole.
4. The result is `Batch`: one result per member.

A batch counts once for the per-level fee step-up, since it costs one
verification, and each member pays the fee required when the batch starts.
A member paying less fails alone; a member paying more does not cover
another. (A rule on the members' total was tried and dropped: it counted
members that then fail, so a duplicate with an inflated fee field paid for
the rest.) Without the feature, a batch is refused with "proof aggregation
is not enabled".

**Padding** must fill the pinned tree exactly: a batch of `k` members
carries `tree_leaves_for(k) - k`, and the wire refuses more than 128. The
count is checked in 64 bits, since on wasm32 a `usize` sum with an
attacker's padding would wrap.

**Pinned shapes.** A verifier builds a tree only for the pinned one (2-to-1,
then 4-to-1, rate 2^-2) over a canonical leaf shape: the six stubs of
zero-knowledge TzEL proofs at rate `MIN` (heights rounded to powers of two
make the circuits and input counts share six shapes; three witnesses per
configuration gave no other). A batch naming any
other shape is refused before a tree is built, so a submitter cannot make
the kernel build a tree of its choosing. The operator publishes a valid
proof of another shape alone. The stubs are regenerated by the verifier
test `print_canonical_leaf_stubs` when the guest or leanVM changes.

**Operator** (`tzel-operator --aggregate`):
- **Restart without `--aggregate`.** Members an earlier run left queued
  or in a batch are published alone at startup: nothing else would move
  them, and the kernel refuses any it already applied.
- **Admission.** A shield, transfer or unshield goes through the usual fee
  policy (point c), then its proof is verified, so an invalid leaf can't
  make a batch unprovable. It is queued as `pending_batch` under a key
  made of rollup, circuit and leaf stub. Clients see that status as
  `pending_dal`, with `detail` saying it is queued for aggregation, so wallets
  released before aggregation still parse it.
- **Forming batches.** A batcher loop of its own forms the batches that
  are due, holding no lock, so submissions keep flowing and the reconciler
  keeps publishing other submissions to DAL while it proves. The two loops
  write disjoint submissions: the batcher only queued members and the
  batches it creates, the reconciler only submissions past that stage. A key's queue is due once it holds `--aggregate-max-batch`
  transactions (default 32, at most 64) or its oldest has waited
  `--aggregate-max-wait-secs` (default 30; the wallet polls for 180 s).
- **Proving.** The tree is 2-to-1 then 4-to-1 at rate 2^-2, the benchmarked
  one. Trees are built once per shape and kept.
- **Publishing.** The batch is one submission of kind `batch`, published
  through the existing DAL chunking and pointer path.
- **Fallbacks.** A due queue of one is published alone. If proving fails,
  each member is published alone. If the batch's DAL publication fails,
  each member is published alone.
- **Settling.** Members keep their payloads until the rollup shows them
  applied: a shield's client commitment, or a transfer's or unshield's
  nullifiers, in the kernel's durable storage at the rollup node's
  finalized block (`--rollup-node-endpoint`, required with `--aggregate`),
  so an L1 reorganization cannot undo what settled a member. The level is
  read once per tick, and settling stops at the first failed read. A member still
  not applied 10 rollup levels after its batch was first seen on L1 is
  published alone, once: the kernel refused the batch, or the member
  failed a state check (it then fails again alone). Until settled, a
  member reports `attested`; `submitted_to_l1` means applied.
- **Startup.** The kernel writes `/tzel/v1/features/aggregation` when built
  with the feature, and `--aggregate` refuses to start without it.
- **Crashes.** The batch is written before its members are marked, and it
  lists them. On the next tick, a member that a batch lists but that is not
  yet marked joins that batch instead of being batched again; a member whose
  batch is missing is queued again.
- **Status.** A member's `GET` reports its batch's status, chunks and
  operation hash. Clients can't submit a batch.

**Tests.**
- The verifier proves a tree over real transfer proofs and refuses
  reordered, altered, truncated and corrupted inputs.
- The kernel applies a DAL-delivered batch with a real root over the
  checked-in fixture: the first member applies, its duplicate fails alone,
  and an altered member fails the whole batch.
- The operator forms a verified batch from queued fixture transfers, and
  publishes a lone transaction alone after the wait.
- The tests that prove trees run in release builds only:
  `cargo test --release`, plus
  `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true ... --features aggregation
  -- --ignored` for the kernel one.

**Open points** (from the implementation review):
- **Tree builds.** Shapes are pinned, but the kernel still builds the
  pinned tree for every batch (about 1.1e10 instructions, past one run)
  before checking its root, so a batch with a junk root over a canonical
  shape still costs that. Serialized verifying keys (next steps, 3) remove
  it; until then the feature stays off.
- **Fee griefing.** Two cheap private transactions landing just before a
  batch raise the fee its members owe, so minimum-fee members fail; the
  operator then publishes them alone. Paying above the minimum avoids it.
- **Replays.** A replayed batch (an old DAL pointer posted again) is
  refused before its proof is checked: when every member's nullifier is
  spent, its shield applied, or its nullifier count out of range, nothing
  can apply. A batch that mixes one
  fresh member with replayed ones still costs a tree build, like any batch
  with a junk root (first point).

- **Unauthenticated work per batch pointer.** A DAL pointer of kind
  `batch` makes the kernel reveal, hash and decode up to 12 MiB before any
  fee or state check, and it may name slots someone else paid for. This
  adds to the tick budget (first point); a cap per level, or a fee posted
  with the pointer, would bound it.
- **Publication holds the submission lock.** The reconciler holds the
  advance lock for its whole pass, and a batch of 32 transfers is about 35
  DAL chunks published one block at a time, so submit requests wait
  meanwhile. Moving publication out of the lock is a reconciler redesign.
- **Late inclusion.** A batch marked submitted on an unverified
  confirmation whose pointer lands more than `BATCH_SETTLE_LEVELS` later
  has its members published alone as well; the kernel refuses the
  duplicates, so the cost is DAL fees.
- **Wallet pending spends never expire.** A transaction the operator
  accepts but that never applies (a member that fails the fee step-up in
  its batch and again alone) keeps its input notes out of selection until
  the wallet file is edited. A terminal `failed` from the operator is now
  an error, so it records no pending spend; the general case needs an
  expiry in the wallet.

TezosX has no such publisher: there the sequencer takes operations whose
payloads users already put on the DAL. Aggregation there needs a publisher
role, or a sequencer that aggregates, which is a separate design.

## Next steps

1. Prototype the preprocessed commitment for the tree's fixed polynomials in
   the fork. Re-measure root verification. Target: under 1.6e9 instructions.
2. Confirm with a PVM run: ticks for one root, against the 6.8 ratio.
3. Serialize a verifying key so the kernel does not run `Tree::new` (it now
   builds the tree on every batch).
4. Then turn on the kernel's `aggregation` feature, and re-tune the fee
   curve for batches.
