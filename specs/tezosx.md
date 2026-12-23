# TzEL as a Tezos X runtime (draft)

Status: high-level design, decisions recorded below (2026-12-03), with the
implementation status updated in December 2026. The detailed design is
`tezosx-detailed.md`. The runtime is implemented on top of Tezos X master in
the Tezos X repository, tokens and batches included; where the two differ,
the implementation and `aggregation.md` are current.

## Summary

TzEL becomes a third Tezos X runtime, `tzel`, next to the EVM and Michelson
runtimes. Its state is the shielded pool: note tree, roots, nullifiers and
deposit pools.

- **Proof-carrying operations.** Shield, transfer and unshield arrive as a new
  kind of blueprint transaction. They carry no signer, because a public signer
  paying gas would link the operation to an account.
- **Moving value.** Value enters through NAC (Native Atomic Composability)
  calls into `http://tzel/...`. It leaves when an unshield pays any Tezos X
  address in either runtime.
- **What stays the same.** The note format, keys, LMS authorization and
  wallet cryptography carry over. Two binding rules change outside the
  proof: asset identifiers (§2) and the unshield recipient (§3). Neither is
  computed inside the circuit, which takes both as opaque public values
  (confirmed, `tezosx-detailed.md` F1). The circuits themselves have since
  moved to a zkDSL guest on leanVM with Keccak-256 statement hashes and zk
  proofs, for reasons of their own, with new program hashes.

**Why a runtime and not an enshrined contract or precompile.** A contract call
has to come from a manager operation or EVM transaction that some account
signs and pays for. That account would be a public link on every private
transfer. A runtime can define its own transaction kind, authorized by the
proof alone.

## 1. Operations (new blueprint transaction, tag 2)

- **`TezosXTransaction::Tzel(op)`.** `op` is a batch of 1 to 16 members,
  each a Shield, Transfer or Unshield, covered by one aggregate root over
  the members' zk proofs (`aggregation.md`). The kernel verifies the root
  only, never a user's proof; a lone operation is a batch of one, whose
  root its user makes over its single proof. Encrypted notes and detection
  data are unchanged.
- **No signature.** The proofs are the authorization, and fees come out of
  shielded value.
- **Carriage.** The root and the encrypted notes travel on the DAL (a note
  is ~33 KB with FrodoKEM, a root about 216 KB for one member and 252 KB
  for sixteen). The blueprint transaction carries only the members' public
  outputs and a reference (slot, page range, payload hash) to a DAL payload
  that the kernel has imported, a few hundred bytes per member. Many private
  operations then fit in one blueprint.
- **Prevalidation.** The sequencer verifies the batch's root before putting
  it in a blueprint. An operation that fails at apply time (for example two operations
  spending the same nullifier) is dropped as invalid with no state change, as
  Tezos X already does for invalid delayed EVM transactions.
- **Fees: the sequencer never profits from private operations.**
  - The `fee` the circuit makes public stays **burned**. It is the spam and
    flooding price. If it went to the sequencer, the sequencer could flood
    blocks with its own private operations for free, to censor others by
    crowding them out or to fill the anonymity set with its own notes and
    trace other users (an "n−1" attack). Burning makes flooding cost the
    same for everyone.
  - The required burn is **gas-priced**: each member pays its own gas
    (application, a part per input and per note byte), and the members
    together pay the root's verification, times the Tezos X base fee
    (alone about 21,000 mutez at 1 gwei, in a batch of 16 about 2,200
    each). This replaces the per-level doubling schedule.
  - `producer_fee` stays a shielded tez note, paid to **whoever publishes the
    batch on the DAL** (the user or its aggregator). Nothing can enforce that this
    is never the sequencer; it is a convention. Circuit unchanged.
- **Censorship resistance (v1).** Roots are far larger than a delayed-inbox
  message. Forced inclusion therefore works as follows, for a batch of at
  most 4 members (in practice the user's own batch of one):
  1. The user aggregates its proof alone and publishes the payload on the
     DAL.
  2. The user sends the batch's transaction (which points to those slots,
     with the payload hash) through the rollup's delayed bridge, burning
     1 tez; at most 6 forced batches are admitted per L1 level, and the lane
     is a last resort that the quota throttles.
  3. The kernel can read a DAL page only for a limited time after it is
     attested. So it copies the payload into durable storage when it
     processes that message. The kernel already imports attested slots for
     blueprints (`import_dal_attested_slots`, `kernel/src/inbox.rs:424`);
     today that path is restricted to whitelisted publishers.
  4. The usual delayed-inbox timeout rules then force inclusion.

## 2. Value in: deposits over NAC

- **Tez.** A call to `POST http://tzel/deposit/<pubkey_hash>` with
  `X-Tezos-Amount` credits the `(ASSET_TEZ, pubkey_hash)` pool. It can come
  from an EVM contract or account (through the gateway's generic `call`) or
  from Michelson (through the enshrined gateway's `%call`). The usual NAC burn
  on the calling side and mint into TzEL applies.
- **Tokens.** A depositor calls the token's vault in the token's runtime
  (`deposit`), and the vault pulls the tokens, atomically in the same
  operation:
  - FA2: `%transfer`, with the vault as operator;
  - ERC-20: `transferFrom` against an allowance.

  The vault then calls `POST http://tzel/vault/deposit` with what it
  actually received, which credits the `(asset_id, pubkey_hash)` pool.
- **Asset identity.** `asset_id = H("tzel:asset:" ‖ token_ref ‖ ";k=" ‖
  dec(k))`, `token_ref` a canonical token reference, for example
  `tezos:KT1…#<token_id>` or `ethereum:0x…`, and `k` the asset's exponent
  (one note unit is `10^k` base units). The FA2 token_id moves into the
  identifier, so the canonical-content ticketer trick goes away.
- **Token admission: permissionless, behind a firewall.** Any FA2 or ERC-20
  can be shielded, but token code never runs inside a TzEL operation:
  - There is one **vault** contract per token runtime: a Michelson one for
    FA2 and an EVM one for ERC-20.
  - **Deposit:** the vault pulls the tokens from the depositor, running the
    token's code in its own runtime. It then calls
    `POST http://tzel/vault/deposit` with the token, `k`, the amount it
    received and the `pubkey_hash`. TzEL accepts token credits only from the
    two vaults (`/vault/register`, `/vault/deposit` and `/vault/claim`
    answer no other caller).
  - **Unshield:** a token unshield leaves a claim, a balance `(asset,
    recipient, amount)` recorded in TzEL. Anyone may later call the vault's
    `claim`, which asks TzEL to release the claim (`/vault/claim`) and then
    transfers the tokens to the recipient.
  - **Effect:** a hostile or broken token can only hurt holders of that token
    (its `asset_id` is structural). It cannot re-enter TzEL or make an
    unshield fail.
- **Shielding.** Shielding stays a separate proof operation that debits the
  pool, unchanged. The deposit still links publicly to its pool, as it does on
  L1 today.

## 3. Value out: unshield to any runtime

- **Recipient encoding.** The recipient string becomes a runtime-qualified
  address, `tezos:tz1…` (or another Tezos address) or `ethereum:0x…`, with
  `recipient_id = H(canonical string)`. This replaces the L1 recipient
  encoding and needs a new version.
- **Payout.**
  - **Tez:** credited to the recipient's balance with **no code execution**.
    An unshield cannot fail on, or be re-entered by, the recipient. The zone
    pays tez to `tz1`, `tz2` and `tz3` accounts and to EVM accounts; it
    refuses `tz4` and `KT1` recipients for now, and EVM precompiles and
    system addresses (`tezosx-detailed.md` §7.2).
  - **Tokens:** a claim in the vault (§2), to a recipient in the token's
    home runtime (not a vault).
- **Leaving for L1.** Unshield to an EVM address, then use the existing
  Tezos X withdrawal. TzEL no longer has its own L1 bridge.

## 4. API that other runtimes can call

- **Write:**
  - `POST /deposit/<pkh>` (tez, any caller);
  - `POST /vault/register`, `POST /vault/deposit` and `POST /vault/claim`
    (the two vaults only; binary bodies, `tezosx-detailed.md` §6.3);
  - nothing else in v1.
- **Read (GET):**
  - `/root`
  - `/root/<r>`: is this root valid?
  - `/nullifier/<nf>`: is this nullifier spent?
  - `/pool/<asset>/<pkh>`
  - `/claim/<asset>/<recipient_id>`: a claim's amount
  - `/asset/<id>`: the asset's reference, `token_ref ";k=" k`
  - `/supply/<id>` and `/claims_total/<id>`: what TzEL holds of an asset, and
    its outstanding claims
  - `/tree_size`
- **Deferred:**
  - **Contracts submitting proofs** (a relayer or paymaster pattern). In v1,
    batches enter only through the sequencer or the DAL forced-inclusion
    path.
  - **Unshield-and-call:** `recipient_id` would also commit to an entrypoint
    and payload hash, which makes an atomic private exit into a swap possible.

## 5. Runtime integration (in the Tezos X kernel)

- **`RuntimeId::Tzel = 2`, URL host `tzel`.** This needs:
  - a `RuntimeInterface` implementation;
  - `RegistryImpl` and every exhaustive `match` on `RuntimeId`;
  - a gas conversion (the current `_ => gas` fallback would be silently wrong
    for a third runtime);
  - a `TezosXBlockConstants` field;
  - receipts.
- **Aliases.** TzEL has no per-user native accounts. Tokens sit in the
  vaults, which are ordinary contracts in their runtimes. The alias methods
  TzEL would otherwise implement return "unsupported".
- **Storage and rollback.**
  - A `/tzel/` keyspace holds the tree, the root window, nullifiers, pools and
    a per-asset supply counter (deposits − unshields − fees, checked against
    what TzEL holds).
  - A `TzelJournal` sub-journal joins the global checkpoint, commit and
    revert, so that a deposit made inside an EVM frame that later reverts
    rolls back.
- **Removed** (retired once the runtime works; no state migration, so
  testnet notes are not carried over):
  - the standalone rollup kernel;
  - the `.tz` ticketer contracts and the stub contracts;
  - the admin-signed configuration messages (program hashes and verifier
    parameters become kernel constants, changed by kernel upgrade);
  - L1 deposit-ticket parsing and the outbox.
- **Where the code lives: all upstream.** The runtime lives in
  `etherlink/kernel_latest/tezosx-tzel-runtime` in the Tezos X tree. This repo
  keeps the circuits, `tzel-core`, `tzel-verifier` and the wallet.
- **Wallet access.** The Tezos X node gets a `tzel_*` JSON-RPC namespace for
  the note tree, encrypted notes, nullifiers, pools and claims, and for
  submitting private operations to the sequencer.

## 6. Risks to settle first (phase 0)

1. **Verification cost in the WASM PVM.** Measured (phase 0, then after
   the software carry-less multiply in leanVM's binary field): one honest
   transfer verification is about 1.49e9 WASM instructions (wasmtime fuel),
   ~92 ms under wasmtime. Native verification takes about as long (under
   70 ms). The worst case found is 1.60e9: a valid proof whose prover
   padded its tables up to the commitment's size cap. Invalid proofs fail
   sooner, at most 1.21e9 even with the decompressed proof padded to its
   2 MiB limit. The kernel's own build costs 1.52e9 honest and 1.63e9
   worst case. The PVM charges a flat 6 ticks per plain WASM instruction
   (plus block, call and bulk-copy costs), about 6.6 per instruction on
   that code, so it cost 1.087e10 PVM ticks worst case. With carry-less
   multiplication and BLAKE2s on integer SIMD lanes (leanVM fork 5be051f),
   one verification costs 3.98e9 PVM ticks honest and 4.33e9 worst case,
   measured under the reference interpreter (§9.1 of the detailed
   design). Since the move to the zkDSL guest on upstream leanVM
   (Keccak-256 hash layer, programs shipped prepared), one verification
   costs 2.9e8 to 3.2e8 WASM instructions, 2.68e9 PVM ticks for a one-input
   transfer, 2.83e9 for the shield, 3.08e9 for a five-input transfer (plain
   proofs; historical). Transaction proofs are now zero-knowledge, at rate
   1/16; the zone's current worst-case bound is measured at a pinned
   revision (see the Tezos X repository). **Decision: the kernel's WASM verifier is the reference and
   is priced at its worst-case WASM cost; nodes may run a native build of
   it in their fast paths, as an optional node optimisation; no protocol
   change.**
   - The kernel keeps the leanVM verifier as ordinary WASM code. That code is
     the source of truth: in a dispute, the reference interpreter runs it and
     bisection narrows it to one ordinary tick, so L1 never sees the proof.
   - Tick accounting is honest and does not depend on any node: the kernel
     charges each verification its worst-case PVM tick cost, with a margin,
     against the per-run budget (30e9 ticks). The kernel now verifies one
     aggregate root per batch, at most 1.4e10 ticks (worst adversarial root
     found 1.321e10), priced at 20,289,320 gas: one root per kernel run; the
     per-run accounting decides when the kernel reboots. This bounds dispute
     replay.
   - The burned fee prices verification the same way, from the worst-case
     WASM cost with a margin (§9 of the detailed design), whatever verifier
     a node runs.
   - **Node optimisation (planned, not implemented).** The nodes' fast
     execution paths (`src/lib_scoru_wasm/fast` for the rollup node,
     `etherlink/lib_wasm_runtime` for the EVM node) may recognise the
     verifier function (exported name plus a hash of its code) and run a
     native build of it instead. With the verifier at ~92 ms in WASM, the
     gain is small, so this stays optional. It is sound because the WASM PVM pads every kernel run to
     the same tick count and fast execution skips to the end of the run
     (`src/lib_scoru_wasm/fast/vm.ml:79-91`): commitments depend only on
     memory and durable storage, never on ticks inside a run. If the native
     build ever disagreed with the WASM, the node running it would commit a
     wrong state and lose its dispute bond; L1 is never at risk. Until then,
     nodes run the WASM verifier.
   - **Later: a PVM primitive.** A host function verifying STARK proofs with
     a fixed tick cost is a protocol change. A kernel upgrade would then call
     it and lower the verification price to match.
   - Dispute cost: the reference OCaml interpreter
     (`octez-smart-rollup-wasm-debugger`) runs at under ~1.5M ticks/s. It
     took over 14,000 s on the old 21.2e9-instruction verifier without
     finishing. With the proofs of a run held within its 30e9-tick budget,
     replaying a disputed run takes no longer than any full EVM run today
     (~5.5 h or more). That is well inside the dispute window.
2. **DAL budget.** A ~140-162 KiB zk proof (about 450 KiB before the zkDSL
   guest) spans several DAL slots. Throughput is then bounded by DAL slots
   per level and by import ticks. Proofs no longer go on the DAL: a batch's
   one root (about 216 KB for one member, 252 KB for sixteen) replaces its
   members' proofs.
3. **Unsigned operations and spam.** Prevalidating means a root verification
   per submission, which makes the sequencer's mempool a DoS target. Possible
   defenses: per-connection rate limits, and requiring a fee that covers the
   verification gas.
4. **Upstream footprint.** A third runtime touches a few hundred `RuntimeId`
   match sites in Tezos X code, and two-runtime assumptions go away
   (`RoutingDecision::Transitive` becomes reachable). This needs agreement
   with the Tezos X maintainers.
5. **WebAssembly build break.** Resolved: the verifier now depends only on
   upstream leanVM's portable verifier, and the kernel builds for wasm32.

## Phases

1. **Feasibility:** tick benchmark (done: 21.2e9 instructions per
   verification at first, 1.49e9 after the carry-less multiply rewrite,
   1.60e9 worst case), OCaml replay time and proof-size budget.
2. **Runtime with tez only:** runtime skeleton, tez deposit, shield, transfer,
   and unshield to either runtime (done).
3. **Tokens:** vaults, FA2 and ERC-20 deposit and claims (done; tokens are
   permissionless).
4. **Wallet and services:** port them to the Tezos X node.
5. **Later:** unshield-and-call, contract-submitted proofs.

## Decisions (2026-12-03)

| Question | Decision |
|---|---|
| Shape | Third runtime with its own unsigned, proof-authorized transaction |
| Burned fee | Stays burned, gas-priced; the sequencer never profits |
| `producer_fee` | Paid to the DAL publisher of the batch (by convention, its aggregator) |
| Tokens | Permissionless, behind vaults and claims |
| Tez payout | Credit only, no recipient code |
| Proof carriage | DAL |
| Forced inclusion | v1, delayed inbox with a DAL reference; batches of at most 4, 6 per L1 level |
| Contract-submitted proofs | Not in v1 |
| Code home | All upstream in the Tezos X tree |
| Wallet access | `tzel_*` RPC namespace on the node |
| Standalone rollup | Retired, no migration |
| Note carriage | Notes only in the DAL payload, never inline in the blueprint |
| Forced-inclusion root | Any root the tree ever had (revised: pins written between blocks would be lost with a suspended block's safe copy) |
| Token unshield recipient | Must be in the token's own runtime (FA2 → `tezos:`, ERC-20 → `ethereum:`) |
| Tez unshield to an alias | Rejected as invalid (dropped with no state change) |
| Commitments | TzEL ops fold into `blueprint_hash`; TzEL gets its own state root; not in the EVM transactions root |
| Tez accounting | TzEL is a ledger of its own, like each runtime: value is burned on entry and minted on exit (revised: no cross-runtime ledger exists to hold it) |
| Payloads for observers | Shipped in the sequencer's blueprint feed, DAL as fallback; archiving optional |
| Relayer fees | One `producer_fee` per proof, no kernel rule |
| Proof verification | The kernel verifies aggregate roots only (revised: it verified each operation's proof); every operation is a batch of 1 to 16. WASM verifier as reference, priced at its worst-case PVM tick cost (1.4e10, measured at a pinned revision, see the Tezos X repository; 20,289,320 gas per root); one root per kernel run; native substitution in node fast paths as an optional node optimisation; a PVM primitive later, as a protocol change |

## Implementation status (December 2026)

The runtime is implemented on top of Tezos X master:

- **Kernel:** `tezosx-tzel-runtime` (pool state, wire format, apply),
  `RuntimeId::Tzel` with its NAC routes and journal, blueprint tag 2,
  payload staging, unshield payouts, receipts and state root, forced
  inclusion, the `tezosx_tzel_prevalidate` entrypoint.
- **Tokens:** the ERC-20 vault (`0xff…20`) and the FA2 vault
  (`KT1TFoKCSiXprwLDx6cSsvtZmzuADgbkpkUP`), installed by the kernel; the
  `/vault/*` routes; a permissionless asset registry; per-asset supply;
  token unshields to claims, paid out by the vaults.
- **Batches:** every operation is a batch (tag 3) of 1 to 16 members
  covered by one aggregate root, verified once (`aggregation.md`); the
  kernel verifies no user proof, and a lone operation is a batch of one.
- **EVM node:** `tzel_sendRawOperation` and `tzel_getPayload`, the TzEL
  pool, inclusion in blueprints and preconfirmed blocks, payload staging.
  The sequencer accepts an operation only once its DAL node
  (`experimental_features.tzel_dal_node`) shows the payload attested, and
  after the kernel prevalidated it.
- **Availability layer:** an operation names its payload by a tagged
  reference (scheme 0: pages of DAL slots); the kernel trusts only the
  payload's length and hash and reads DAL parameters at run time. A ZODA
  DAL that keeps the rollup page-reveal interface needs no kernel
  upgrade; a new reveal kind is a new reference scheme. Letting operations
  carry raw reveal requests would avoid even that, but would let anyone
  request data the rollup node cannot serve (an unknown preimage) and stall
  it.
- **Deployment preconditions:** the rollup's DAL reveals must have been
  active (protocol `dal_activation_level`) for more than the sequencer's
  2,000-level payload age bound before TzEL is enabled, the rollup must
  process blueprints within the DAL reveal window, and rollup operators
  must run a DAL node serving the slots TzEL payloads use. The sequencer
  needs `experimental_features.tzel_dal_node`.
- **Not yet:** tez unshields to Michelson contracts and to `tz4` accounts,
  and the native verifier substitution in the nodes' fast paths (§6.1;
  nodes currently run the WASM verifier).
