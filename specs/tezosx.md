# TzEL as a Tezos X runtime (draft)

Status: high-level design, decisions recorded below (2026-12-03). A detailed
design (wire formats, storage paths, gas numbers, upstream change list) comes
next. No implementation yet.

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
- **What stays the same.** The proof circuits, note format, keys, LMS
  authorization and wallet cryptography are expected to stay as they are, so
  no new program hashes. Two binding rules change outside the proof: asset
  identifiers (§2) and the unshield recipient (§3). That neither is computed
  inside the circuit is still to be confirmed.

**Why a runtime and not an enshrined contract or precompile.** A contract call
has to come from a manager operation or EVM transaction that some account
signs and pays for. That account would be a public link on every private
transfer. A runtime can define its own transaction kind, authorized by the
proof alone.

## 1. Operations (new blueprint transaction, tag 2)

- **`TezosXTransaction::Tzel(op)`.** `op` is Shield, Transfer or Unshield.
  Each carries the proof, the public outputs and the note data. Encrypted
  notes and detection data are unchanged.
- **No signature.** The proof is the authorization, and fees come out of
  shielded value.
- **Carriage.** Proofs and encrypted notes travel on the DAL (a note is
  ~33 KB with FrodoKEM). The blueprint transaction carries only the public
  outputs and a reference (slot, page range, payload hash) to a DAL payload
  that the kernel has imported, about 600 bytes. Many private operations
  then fit in one blueprint.
- **Prevalidation.** The sequencer verifies proofs before putting them in a
  blueprint. An operation that fails at apply time (for example two operations
  spending the same nullifier) is dropped as invalid with no state change, as
  Tezos X already does for invalid delayed EVM transactions.
- **Fees: the sequencer never profits from private operations.**
  - The `fee` the circuit makes public stays **burned**. It is the spam and
    flooding price. If it went to the sequencer, the sequencer could flood
    blocks with its own private operations for free, to censor others by
    crowding them out or to fill the anonymity set with its own notes and
    trace other users (an "n−1" attack). Burning makes flooding cost the
    same for everyone.
  - The required burn is **gas-priced**: a fixed verification gas per circuit
    and input count, times the Tezos X base fee. This replaces the per-level
    doubling schedule.
  - `producer_fee` stays a shielded tez note, paid to **whoever publishes the
    proof on the DAL** (the user or a relayer). Nothing can enforce that this
    is never the sequencer; it is a convention. Circuit unchanged.
- **Censorship resistance (v1).** Proofs are far larger than the delayed
  inbox's ~4 KB message limit. Forced inclusion therefore works as follows:
  1. The user publishes the proof on the DAL.
  2. The user posts a small delayed-inbox message pointing to that slot, with
     the payload hash.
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
- **Tokens.** A call to `POST http://tzel/deposit/<pubkey_hash>/<token>` makes
  TzEL pull the tokens into its pool account in that runtime, atomically in
  the same call:
  - FA2: `%transfer`, with TzEL as operator.
  - ERC-20: `transferFrom` against an allowance.
- **Asset identity.** `asset_id = H("tzel:asset:" ‖ canonical token
  reference)`, for example `tezos:KT1…#<token_id>` or `ethereum:0x…`. The FA2
  token_id moves into the identifier, so the canonical-content ticketer trick
  goes away.
- **Token admission: permissionless, behind a firewall.** Any FA2 or ERC-20
  can be shielded, but token code never runs inside a TzEL operation:
  - There is one **vault** contract per token runtime: a Michelson one for
    FA2 and an EVM one for ERC-20.
  - **Deposit:** the vault pulls the tokens from the depositor, running the
    token's code in its own runtime. It then calls
    `POST http://tzel/deposit/<pubkey_hash>/<asset>` with the amount. TzEL
    accepts token credits only from the two vaults.
  - **Unshield:** TzEL records a claimable balance `(asset, recipient,
    amount)`. The recipient later calls `vault.claim`, which asks TzEL to
    release the claim and then transfers the tokens.
  - **Effect:** a hostile or broken token can only hurt holders of that token
    (its `asset_id` is structural). It cannot re-enter TzEL or make an
    unshield fail.
- **Shielding.** Shielding stays a separate proof operation that debits the
  pool, unchanged. The deposit still links publicly to its pool, as it does on
  L1 today.

## 3. Value out: unshield to any runtime

- **Recipient encoding.** The recipient string becomes a runtime-qualified
  address, `tezos:tz1…|KT1…` or `ethereum:0x…`, with
  `recipient_id = H(canonical string)`. This replaces the L1 recipient
  encoding and needs a new version.
- **Payout.**
  - **Tez:** credited to the recipient's balance with **no code execution**,
    even when the recipient is a contract. An unshield cannot fail on, or be
    re-entered by, the recipient.
  - **Tokens:** a claim in the vault (§2).
- **Leaving for L1.** Unshield to an EVM address, then use the existing
  Tezos X withdrawal. TzEL no longer has its own L1 bridge.

## 4. API that other runtimes can call

- **Write:**
  - `POST /deposit/<pkh>` (tez, any caller);
  - `POST /deposit/<pkh>/<asset>` (vaults only);
  - `POST /claim/...` (vaults only);
  - nothing else in v1.
- **Read (GET):**
  - `/root`
  - `/root/<r>`: is this root valid?
  - `/nullifier/<nf>`: is this nullifier spent?
  - `/pool/<asset>/<pkh>`
  - `/tree_size`
- **Deferred:**
  - **Contracts submitting proofs** (a relayer or paymaster pattern). In v1,
    proofs enter only through the sequencer or the DAL forced-inclusion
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

1. **Verification cost in the WASM PVM.** Measured (phase 0): one transfer
   verification is 21.2e9 WASM instructions (wasmtime fuel), ~1.6 s under a
   WASM JIT and ~420 ms natively. **Decision (revised 2026-12-04): the
   kernel's WASM verifier is all there is. No native substitution in the
   nodes, and lower throughput is accepted; a STARK-verification primitive
   in the PVM may come later.**
   - The kernel keeps the leanVM verifier as ordinary WASM code, run as is by
     the rollup node, the EVM nodes and the reference interpreter. In a
     dispute, bisection narrows it to one ordinary tick, so L1 never sees the
     proof.
   - A native substitution in the nodes' fast paths (recognise the verifier
     function, run native code instead) was considered and dropped: it would
     make every node's commitments depend on node-side code that must agree
     bit for bit with the WASM, outside any protocol rule.
   - Accounting. The kernel charges each verification its WASM cost (~21e9
     ticks) against the per-run budget (30e9), so a run holds **at most one
     verification** and the kernel reboots after it. The burned fee prices
     it the same way, about 21.6M gas (§9 of the detailed design).
   - Throughput is one proof per kernel run, ~1.6 s of wall time per proof
     on nodes running the WASM JIT. Proof aggregation, and later a PVM
     primitive, are the routes to more.
   - **Later: a PVM primitive.** A host function that verifies a STARK proof
     natively, with a fixed tick cost, is a protocol change (the PVM's
     reference interpreter and its proof of a step must support it). The
     kernel would then call it instead of its WASM verifier, through a
     kernel upgrade.
   - Dispute cost, measured: the reference OCaml interpreter
     (`octez-smart-rollup-wasm-debugger`) had not finished one transfer
     verification after 14,000 s (timed out), so it runs at under ~1.5M
     ticks/s and replaying a disputed run with one verification takes
     **over 4 hours**. That is no worse than any full 30e9-tick EVM run
     today, which replays at the same rate (~5.5 h or more), and is well
     inside the dispute window.
2. **DAL budget.** A ~450 KiB ZK proof spans several DAL slots. Throughput
   is then bounded by DAL slots per level and by import ticks.
3. **Unsigned operations and spam.** Prevalidating means a full verification
   per submission, which makes the sequencer's mempool a DoS target. Possible
   defenses: per-connection rate limits, and requiring a fee that covers the
   verification gas.
4. **Upstream footprint.** A third runtime touches a few hundred `RuntimeId`
   match sites in Tezos X code, and two-runtime assumptions go away
   (`RoutingDecision::Transitive` becomes reachable). This needs agreement
   with the Tezos X maintainers.
5. **WebAssembly build break.** The guest crate's `asm!` barrier currently
   fails to compile for wasm32, which blocks any kernel build.

## Phases

1. **Feasibility:** tick benchmark (done: 21.2e9 instructions per
   verification), OCaml replay time and proof-size budget.
2. **Runtime with tez only:** runtime skeleton, tez deposit, shield, transfer,
   and unshield to either runtime.
3. **Tokens:** vaults, FA2 and ERC-20 deposit and claims.
4. **Wallet and services:** port them to the Tezos X node.
5. **Later:** unshield-and-call, contract-submitted proofs, permissionless
   tokens.

## Decisions (2026-12-03)

| Question | Decision |
|---|---|
| Shape | Third runtime with its own unsigned, proof-authorized transaction |
| Burned fee | Stays burned, gas-priced; the sequencer never profits |
| `producer_fee` | Paid to the DAL publisher of the proof |
| Tokens | Permissionless, behind vaults and claims |
| Tez payout | Credit only, no recipient code |
| Proof carriage | DAL |
| Forced inclusion | v1, delayed inbox with a DAL reference |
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
| Proof verification | Revised 2026-12-04: the kernel's WASM verifier only, no native substitution in the nodes; one proof per kernel run, priced at its WASM cost; a PVM primitive later, as a protocol change |

## Implementation status (2026-12-03)

Branch `murbard@tzel-runtime` of `nomadic-labs/private/tezos` (not pushed):

- **Kernel:** `tezosx-tzel-runtime` (pool state, wire format, apply),
  `RuntimeId::Tzel` with its NAC routes and journal, blueprint tag 2,
  payload staging, unshield payouts, receipts and state root, forced
  inclusion, the `tezosx_tzel_prevalidate` entrypoint.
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
- **Not yet:** tokens (vaults, claims), the gateway's caller-identity
  change (§5.1 of the detailed spec, needed for vault deposits) and tez
  unshields to Michelson contracts. Proof verification stays the kernel's
  WASM verifier until a PVM primitive exists (§6.1).
