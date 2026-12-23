# Apps

This directory contains the thin user-facing shells:

- `wallet/` for:
  - `tzel-wallet`, the wallet of the Tezos X zone
  - `tzel-detect`, the watch-only detection service companion
- `prover/` for `reprove`
- `demo/` for the standalone demo binary

The shells are intentionally kept outside the implementation directories so
they stay separate from any particular language. Today they call the shared
Rust service crate directly; if a real alternate backend is added later, the
app surface can be factored around that concrete need rather than a placeholder
adapter layer.

## `tzel-wallet` and the zone

`tzel-wallet` keeps its transport to the zone in `wallet/src/zone.rs`:

- **Reads** go through the `ZoneState` trait. Its implementation reads the
  zone's durable storage (`/tzel/state/...`) with the EVM node's
  `stateValue` and `stateSubkeys` JSON-RPC methods, which a node serves on
  its private endpoint only, so the wallet needs a node its user runs.
  Encrypted notes are not kept in the zone's state: a sync reads the
  receipts (`/common_world_state/tzel/current_receipts`) of every block
  that grew the note tree, so that node must keep the state of past blocks.
- **Batches of one.** The zone verifies only aggregate roots, never a
  user's own proof, so the wallet sends every shield, transfer and unshield
  as a batch of one: it proves the operation, then aggregates that one proof
  locally with `tzel-aggregator` (about 9 s and 0.9 GB on a desktop CPU;
  the wallet reports the `aggregating` phase), and builds the `TZELBAT1`
  payload (the root, about 216 KB, and the operation's notes: about 282 KB
  for a shield, 348 KB for a transfer, three DAL slots).
- **Submission** publishes the batch's payload on the DAL
  (`PayloadPublisher`; `OctezDalPublisher` uses a DAL node and an
  `octez-client` key) and sends the batch with `tzel_sendRawOperation`
  (`ZoneSubmitter`), retrying while the sequencer waits for the payload's
  attestation. The operation's receipt is named by its member hash,
  `keccak256(batch hash ‖ u16 0)`, which the wallet prints.
- **Fees.** A batch of one pays its own gas and the whole root's
  verification: about 21,000 mutez at 1 gwei for a transfer (a member of a
  batch of 16 would pay about 2,200). The fee is fixed in the proof before
  aggregation, so the wallet quotes the worst member (five inputs) with the
  largest root the zone allows, 21,764 mutez at 1 gwei, times its 1.5
  margin. `--max-fee-mutez` (default 1,000,000) caps it.
- **Forcing an operation through L1.** If the sequencer censors you,
  `shield`, `send` and `unshield` take `--force-l1 --delayed-bridge <KT1>
  --rollup-address <sr1>` (or `TZEL_DELAYED_BRIDGE`, `TZEL_ROLLUP_ADDRESS`).
  The wallet proves and aggregates as usual and publishes the payload on the
  DAL, but sends nothing to the sequencer: it prints the L1 call that hands
  the batch to the rollup's delayed bridge, for you to send from any funded
  L1 account (it burns 1 tez):

  ```bash
  tzel-wallet --wallet alice.json unshield --amount 500000     --recipient tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx     --force-l1 --delayed-bridge KT1… --rollup-address sr1…
  # prints, with -d/-E from the profile:
  # octez-client transfer 1 from <your account> to KT1…   #   --arg 'Pair "sr1…" 0x02f9…' --burn-cap 1
  ```

  With `--json`, the call is under `forced_call` (`command`,
  `dal_published_level`, `send_before_level`). Send it once the payload's
  slots are attested (a few L1 levels) and before `send_before_level`
  (2,000 levels after publication): the zone drops a forced batch whose
  slots are older. The zone takes at most 6 forced batches per L1 level;
  if it is full, send again at a later level. The forced batch is applied
  after the delayed-inbox timeout at the latest, against any past note-tree
  root.
- **Deposits** are EVM transactions to the runtime gateway. The wallet holds
  no public-account key: `tzel-wallet deposit` saves the pending pool and
  prints the call (a `cast send` command, or JSON with `--json`).

- **Tokens** (ERC-20 and FA2) enter and leave through the zone's two vaults
  (`specs/tezosx-detailed.md` §6–7). The wallet prints those calls too:
  `cast send` for the ERC-20 vault, `octez-client transfer` for the FA2
  vault (see [Tokens](#tokens-erc-20-and-fa2) below).

A profile is saved next to the wallet:

```bash
tzel-wallet --wallet alice.json profile init \
  --rpc-url http://127.0.0.1:8545 \
  --state-rpc-url http://127.0.0.1:8546 \
  --producer-fee 1000 --producer-address producer-address.json \
  --dal-node-url http://127.0.0.1:10732 --dal-slot 4 --dal-slot 5 \
  --dal-source-alias publisher --octez-node-endpoint http://127.0.0.1:8732
```

Without the `--dal-*` options the wallet can sync and read balances but not
submit operations.

The profile pins the zone's `auth_domain`: a deposit pool's key is bound to
it, so funds deposited under another one could never be shielded. `profile
init` pins the value given with `--auth-domain <hex>` (from a source you
trust), else the one the node reports then. A profile without a pin (made
before pins, or when the node could not be read) gets the node's on first
use by `deposit`, `deposit-token`, `shield` or `recover-deposits`, and the
wallet says so (trust on first use). From then on those commands refuse to
run when the node reports another `auth_domain`.

The printed commands (`cast send`, `octez-client`) quote every value for a
POSIX shell. Token names (`token add --name`) are letters, digits, `.`, `_`
and `-`, with at least one character that is not a hex digit, and
`--source` is an `octez-client` alias or a Tezos address.

### Tokens (ERC-20 and FA2)

A token asset is a token and an exponent `k` (0 to 57): its notes, pools and
claims count **units** of `10^k` base units, and its id is
`H("tzel:asset:" || token_ref ";k=" k)`, with `token_ref` either
`ethereum:0x<lowercase address>` or `tezos:<KT1>#<token_id>`. A different `k`
is a different asset, so holders of a token should agree on one. The wallet
recommends `k = max(0, decimals - 6)`: a unit is then 10^-6 token, and a note
holds up to about 1.8·10^13 tokens. Fees are always tez.

The commands:

| Command | What it does |
|---|---|
| `token add --token <ref> [--decimals D] [--k K] [--name N]` | Track an asset (k defaults to the recommendation for `--decimals`). |
| `token list` | Tracked assets, and the ones the zone has registered. |
| `token register --token <asset>` | The vault's `register` call (optional: a deposit registers too). |
| `deposit-token --token <asset> --amount <base units>` or `--tokens <decimal>` | A fresh pool, and the calls that fund it (below). |
| `deposit --pubkey-hash <pkh> --amount <mutez>` | More tez into a pool the wallet has, e.g. for a token shield's fees. |
| `shield` / `send` / `unshield ... --asset <asset>` | As for tez, with amounts in units of the asset. |
| `claims [--recipient R]` | The claims the zone holds for the recipients of this wallet's token unshields. |
| `claim --token <asset> --recipient R` | The vault's `claim` call, which pays a claim. Anyone may send it. |
| `claim --token <asset> --recipient R --to ADDR` | The vault's `claimTo` / `%claim_to`: the recipient itself has R's claim paid to `ADDR` instead, for a recipient the token refuses to pay. Only R can send it. |

`<asset>` is a name given to `token add`, an asset reference
`<token_ref>;k=<k>`, or a hex asset_id.

How a token moves:

- **Deposit.** The vault takes `amount` base units from the depositor,
  credits `floor(amount / 10^k)` units to the pool and refunds the rest in
  the same operation. `deposit-token` makes the pool, saves it, refuses an
  amount below one unit or above `2^64 - 1` units, and prints the calls. It
  also prints a tez deposit into the **same pool**: a token shield draws its
  units from the token's pool and its fee and producer fee from the tez
  pool at the same pubkey_hash. By default that deposit is the current fee
  quote plus the producer fee, refused like any fee when the quote is above
  the profile's `max_fee_mutez` (`--fee-deposit` to choose, `0` to skip and
  top up later with `deposit --pubkey-hash`). The tez deposit is an EVM
  gateway call, like `deposit`. It names the same pool as the token
  deposit, in public: the account that sends it is publicly linked to the
  token's depositor. With `--tokens`, the wallet echoes the amount it
  computed from the token's decimals (`= N tokens at D decimals (k=K)`)
  before the calls; check it. Some ERC-20 tokens (USDT among them) refuse
  to change a non-zero allowance: if the vault still has one, send
  `approve(vault, 0)` first.
- **Finding notes.** A note does not name its asset: a sync tries tez, every
  asset the zone lists, and every asset the wallet knows of itself (its
  tracked tokens and pools), so a node that leaves an asset out of its list
  cannot hide the wallet's notes of a tracked token. A note of the wallet
  that no known asset matches is kept as *unmatched* (with a warning), and
  every sync tries it again: track its token with `token add` and sync.
- **Shield, transfer.** `--asset` picks the token. A transfer or unshield
  spends notes of the token for the amount and tez notes for the fees, at
  most five notes in all, with change of each.
- **Unshield.** A token unshield must go to a recipient of the token's home
  runtime: `ethereum:0x…` for an ERC-20, `tezos:tz1…` for an FA2. The wallet
  checks, before proving, that the zone has registered the asset, that the
  recipient is of its runtime, and that the recipient's claim, with those
  of this wallet's unshields to it still pending, stays within `2^64 - 1`
  units. The zone then leaves a claim instead of paying.
- **Claim.** `claims` lists the pending ones; `claim` prints the vault call
  that pays `units · 10^k` base units to the recipient. Anyone may send it.
  If the token will not pay the recipient (a blocklist, an account it
  cannot send to), the recipient itself sends `claim --to ADDR`: the
  ERC-20 vault's `claimTo(address token, uint8 k, address to)` (selector
  `0x8549b7f0`) or the FA2 vault's `%claim_to` (token, token id, k, to)
  pays the sender's claim to `ADDR`. For FA2 the wallet sends it from the
  recipient's address (`--source` defaults to it; an alias of it is
  accepted).
- **Storage limit on FA2 vault calls.** TzEL charges the keys a vault
  call creates (an asset's record, a pool, a claim) to the caller as
  delegated storage, which `octez-client`'s simulation does not see. Every
  printed call to the FA2 vault (`%register`, `%deposit`, `%claim`,
  `%claim_to`) therefore carries `--storage-limit 2000` (in
  `multiple transfers`, `"storage-limit": "2000"` on the vault's
  transfer). Keep it if you write the call yourself: without it the
  operation fails for lack of storage. Only what is used is burned.

#### ERC-20 walkthrough

```bash
# Track USDC (6 decimals: k = 0).
tzel-wallet --wallet alice.json token add \
  --token ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48 --decimals 6 --name usdc

# A pool funded with 25 USDC; prints three `cast send` commands: the token's
# approve, the ERC-20 vault's deposit(address,uint8,uint256,bytes32), and the
# tez deposit for the fees. Send them in order (add your key options).
tzel-wallet --wallet alice.json deposit-token --token usdc --tokens 25

# Once they are applied: shield, send, unshield (amounts in units).
tzel-wallet --wallet alice.json shield --pubkey-hash <pkh> --asset usdc
tzel-wallet --wallet alice.json sync
tzel-wallet --wallet alice.json send --to bob.address.json --amount 10000000 --asset usdc
tzel-wallet --wallet alice.json unshield --amount 5000000 --asset usdc \
  --recipient ethereum:0x1111111111111111111111111111111111111111

# After the unshield is applied: the claim, and the vault call that pays it
# (claim(address,uint8,address) on the ERC-20 vault).
tzel-wallet --wallet alice.json claims
tzel-wallet --wallet alice.json claim --token usdc \
  --recipient ethereum:0x1111111111111111111111111111111111111111
```

The ERC-20 vault is `0xff00000000000000000000000000000000000020`.

#### FA2 walkthrough

```bash
# Track token 0 of an FA2 contract with 18 decimals (k = 12).
tzel-wallet --wallet alice.json token add \
  --token tezos:KT1BEqzn5Wx8uJrZNvuS9DVHmLvG9td3fDLi#0 --decimals 18 --name tkn

# A pool funded with 1.5 tokens, from tz1… (the tokens' owner). Prints three
# `octez-client transfer` commands (update_operators adding the vault, the
# vault's %deposit, update_operators removing the vault again), the same
# three as one `octez-client multiple transfers` operation (all applied or
# none, so the vault is never left an operator), and the tez deposit for the
# fees. Add `-E <endpoint>` of the zone's Michelson runtime.
tzel-wallet --wallet alice.json deposit-token --token tkn --tokens 1.5 \
  --source tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx

tzel-wallet --wallet alice.json shield --pubkey-hash <pkh> --asset tkn
tzel-wallet --wallet alice.json sync
tzel-wallet --wallet alice.json unshield --amount 1000000 --asset tkn \
  --recipient tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx

# The vault's %claim, sent from any account (the command ends
# `--burn-cap 1 --storage-limit 2000`).
tzel-wallet --wallet alice.json claims
tzel-wallet --wallet alice.json claim --token tkn \
  --recipient tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx --source alice

# Or %claim_to: the recipient has its claim paid to another address.
tzel-wallet --wallet alice.json claim --token tkn \
  --recipient tezos:tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx \
  --to tz1burnburnburnburnburnburnburjAYjjX
```

The FA2 vault is `KT1TFoKCSiXprwLDx6cSsvtZmzuADgbkpkUP`. FA2 tokens that call
a receiver hook on the vault are not supported (their deposits fail).

### One wallet, one host

A wallet signs with LM-OTS one-time keys: signing twice with one key lets
anyone forge a spend. The wallet records the next key of every address in
the wallet file, in a sidecar next to it (`<wallet>.xmss-floor`), and in a
host-wide floor (`$TZEL_WALLET_STATE_DIR`, else `$XDG_STATE_HOME/tzel`, else
`~/.local/state/tzel`), and signs from the highest. That host-wide directory
also holds a random install ID, which every save writes into the sidecar. A
wallet whose sidecar names another host's ID (its directory restored from a
backup onto another machine, or copied there), or that has signed but has
no host-wide floor here, is treated as restored: every address skips a
random 512 to 2048 keys before it signs again.

**Never share a wallet directory between machines through a sync service**
(Dropbox, Syncthing, a network share). Each switch of machine burns up to
2048 keys of every address (an address has 32,768), and two machines
signing before the folder has synced can still reuse a key. Use the wallet
from one machine; to move it, stop using it on the old one first.

Two copies of one wallet on one host (at two paths, which the per-wallet
lock does not tie together) share the host-wide floor. Every save holds an
exclusive lock on it, and before a proof is made the wallet reads it again
under that lock: a one-time key another copy has used meanwhile is refused,
and nothing is proved or sent (rerun the command).

### Pending spends

A transfer or unshield locks its notes until a sync sees it applied. The
wallet records the pending spend before it submits the operation; it drops
it again when the operation was surely not admitted (never sent, or refused
by the sequencer), and keeps it, without an operation hash, when the answer
was lost. The zone writes receipts for applied operations only, so an
operation it refused, or one that never reached a block, leaves no trace;
`sync` gives such a spend up, and its notes are selectable again, once its
proof's root has left the zone's root-validity window (172,800 blocks, plus a
margin of 1,000) without the operation being applied, or as soon as another
operation spends one of its notes. `tzel-wallet abandon-pending` lists the
pending spends, and `abandon-pending <N> --yes` gives one up by hand. A spend
given up could still be forced in through the L1 delayed inbox by anyone
holding its bytes (a forced batch may use any past note-tree root, so the
window does not bound it); it cannot double-spend (a new spend of the same notes and
the old one share nullifiers, and only the first applied counts), but the
payment it makes may still happen.
