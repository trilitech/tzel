# Shadownet Tutorial

This tutorial covers a Shadownet `deposit -> shield -> send -> unshield`
flow against the deployed TzEL rollup using the public Shadownet host.

> **Status note:** the protocol uses **deposit pools** keyed by a wallet-
> derived pubkey hash. The L1 deposit transaction credits the pool keyed
> by `deposit:<hex(pubkey_hash)>`, where `pubkey_hash` commits to the
> deployment's auth_domain plus the recipient's auth tree plus a
> per-deposit blind. Multiple L1 tickets to the same pool aggregate
> (top-ups). The shield circuit verifies an in-circuit LMS signature
> from the recipient's auth tree, binding the entire shield request, so
> only the wallet that holds the auth tree's signing material can drain
> the pool. The rollup wallet flow below: `deposit` allocates a fresh
> pool and L1-tickets to it; `shield --pubkey-hash ... --amount ...`
> drains a chosen amount; `send` stays internal; `unshield` withdraws
> to an L1 tz/KT1 recipient.

The current rollup policy burns at least `100000` mutez (`0.1 tez`) on every
`shield`, `send`, and `unshield`. The first two accepted private transactions at
a given inbox level pay that floor; each additional private transaction at the
same level doubles the required burn fee, capped after 6 steps. Each of those
transactions also pays a separate private DAL-producer fee note.

If you omit `--fee`, `tzel-wallet` uses the rollup's currently quoted required
burn fee.

It assumes:

- a public Shadownet host running `octez-node`, `octez-dal-node`,
  `octez-smart-rollup-node`, and `tzel-operator`
- a live rollup `sr1...`
- a live bridge ticketer `KT1...`

It ends with:

1. Alice deposits on L1 and shields into a private note
2. Bob derives a receive address
3. Alice sends a private transfer to Bob
4. Bob syncs and sees the received note

Before you start, make sure the deployed rollup passes:

```bash
/usr/local/bin/tzel-wallet --wallet alice.wallet check
```

If `check` reports missing durable note payloads while the tree size is non-zero,
that deployment cannot support private note sync and should be replaced with a
fresh rollup origination using the committed kernel build.

## 0. Shadownet Network Parameters

The currently deployed TzEL rollup runs on **Shadownet**. The L1 / DAL /
explorer endpoints below are stable; the rollup address and bridge ticketer
are tied to a specific origination and will change if Shadownet is
re-originated.

| Parameter | Value |
|---|---|
| Octez network identifier | `shadownet` |
| Public L1 RPC | `https://rpc.shadownet.teztnets.com` |
| L1 snapshot (rolling) | `https://snapshots.tzinit.org/shadownet/rolling` |
| DAL bootstrap P2P | `dal.shadownet.teztnets.com:11732` |
| Faucet | `https://faucet.shadownet.teztnets.com` |
| TzKT explorer | `https://shadownet.tzkt.io` |
| TzEL rollup address | `sr1Psv7PdY533c4njAW4qg2acbMhi8goqxcK` |
| TzEL bridge ticketer | `KT1RCZzNe8G4VQ94YWqb6Xz4q9WGWVdMWSB4` |
| Default DAL fee (mutez) | `100000` |
| DAL fee address | full PaymentAddress JSON — see §5 |

If you originated your own rollup, substitute your own `sr1…` / `KT1…`
values for the canonical ones above.

> **Known kernel bug, fixed in commit `0c13e3a` (re-originate).** Kernels
> built before that commit, including the one deployed at the address
> above, write durable storage without truncating. When a shield drains a
> deposit pool, the pool keeps its old balance and can be shielded from
> again, which mints value from nothing. Results longer than 2048 bytes
> also fail to store. A kernel upgrade alone does not repair a pool that is
> already stale: the old kernel's state no longer tells a stale balance
> from a real one. Re-originate the rollup with a kernel built from
> `0c13e3a` or later, and treat balances on the old rollup as untrusted.

> **Withdrawal period:** Shadownet's refutation (challenge) window is long.
> `smart_rollup_challenge_window_in_blocks` is `201600` at a 6-second block
> time, so an unshield's L1 outbox transfer only becomes executable
> **~14 days** after the commitment covering it is cemented. The wallet's
> `unshield` command emits the L1 outbox transfer immediately; you then call
> the rollup's `execute_outbox_message` once the window elapses (covered in §10).

## 1. Install The Required Binaries

From the repo root:

```bash
./scripts/install_tzel_binaries.sh --build-only

sudo ./scripts/install_tzel_binaries.sh \
  --skip-build \
  --prefix /usr/local
```

The wallet commands below assume:

- `/usr/local/bin/tzel-wallet`
- `/usr/local/bin/reprove`
- `/usr/local/bin/octez_kernel_message`
- `/usr/local/bin/submit_rollup_config`
- `/usr/local/bin/verified_bridge_fixture_message`
- rollup config admin env files in `/usr/local/etc/tzel/rollup-config-admin-{runtime,build}.env`

## 2. Bring Up The Public Operator Box

On the public server. These steps assume **Ubuntu** (24.04 or later):
`install_octez_ubuntu.sh` installs the Octez packages from Nomadic Labs'
Ubuntu repository with `apt`, so it needs `sudo`. On another distribution,
install `octez-node`, `octez-client`, `octez-dal-node` and
`octez-smart-rollup-node` yourself and skip that line.

**Which Octez version?** Use an Octez release whose protocol list includes
the protocol Shadownet is currently running (see
[teztnets.com](https://teztnets.com), which names the Octez version each
test network expects). A release candidate such as `v25.0~rc1` is needed
only while Shadownet runs a protocol that no stable release supports yet.
The Octez apt repository installs the latest stable release. The TzEL
sandbox tests run against Octez 24.4.

```bash
sudo ./scripts/install_octez_ubuntu.sh
sudo mkdir -p /etc/tzel
sudo cp ops/shadownet/shadownet.env.example /etc/tzel/shadownet.env
```

Edit `/etc/tzel/shadownet.env`:

- set `TZEL_ROLLUP_ADDRESS=sr1Psv7PdY533c4njAW4qg2acbMhi8goqxcK` (or your
  re-originated value — see §0)
- set `TZEL_BRIDGE_TICKETER=KT1RCZzNe8G4VQ94YWqb6Xz4q9WGWVdMWSB4` (or your
  re-originated ticketer)
- set `TZEL_OCTEZ_NETWORK=shadownet` so `octez-node config init` and
  `--network` resolve Shadownet
- set `TZEL_L1_SNAPSHOT_URL=https://snapshots.tzinit.org/shadownet/rolling`
- set `TZEL_DAL_BOOTSTRAP_PEER=dal.shadownet.teztnets.com:11732`
- set `TZEL_DAL_PUBLIC_ADDR=<PUBLIC_IP_OR_DNS>:11732`
- make sure `TZEL_SOURCE_ALIAS` matches the account you will fund and use
- set `TZEL_OPERATOR_BEARER_TOKEN_FILE=/etc/tzel/operator-bearer-token`

The `ops/shadownet/shadownet.env.example` template is the Shadownet operator
template; it does not pre-define `TZEL_OCTEZ_NETWORK`, `TZEL_L1_SNAPSHOT_URL`,
or `TZEL_DAL_BOOTSTRAP_PEER`, so set those three explicitly as above.

Initialize state:

```bash
sudo ./scripts/init_shadownet_operator_box.sh /etc/tzel/shadownet.env
```

Import a funded Shadownet key (top up via the faucet at
`https://faucet.shadownet.teztnets.com` if needed — Shadownet baking
needs ~6000 ꜩ; the L1 account `tzel-operator` injects from only needs
enough to cover gas plus the bridge ticket amounts you intend to
deposit):

```bash
sudo -u tzel octez-client -d /var/lib/tzel/octez-client import secret key tzelshadownet <SECRET_KEY>
```

Create the operator's DAL fee material. `tzel-operator` only publishes a
transaction to DAL if the transaction pays it a fee note, and it checks that
note with the view material of its own fee wallet. The preflight below fails
with `missing operator DAL fee view material` until this file exists. Make a
wallet for the fee, export its receive address (what wallets pay) and its
view material (what the operator checks with), and install the view material
at `TZEL_OPERATOR_DAL_FEE_VIEW_MATERIAL`:

```bash
/usr/local/bin/tzel-wallet --wallet operator-fee.wallet init
# `receive` prints an "Address #N" line, then the address JSON.
/usr/local/bin/tzel-wallet --wallet operator-fee.wallet receive | tail -n +2 \
  > operator-fee-address.json
/usr/local/bin/tzel-wallet --wallet operator-fee.wallet export-view \
  --out operator-dal-fee.view.json
sudo install -m 0640 -o root -g tzel operator-dal-fee.view.json \
  /etc/tzel/operator-dal-fee.view.json
```

Keep `operator-fee.wallet` somewhere safe: it holds the keys that spend the
fees. `operator-fee-address.json` is the address you advertise to wallets
(§5), and `TZEL_OPERATOR_DAL_FEE_ADDRESS_INDEX` in the env file (default
`0`) must be that address's index: `receive` on a fresh wallet gives index 0.
Run `receive` and `export-view` in that order on the same wallet state.

Install and start the units:

```bash
sudo cp ops/shadownet/systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now octez-node octez-dal-node octez-rollup-node tzel-operator
./scripts/shadownet_operator_preflight.sh /etc/tzel/shadownet.env
```

If this machine is behind a firewall, open:

- `TZEL_OCTEZ_NODE_NET_ADDR` TCP
- `TZEL_DAL_NET_ADDR` TCP

## 3. Configure The Live Rollup Once

These commands are one-time per deployed rollup. They must be run from a
checkout of `trilitech/tzel` at the kernel commit currently deployed on
Shadownet (`0bbd0660176432ccfad698b257525d8c3076615f` — the pinned build
commit for this deployment). A divergent kernel will produce a different
`auth_domain` / `*_program_hash`, and the `configure-verifier` payload below
would silently mismatch the running rollup.

```bash
git fetch origin && git checkout 0bbd0660176432ccfad698b257525d8c3076615f
```

Set the shell variables first. Use the canonical Shadownet values from §0
(or substitute your own re-originated values):

```bash
export OPERATOR_URL=http://127.0.0.1:8787
export OPERATOR_BEARER_TOKEN="$(cat /etc/tzel/operator-bearer-token)"

export ROLLUP_ADDRESS=sr1Psv7PdY533c4njAW4qg2acbMhi8goqxcK
export BRIDGE_TICKETER=KT1RCZzNe8G4VQ94YWqb6Xz4q9WGWVdMWSB4
```

Extract the verifier configuration values from the checked-in verified fixture:

```bash
export FIXTURE_JSON=tezos/rollup-kernel/testdata/verified_bridge_flow.json
META_JSON="$(/usr/local/bin/verified_bridge_fixture_message metadata "$FIXTURE_JSON")"

export AUTH_DOMAIN="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["auth_domain"])' <<<"$META_JSON")"
export SHIELD_HASH="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["shield_program_hash"])' <<<"$META_JSON")"
export TRANSFER_HASH="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["transfer_program_hash"])' <<<"$META_JSON")"
export UNSHIELD_HASH="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["unshield_program_hash"])' <<<"$META_JSON")"
```

Submit `configure-verifier` through `tzel-operator`:

```bash
/usr/local/bin/submit_rollup_config \
  --operator-url "$OPERATOR_URL" \
  --bearer-token "$OPERATOR_BEARER_TOKEN" \
  --rollup-address "$ROLLUP_ADDRESS" \
  configure-verifier \
  "$AUTH_DOMAIN" \
  "$SHIELD_HASH" \
  "$TRANSFER_HASH" \
  "$UNSHIELD_HASH"
```

Submit `configure-bridge` through `tzel-operator`:

```bash
/usr/local/bin/submit_rollup_config \
  --operator-url "$OPERATOR_URL" \
  --bearer-token "$OPERATOR_BEARER_TOKEN" \
  --rollup-address "$ROLLUP_ADDRESS" \
  configure-bridge \
  "$BRIDGE_TICKETER"
```

`tzel-operator` automatically falls back to DAL when a config message is too
large for the direct inbox path, which is the normal case for the signed
config payloads now. Each command returns JSON with a `submission.id`; poll
`$OPERATOR_URL/v1/rollup/submissions/<id>` until both submissions reach
`submitted_to_l1`, then verify local services again:

```bash
./scripts/shadownet_operator_preflight.sh /etc/tzel/shadownet.env
curl -fsS http://127.0.0.1:8787/healthz
curl -fsS http://127.0.0.1:28944/global/block/head/hash
curl -fsS http://127.0.0.1:10732/synchronized
```

For a single-command end-to-end smoke on a prepared public box, see:

```bash
TZEL_SMOKE_L1_RECIPIENT=tz1REPLACE_ME ./scripts/shadownet_live_e2e_smoke.sh /etc/tzel/shadownet.env
```

(The script uses whatever network is configured in `shadownet.env`, so with
the env file pointing at Shadownet it exercises Shadownet.)

## 4. Decide Where To Run The Wallet

Simplest option: run the wallet on the public Shadownet host itself.

If you want to run it from another machine, create SSH tunnels first:

```bash
ssh -L 8787:127.0.0.1:8787 -L 28944:127.0.0.1:28944 <server>
```

Then use:

- `http://127.0.0.1:8787` for `operator_url`
- `http://127.0.0.1:28944` for `rollup_node_url`

Load the `tzel-operator` bearer token before creating wallet profiles:

```bash
export OPERATOR_BEARER_TOKEN="$(cat /etc/tzel/operator-bearer-token)"
```

## 5. Create Alice And Bob Wallets

Use a dedicated working directory:

```bash
mkdir -p /tmp/tzel-shadownet-live
cd /tmp/tzel-shadownet-live
```

Create wallet files:

```bash
/usr/local/bin/tzel-wallet --wallet alice.wallet init
/usr/local/bin/tzel-wallet --wallet bob.wallet init
```

> **DAL fee address.** Every shield/transfer/unshield attaches a small
> note encrypted under `dal_fee_address`. The DAL slot publisher who
> includes the transaction earns that note as their inclusion fee, and
> only accepts submissions whose note decrypts under view material they
> hold. Wallets pick a publisher to pay by setting `dal_fee_address` to
> the address that publisher has advertised.
>
> For Shadownet, the DAL slot publisher running on the public host
> advertises the PaymentAddress in
> [`docs/shadownet/operator-fee-address.json`](shadownet/operator-fee-address.json) — copy
> it into your working directory and point your wallet at it. Failure
> modes are covered in §12.

Copy the DAL fee address advertised by the public Shadownet host (from
your `tzel` checkout):

```bash
cp <tzel-checkout>/docs/shadownet/operator-fee-address.json shadownet-operator-fee-address.json
```

Or fetch it directly:

```bash
curl -fsSL \
  https://raw.githubusercontent.com/trilitech/tzel/main/docs/shadownet/operator-fee-address.json \
  -o shadownet-operator-fee-address.json
```

(If you are running your own DAL slot publisher, generate the equivalent
file from its DAL-fee wallet, as in §2: `receive` followed by
`export-view`, in that order from the same wallet state.)

Create wallet profiles for Shadownet (the CLI subcommand is `init-shadownet`):

```bash
/usr/local/bin/tzel-wallet \
  --wallet alice.wallet \
  profile init-shadownet \
  --rollup-node-url http://127.0.0.1:28944 \
  --rollup-address "$ROLLUP_ADDRESS" \
  --bridge-ticketer "$BRIDGE_TICKETER" \
  --dal-fee 100000 \
  --dal-fee-address shadownet-operator-fee-address.json \
  --operator-url http://127.0.0.1:8787 \
  --operator-bearer-token "$OPERATOR_BEARER_TOKEN" \
  --source-alias "$SOURCE_ALIAS" \
  --public-account alice

/usr/local/bin/tzel-wallet \
  --wallet bob.wallet \
  profile init-shadownet \
  --rollup-node-url http://127.0.0.1:28944 \
  --rollup-address "$ROLLUP_ADDRESS" \
  --bridge-ticketer "$BRIDGE_TICKETER" \
  --dal-fee 100000 \
  --dal-fee-address shadownet-operator-fee-address.json \
  --operator-url http://127.0.0.1:8787 \
  --operator-bearer-token "$OPERATOR_BEARER_TOKEN" \
  --source-alias "$SOURCE_ALIAS" \
  --public-account bob
```

Notes:

- `dal_fee_address` is the PaymentAddress that Shadownet's DAL slot
  publisher advertises (full record with `ek_v` and `ek_d`, not just
  the auth fields). Each shield/transfer/unshield encrypts the DAL
  fee note to this address — see the callout above. `--dal-fee-address`
  reads the file once and inlines the JSON into the saved profile;
  editing the file later does not re-read it.
- each `deposit` derives a fresh `pubkey_hash = H_pubkey(auth_domain, auth_root, auth_pub_seed, blind)` for a wallet-controlled auth tree, then L1-tickets the deposit amount to `deposit:<hex(pubkey_hash)>`. Multiple deposits to the same `pubkey_hash` aggregate (top-ups). The shield circuit verifies an in-circuit LMS signature under the recipient's auth tree, binding the entire shield request — only the wallet that holds the auth tree's signing material can drain the pool.
- `public_account` in the profile is vestigial wallet metadata — unshield now emits an L1 outbox transfer directly to a tz/KT1 recipient supplied at unshield time.
- keep Alice and Bob distinct
- **Pool-bound shields are flexible:** the wallet picks `(v, fee, producer_fee)` at shield time, not deposit time. Pool overfunding is fine — the surplus stays available for future shields. Dust attackers depositing to a victim's `pubkey_hash` just add to the victim's pool balance (they're donating mutez they can't drain themselves).

## 6. Fund Alice On L1 And Wait For The Kernel Pool To See The Credit

Deposit into the bridge for Alice's next shield. The wallet derives a fresh `pubkey_hash` from her auth tree plus a per-deposit blind, then asks the bridge to send an L1 ticket to `deposit:<hex(pubkey_hash)>` for the chosen amount. The kernel credits the per-pool aggregated balance.

Before submitting the L1 ticket, the wallet runs preflight checks against the rollup's durable state and refuses if any disagrees:

1. The kernel verifier config (`/tzel/v1/state/verifier_config.bin`) is installed. Deposits before configuration are rejected by the kernel; the L1 ticket would burn for nothing.
2. The kernel's configured bridge ticketer (`/tzel/v1/state/bridge/ticketer`) equals `profile.bridge_ticketer`. A mismatch means the kernel won't accept tickets from this bridge contract.

(The producer-fee receiver isn't checked by the kernel at all — it's enforced by the DAL slot publisher off-chain as their inclusion policy, since the producer fee is the publisher's revenue. The wallet picks `(v, fee, producer_fee, producer_owner_tag)` at shield/transfer/unshield time, not at deposit time, so any publisher-targeting work runs then.)

```bash
DEPOSIT_OUTPUT="$(
/usr/local/bin/tzel-wallet \
  --wallet alice.wallet \
  deposit \
  --amount 400000
)"
printf '%s\n' "$DEPOSIT_OUTPUT"
PUBKEY_HASH="$(awk '/Submitted L1 bridge deposit/ {print $NF}' <<<"$DEPOSIT_OUTPUT")"
```

The wallet prints an L1 operation hash and the pool's pubkey_hash. Wait for the
ticket to land, then poll:

```bash
/usr/local/bin/tzel-wallet --wallet alice.wallet balance
```

Do not continue until `tzel-wallet sync` shows the pool funded:

```text
Synced: ... pool_funded_total=400000, pools_awaiting_credit=0
```

## 7. Shield Alice's Funds

Shield into a self-address first:

```bash
/usr/local/bin/tzel-wallet \
  --wallet alice.wallet \
  --reprove-bin /usr/local/bin/reprove \
  shield \
  --pubkey-hash "$PUBKEY_HASH" \
  --amount 200000
```

The wallet picks `fee = required_tx_fee_now` and `producer_fee` from the profile, signs the shield sighash with the next available LM-OTS key index in Alice's auth tree, generates the proof, and submits.

Expected output includes:

- `Submitted shield draining pool ...`
- `Submission id: sub-...`

Track the submission:

```bash
/usr/local/bin/tzel-wallet \
  --wallet alice.wallet \
  status \
  --submission-id sub-REPLACE_ME
```

Keep polling until the submission reaches a final state. Then sync Alice:

```bash
/usr/local/bin/tzel-wallet --wallet alice.wallet sync
/usr/local/bin/tzel-wallet --wallet alice.wallet balance
```

Acceptance:

- The pool's balance is debited by `v + fee + producer_fee` (and the entry is removed if the pool reaches zero)
- Alice's private available balance becomes non-zero by exactly the recipient note's value

## 8. Derive Bob’s Receive Address

`receive` prints one label line followed by JSON. Save the JSON part to a file:

```bash
/usr/local/bin/tzel-wallet \
  --wallet bob.wallet \
  receive | sed -n '2,$p' > bob-address.json
```

Check the file:

```bash
cat bob-address.json
```

## 9. Send A Shielded Transfer From Alice To Bob

```bash
/usr/local/bin/tzel-wallet \
  --wallet alice.wallet \
  --reprove-bin /usr/local/bin/reprove \
  send \
  --to bob-address.json \
  --amount 50000
```

Expected output includes:

- `Submitted transfer of ...`
- `Submission id: sub-...`

Poll submission status until final:

```bash
/usr/local/bin/tzel-wallet \
  --wallet alice.wallet \
  status \
  --submission-id sub-REPLACE_ME
```

Then sync both wallets:

```bash
/usr/local/bin/tzel-wallet --wallet alice.wallet sync
/usr/local/bin/tzel-wallet --wallet bob.wallet sync

/usr/local/bin/tzel-wallet --wallet alice.wallet balance
/usr/local/bin/tzel-wallet --wallet bob.wallet balance
```

Acceptance:

- Alice has a private balance reduced by the sent amount plus the fixed `100000` mutez burn and the configured DAL-producer fee
- Bob has a private balance equal to the received note

## 10. Unshield Bob's Funds Back To L1

Pick an L1 recipient (Bob's public Shadownet address, or any tz/KT1 you
control) and unshield. The wallet emits an L1 outbox transfer; the rollup's
commitment period must elapse before it can be executed.

```bash
export L1_RECIPIENT=tz1REPLACE_ME

/usr/local/bin/tzel-wallet \
  --wallet bob.wallet \
  --reprove-bin /usr/local/bin/reprove \
  unshield \
  --recipient "$L1_RECIPIENT" \
  --amount 30000
```

Track the submission:

```bash
/usr/local/bin/tzel-wallet \
  --wallet bob.wallet \
  status \
  --submission-id sub-REPLACE_ME
```

Once the submission reaches `submitted_to_l1`, the outbox message is queued.
**On Shadownet the refutation window is ~14 days** (`smart_rollup_challenge_window_in_blocks`
is `201600` at 6-second blocks), so `execute-outbox` only succeeds after the
commitment covering your unshield has been cemented — roughly two weeks after the
batch finalizes. Until then it returns "commitment not yet finalized". Once the
window has elapsed, dispatch the outbox message:

```bash
/usr/local/bin/tzel-wallet \
  --wallet bob.wallet \
  execute-outbox \
  --submission-id sub-REPLACE_ME
```

(or, equivalently, call `octez-client send smart rollup message ...
execute_outbox_message ...` as a manual fallback.)

Verify the L1 transfer landed:

```bash
curl -fsS "https://rpc.shadownet.teztnets.com/chains/main/blocks/head/context/contracts/${L1_RECIPIENT}/balance"
```

## 11. Evidence To Keep

For the first successful live run, save:

- the L1 deposit op hash
- the submission ids returned by `tzel-operator` for `shield`, `send`, and `unshield`
- the submission status JSON for each
- the rollup address and bridge ticketer
- TzKT links for the L1 ops (https://shadownet.tzkt.io/<op_hash>)
- the L1 outbox-execution op hash
- wallet `balance` and `sync` output before and after

## 12. Failure Modes To Watch

- `pending_dal` that never progresses:
  - DAL node is up, but slot publication / commitment inclusion is not advancing
- `unattested`:
  - the public DAL node is not reachable enough from the network
- `pool_funded_total=0` even after the L1 deposit lands:
  - bridge config is wrong, the kernel did not parse the ticket, or the rollup node is not following the right rollup
- `sync` finds nothing after the submission reaches a successful state:
  - rollup node is stale, wrong `rollup_node_url`, or wrong wallet profile
- Shield rejected with "deposit pool balance too small":
  - the pool wasn't credited with enough mutez for `v + fee + producer_fee`. Send another L1 ticket to the same `deposit:<hex(pubkey_hash)>` recipient (top-up); shielding can be retried once sync sees the larger balance.
- Shield rejected with "fee below minimum":
  - the rollup's `required_tx_fee` ticked up since the wallet quoted it. Re-run shield (the wallet re-quotes on each invocation); regenerate the proof if necessary.
- `tzel-operator` returns `502 DAL fee note is not detectable by the configured operator fee address`:
  - `dal_fee_address` does not match the address Shadownet's DAL slot publisher advertises. Re-run `profile init-shadownet` with `--dal-fee-address shadownet-operator-fee-address.json` (or patch `wallet.json.network.json` in place — the field is embedded JSON).
- `execute-outbox` rejected as "commitment not yet finalized":
  - the Shadownet refutation (challenge) window (~14 days) has not elapsed. Wait and retry.

## 13. Minimal Success Bar

We can say "Shadownet shielded tx is working" when all of the following are true:

- one live `deposit -> shield` succeeds
- one live `send` succeeds (Bob can independently sync and observe the received note)
- one live `unshield -> execute-outbox` round-trip lands the funds back on L1
- the flow is reproducible on the public Shadownet host from a clean wallet directory

## 14. Multiasset / FA2 Flows

All commands in sections 6–10 default to tez. To exercise an FA2 token the
wallet exposes an `--asset` flag on `deposit`, `shield`, `send`, and `unshield`.
Accepted values:

- omitted / `""` / `tez` / `0` / `0x0000...0000` → `ASSET_TEZ` (the default)
- 32-byte hex (with or without `0x` prefix) → that asset_id literal
- the asset_id is `H("tzel:asset:" || ticketer_kt1)`; the CLI helper
  `derive-asset-id` (`services/tzel/src/bin/derive_asset_id_cli.rs`) computes
  it from the ticketer KT1 string.

### Differences from the tez flow

The FA2 deposit / shield / unshield flow has one operationally important
difference: the rollup's producer-fee output is permanently tez. Concretely:

- **FA2 deposit**: requires the FA2 bridge ticketer to be in the kernel's
  registered set (`COMPILE_TIME_FA2_BRIDGES`). Off-chain, the user must call
  the FA2 contract's `%update_operators` to authorise the bridge ticketer to
  pull `amount` of the configured `token_id` from them, THEN call the bridge
  ticketer's `%mint(amount, receiver, rollup)`. The bridge handles the FA2
  `%transfer` and L2 ticket emission.

- **FA2 shield**: requires the user to have BOTH an FA2 pool AND a tez pool
  at the same `pubkey_hash`. The wallet debits `v` from the FA2 pool and
  `tx_fee + producer_fee` from the tez pool (because both the burned rollup fee
  and the producer-fee output note are permanently tez, regardless of which
  asset the shield moved). If the user only has an FA2 pool, the shield rejects
  with a clear error pointing at the missing tez pool. The wallet's
  `cmd_shield_rollup` enforces this client-side; the kernel re-enforces it on
  prepare-shield.

- **FA2 send / transfer**: any transfer that moves an FA2 amount must ALSO
  spend some tez (to pay the burned `fee` and the producer fee). The wallet's
  `select_notes_of_asset` picks both an FA2 input set covering the recipient
  amount and a tez input set covering the fees. Combined input count must be
  ≤ 5 (the circuit's input cap); if the user's notes can't be packed under
  that limit, the wallet asks them to consolidate first.

- **FA2 unshield**: dispatches the L1 burn via the FA2 ticketer registered
  for the asset. The recipient string is the user's L1 address (tz1/tz2/tz3
  or KT1 — the kernel accepts both). The producer-fee note is, again, tez.

### Operational sanity

- `cmd_scan` (the demo HTTP scan path) is tez-only. Use `cmd_rollup_sync`
  instead for FA2 wallets — it routes through the rollup node's asset-aware
  RPC.
- Watch wallets (view / outgoing modes) recover FA2 notes correctly as of
  the W1/W2 fixes — they iterate the candidate-asset registry when
  recomputing commitments. Old (pre-fix) watch wallets silently dropped
  every FA2 receipt; upgrade the wallet binary if you observe missing FA2
  balances on a view-mode export.
