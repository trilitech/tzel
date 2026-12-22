# Wallet Detection And Viewing Service

This repo supports a delegated watch-only flow built on top of `tzel-wallet`
and a small HTTP detection service in `tzel-detect`.

The intended separation is:

- the spending wallet keeps `master_sk`, LMS auth-tree state, and spend authority
- exported watch material feeds a separate watch wallet file
- `tzel-detect` owns only that watch wallet file and exposes sanitized status

## Modes

- `detect`
  - export only the detection root
  - can scan for candidate note matches by address index
  - cannot decrypt memo/value
  - cannot mark notes spent
  - can produce false positives by design

- `view`
  - export `incoming_seed` plus public address metadata
  - can decrypt and validate incoming notes
  - cannot spend
  - cannot mark notes spent because it does not have spend authority

- `outgoing`
  - export `outgoing_seed`
  - can recover metadata for outputs created by this wallet
  - cannot detect arbitrary incoming notes
  - cannot spend or compute nullifiers

## Export

From the spending wallet:

```bash
tzel-wallet --wallet alice.json export-detect --out alice.detect.json
tzel-wallet --wallet alice.json export-view --out alice.view.json
tzel-wallet --wallet alice.json export-outgoing --out alice.outgoing.json
```

## Create A Watch Wallet

Create a watch-only state file from exported material:

```bash
tzel-wallet --wallet alice.watch.json watch init --material alice.view.json
```

Save a zone profile against that watch wallet. A watch wallet only reads, so
it needs no DAL publisher:

```bash
tzel-wallet --wallet alice.watch.json profile init \
  --rpc-url http://127.0.0.1:8545 \
  --state-rpc-url http://127.0.0.1:8546 \
  --producer-fee 1 \
  --producer-address producer-address.json
```

`--state-rpc-url` is the private endpoint of a node of the zone, which
serves `stateValue`; the sync reads the receipts of past blocks, so that node
must keep their state (see `apps/README.md`). Shield deposits are
pool-keyed: each deposit pool is identified by
`pubkey_hash = H(auth_domain, auth_root, auth_pub_seed, blind)` and the
wallet stores `(blind, address_index)` so it can re-derive the
`pubkey_hash` and prove ownership at shield time. Watch-only material
exposes no spending material and cannot construct shield witnesses.

## Sync Manually

```bash
tzel-wallet --wallet alice.watch.json watch sync
tzel-wallet --wallet alice.watch.json watch show
```

`watch show` returns sanitized state only. It does not print the embedded
viewing or detection material.

## Run The Detection Service

```bash
tzel-detect --wallet alice.watch.json --bind 127.0.0.1:8789 --interval-secs 5
```

Endpoints:

- `GET /healthz`
- `GET /v1/status`
- `POST /v1/sync`

`/v1/status` and `/v1/sync` need a bearer token. On first start the service
makes one, 32 random bytes in hex, in `<wallet>.api-token` next to the watch
wallet (mode 0600; a token file others can read is refused), and logs that
file's path, never the token:

```bash
curl -H "Authorization: Bearer $(cat alice.watch.json.api-token)" \
  http://127.0.0.1:8789/v1/status
```

On a loopback `--bind` (the default `127.0.0.1:8789`) every request, `/healthz`
included, must also name a loopback host (`127.0.0.1`, `[::1]` or
`localhost`, with an optional port) in its `Host` header: a web page that
rebinds its own domain to 127.0.0.1 is refused (403). A non-loopback
`--bind` takes any `Host`, still needs the token, and logs a warning: the
service speaks plain HTTP, so put it behind a TLS proxy rather than expose
it.

`/v1/status` returns sanitized watch state:

- `detect` mode returns candidate matches
- `view` mode returns validated incoming notes and aggregate incoming total
- `outgoing` mode returns recovered sender-created outputs and aggregate outgoing total

## Installed Deployment

The shared installer places `tzel-detect` alongside the other deployable
TzEL binaries:

```bash
./scripts/install_tzel_binaries.sh --build-only
sudo ./scripts/install_tzel_binaries.sh --skip-build --prefix /usr/local
```

## Operational Notes

- detection-only mode is intentionally lossy and can emit candidate false positives
  (false-positive rate per garbage note ≈ 2^-DETECT_K = 2^-10, ~0.1% — bounded
  paid noise, not a privacy guarantee)
- viewing mode validates recovered note commitments using exported address metadata
- neither mode can infer spent status without the spend key
- the HTTP service intentionally returns status only; the watch wallet file
  remains the only place where viewing or detection material is stored

## Multiasset Notes

Watch wallets are multi-asset-aware as of the Phase E multiasset upgrade:

- The encrypted note payload does NOT carry `asset_id` — that would force a
  wire-format bump and a circuit change. Instead, recovery iterates the candidate
  assets (tez first, then each asset the zone registers under `/tzel/state/asset/`,
  read at every sync) and recomputes
  the note commitment under each candidate `asset_id`. The asset whose commitment
  matches the on-chain `cm` is the asset that note carries. A token asset's id
  is `H("tzel:asset:" || token_ref ";k=" k)` (`specs/tezosx-detailed.md` §6.2),
  so each exponent of a token is a candidate of its own.
- Both view-mode and outgoing-mode watchers do this iteration (`view_record_for_note`
  and `outgoing_record_for_note` in the wallet codebase). Pre-fix watchers hardcoded
  `ASSET_TEZ` and silently dropped every FA2 note — bugs W1/W2, fixed in commit
  `6973d82`. Watch-mode UX was broken (auditors / outgoing-history viewers lost
  visibility of FA2 receipts and sends), though there was no fund loss because
  full wallets always iterated candidate assets.
- The `tzel-detect` daemon supports all three watch modes (Detect, View, Outgoing).
  The binary name only telegraphs the most-restricted mode; the daemon logs the
  loaded watch wallet's mode at startup (one of `DETECT mode` / `VIEW mode` /
  `OUTGOING mode`) so operators see which key class is actually in the daemon's
  address space. Running `tzel-detect` against a View-mode watch file means full
  memo decryption runs on the daemon host — treat that host accordingly.
- The recovered `ViewedNoteRecord` and `OutgoingNoteRecord` carry the matched
  `asset_id` field so downstream tooling (balance widgets, export pipelines)
  can label receipts and sends correctly by asset.

### Watcher resource limits

The wallet caps JSON-RPC answers from the zone's node at 16 MiB so a malicious
node returning a multi-GB answer cannot OOM the watcher. The
background scan tick logs errors via stderr instead of swallowing them silently,
so a misconfigured daemon surfaces failures rather than spinning indefinitely
in a broken state.
