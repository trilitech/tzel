# Documentation Map

This directory is the entry point for the project documentation.

## Start Here

- [../README.md](../README.md)
  - project overview, local quick start, workspace layout
- [../specs/spec.md](../specs/spec.md)
  - protocol definition
- [../specs/tezosx-detailed.md](../specs/tezosx-detailed.md)
  - TzEL as a zone of Tezos X: wire format, durable layout, fees, RPCs
- [../specs/aggregation.md](../specs/aggregation.md)
  - aggregating zk user proofs into one mixed root per batch
- [../specs/security.md](../specs/security.md)
  - security notes and known limitations
- [whitepaper.tex](./whitepaper.tex)
  - lite whitepaper for readers who want the motivation, architecture, and
    security model without the full normative encoding spec

## Guides

- [../apps/README.md](../apps/README.md)
  - the wallets, and how `tzel-wallet` reaches the zone
  - [tokens](../apps/README.md#tokens-erc-20-and-fa2): ERC-20 and FA2
    deposits through the zone's vaults, token shields, transfers and
    unshields, and claims, with a walkthrough per token kind
- [wallet_detection_service.md](./wallet_detection_service.md)
  - watch-only `tzel-wallet` flow and `tzel-detect`, including
    multiasset note recovery (view + outgoing watch modes try every
    asset the zone registers)

## Wallets

- `tzel-wallet`
  - the zone's wallet: reads the zone through a node's JSON-RPC,
    publishes payloads on the DAL, submits operations to the sequencer;
    prints the deposit and claim calls of tez and of ERC-20 and FA2 tokens
    for the user's public account to sign
- `tzel-detect`
  - watch-only service built on the same wallet model

## Deployment Docs

- [../ops/prover/README.md](../ops/prover/README.md)
  - prover deployment layout

## Website Assets

- [index.html](./index.html)
  - landing page
- [pq.png](./pq.png)
  - landing page image asset

## History

The standalone smart-rollup deployment (its kernel, operator, bridge
contracts, Shadownet and PQPark runbooks, and tutorial) is preserved at the
git tag `standalone-rollup-final`.

## Suggested Reading Order

1. [../README.md](../README.md)
2. [../specs/spec.md](../specs/spec.md)
3. [../specs/tezosx-detailed.md](../specs/tezosx-detailed.md)
4. [../apps/README.md](../apps/README.md)
5. [wallet_detection_service.md](./wallet_detection_service.md)
