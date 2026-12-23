# Documentation Map

Read in this order:

1. [../README.md](../README.md): project overview, quick start, workspace
   layout
2. [../specs/spec.md](../specs/spec.md): protocol definition
3. [../specs/tezosx-detailed.md](../specs/tezosx-detailed.md): TzEL as a zone
   of Tezos X: wire format, durable layout, fees, RPCs (the high-level design
   and its decisions are in [../specs/tezosx.md](../specs/tezosx.md))
4. [../apps/README.md](../apps/README.md): `tzel-wallet` and how it reaches
   the zone; [tokens](../apps/README.md#tokens-erc-20-and-fa2): ERC-20 and
   FA2 deposits through the zone's vaults, token operations and claims
5. [wallet_detection_service.md](./wallet_detection_service.md): watch-only
   wallets and the `tzel-detect` service, including multiasset note recovery

Also:

- [../specs/aggregation.md](../specs/aggregation.md): aggregating zk user
  proofs into one root per batch
- [../specs/security.md](../specs/security.md): security notes and known
  limitations
- [../specs/rationale.md](../specs/rationale.md): design rationale
- [whitepaper.tex](./whitepaper.tex): lite whitepaper (motivation,
  architecture, security model), built with the landing page
  [index.html](./index.html) by `.github/workflows/whitepaper.yml`

The standalone smart-rollup deployment that preceded the zone (its kernel,
operator, bridge contracts, runbooks and tutorial) is preserved at the git
tag `standalone-rollup-final`.
