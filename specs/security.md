# TzEL v2: Security Notes

This document is informative, not normative. The canonical protocol rules and encodings are in `specs/spec.md`. TzEL is deployed as a Tezos X zone: a runtime (`tezosx-tzel-runtime`) inside the Tezos X kernel, specified in `specs/tezosx.md` and `specs/tezosx-detailed.md`.

## Security Properties

- **Balance conservation:** values are u64, range checked byte by byte in the guest, and the circuits enforce exact input/output equality as integer sums (byte column by byte column, with bounded carries), so they cannot wrap. With multiasset, balance is per-asset: the circuit enforces `tez_in = tez_out + fee` and `primary_in = primary_out` separately (see Multiasset Security below).
- **Double-spend resistance:** nullifiers are unique per spent note position, pairwise distinct within a transaction (the guest checks it, and so does the zone), and checked against the zone's global nullifier set.
- **Nullifier binding:** `nk_spend -> nk_tag -> owner_tag -> cm` binds the commitment to the nullifier key material.
- **Spend authority:** the STARK proves both knowledge of `nk_spend` and a valid LMS (RFC 8554 structure) signature over the sighash. No external signature verification is required.
- **On-chain spend unlinkability:** auth leaves, public keys, and spend signatures do not appear in public outputs.
- **Commitment privacy:** commitments are hiding through `rcm`; nullifiers use a separate role and do not reveal commitments directly.
- **Post-quantum profile:** Keccak-256 for every hash a circuit computes (`circuit/HASHES.md`), BLAKE2s for client-side derivations, FrodoKEM-976 (plain LWE), a hash-based one-time signature, and hash-based STARK proofs from leanVM. It does not rely on elliptic curves or lattice signatures.
- **Zero knowledge:** every user proof is made in leanVM's zk mode (the trilitech/leanVM fork's patch, after VEIL), at rate 1/16, and verifiers refuse plain user proofs (`tzel_verifier::ZERO_KNOWLEDGE`). Only an aggregation root is plain: its witness is the users' zk proofs, which reveal nothing beyond their statements. The zk mode's argument is written in the fork's `doc/zk-mode.md`; it is not yet formalized.

## Trust Model

### What the kernel checks

The zone's runtime trusts nothing that an operation, the sequencer or an aggregator asserts about validity. For every operation, alone or a member of a batch, it:

- rebuilds the operation's output preimage and sighash from the public values the operation carries (`statement` in `tezosx-tzel-runtime`), and checks that the preimage names the program hash of the operation's kind (`ProgramHashes::leanvm()`, a kernel constant);
- for a lone operation, verifies its zk proof against the program of its kind and input count, at rate 1/16 (`DirectProofVerifier::validate`); for a batch, verifies the one aggregate root against every member's rebuilt statement (`DirectProofVerifier::validate_aggregate_batch`, `specs/aggregation.md`), including the root's deferred claims on the programs' and the tree guests' bytecodes. It never verifies the members' own zk proofs, which do not reach the chain. The batch wire format carries the member count and the root, not the members' preimages, so a root cannot be paired with statements the aggregator chose;
- checks `auth_domain` against the zone's, fixed at activation from the network's chain ids and a deployment salt;
- checks the root against the window of recent roots (any past root, for an operation forced through the delayed inbox), the nullifiers' pairwise distinctness and freshness, that a shield has not been applied before, the deposit pools' funding, the per-asset supply, the tree's capacity, the recipient grammar and the payout, and that the burned fee covers the operation's gas at the current base fee;
- binds the posted notes to the proved commitments and note-data hashes.

The checks other than the proof run before it, so a replayed or stale operation costs no verification. A batch's members are applied in order, and a member that fails a state check is skipped alone: the root says nothing about state. One invalid user proof makes an aggregator unable to prove its batch, so the aggregator leaves that transaction out (`Transaction::from_bundle` refuses it first).

The kernel relies on the DAL for availability only: it checks every payload's length and hash against the reference the operation carries.

### What the sequencer and aggregators can do

- **The sequencer** orders operations and can delay or censor them. It cannot forge, alter or replay them. Forced inclusion (a delayed-inbox message pointing to a payload the user published on the DAL) bounds censorship of lone operations; batches do not use that lane.
- **An aggregator** can leave a transaction out of its batch, and nothing else: the user can then submit it alone or through another aggregator. The producer fee is fixed by the user at proving time (in the signed sighash), so an aggregator or publisher is paid only by users who chose it.
- **The burned fee** goes to nobody, so the sequencer floods blocks at the same price as anyone.

### What the wallet trusts

The reference wallet (`tzel-wallet`, `apps/wallet`) reads the zone through a node's RPCs: an EVM node's public JSON-RPC (head, `tzel_sendRawOperation`) and its state RPC (`stateValue`, `stateSubkeys`, served on a node's private endpoint, so in practice a node the user runs), and a DAL or L1 node to publish payloads.

- **The state node is trusted for liveness and completeness, not for funds.** A lying node can hide notes, report notes that are not in the tree, or report false spends. It cannot make the wallet sign anything that sends funds elsewhere: every proof binds the wallet's own sighash, and the zone rejects a spend against a root it never had. The wallet accepts an incoming note only after recomputing its commitment from decrypted plaintext and local address metadata, so a fabricated note it accepts is at worst one that later fails to spend.
- **Spends are derived from receipts.** The wallet learns which of its notes are spent from the nullifiers in the block receipts it downloads while syncing, not from one state query per nullifier, so the node does not learn which nullifiers the wallet cares about.
- **Spent notes are archived, not deleted, and `rescan` recovers.** A note the wallet believes spent stays in its file, so a false spend reported by a lying or forked node can be undone: `tzel-wallet rescan` re-syncs from scratch and rebuilds note and spend state from the receipts, the remedy once the user points the wallet at an honest node.
- **Transport.** Non-loopback RPC, state and DAL URLs must be `https`; plain `http` to another host is refused unless the run passes `--insecure-http` or the profile was saved with `--allow-insecure-http`, for local testing. The remote proving service's URL follows the same rule. A man in the middle could otherwise mount every lying-node attack above.
- **Fees reported by the node are capped.** The node reports the required burned fee; the wallet adds its margin and refuses an operation whose fee exceeds the profile's `max_fee_mutez` (default 1 tez) unless the command is given `--allow-fee-above-max`, so a lying node cannot make the wallet burn an arbitrary amount. The margin is bounded (`fee_margin_percent` 100 to 300) and the fee is printed before proving.
- **Remote proving sees the witness.** A remote proving service learns the witness of what it proves: values, and the `nk_spend` and `auth_root` of the addresses involved, so their past and future spends (see Privacy and Leakage). It cannot redirect funds: the wallet signs the sighash before proving, and verifies the returned proof locally, against its own pinned program hashes and the statement it built, before publishing anything, so a wrong or malformed proof is never submitted.

## Privacy and Leakage

- **Input count is public:** the number of published nullifiers reveals `N`.
- **Transaction shape and timing are public:** observers still learn transaction type, ordering, batch membership, and how many change notes an unshield carries.
- **Delegated provers get per-address spent-state visibility:** the prover sees per-address values such as `nk_spend_j` and `auth_root_j`. Given public commitments, positions, and the public nullifier set, a prover with `nk_spend_j` can compute candidate nullifiers for one address and learn which public notes for that address have been spent. This is stronger than mere same-address linking.
- **Aggregators see little more than the chain:** an aggregator receives users' zk proofs and notes, which reveal nothing beyond the statements that will be published anyway, plus when and from where each was submitted.
- **Detection tags are only a filtering aid:** the false-positive rate `2^(-k)` is not, by itself, a meaningful privacy guarantee.
- **Outgoing viewing is sender-scoped:** `outgoing_seed` decrypts sender-recovery ciphertexts for outputs created by the same wallet. It does not detect arbitrary incoming notes, compute nullifiers, or grant spend authority.
- **Deposits are public:** a deposit is an ordinary transaction of a public account to a pool named by its `pubkey_hash`, so it links that account to the pool and to the shield that drains it.
- **No expiry in spend authorization:** a delegated prover can withhold a completed authorization until one of its nullifiers is consumed elsewhere. This is a protocol-level anti-withholding gap, not a circuit bug.

## Honest-Sender and Ciphertext Caveats

- **Detection is honest-sender:** a malicious sender can post bogus `ct_d`, causing detection to fail. The recipient then has to rely on viewing-key scanning.
- **Viewing ciphertext correctness is not proven in-circuit:** the proof binds ciphertext bytes, not that `ct_v` / `encrypted_data` decrypt to the same `(v, rseed, memo)` used in the commitment.
- **Recipient address fields are not self-authenticating to the sender:** shield and transfer outputs can be created with malformed `auth_root` / `pub_seed` / `nk_tag`, producing unspendable notes. This is sender self-griefing, not theft.
- **Memo integrity is transport integrity, not semantic correctness:** `memo_ct_hash` prevents relayer mutation of posted note ciphertext fields, but does not prove that the sender encrypted the intended plaintext.
- **Wallets must recompute commitments before showing funds as received:** detection and decryption alone are not enough; note acceptance should be based on exact recomputation of `cm` from local address metadata and decrypted plaintext.

## Wallet and One-Time-Key Safety

- **LM-OTS key reuse is catastrophic:** reusing a one-time key across two transactions can expose enough chain preimages for forgery.
- **Addresses have finite signing capacity:** each address has `2^AUTH_DEPTH` one-time keys. Addresses must be rotated before exhaustion.
- **Wallet state is part of the security boundary:** stale backups, multi-device races, or failed submissions that roll back key allocation can cause one-time-key reuse.
- **Implementations must persist state durably before submission:** this includes per-address one-time (LM-OTS) key index advancement and any note/account state used to avoid key reuse.
- **Backup restore needs operational discipline:** restoring an older wallet file can roll back the next LM-OTS key index and re-enable catastrophic one-time-key reuse. The reference wallet mitigates this: it keeps the index floor in a sidecar next to the wallet and in a host-wide floor keyed by the wallet's fingerprint (`$TZEL_WALLET_STATE_DIR`, else `$XDG_STATE_HOME/tzel`, else `~/.local/state/tzel`), signs from the largest of the three, and when a wallet looks restored (behind a floor, copied without its sidecar, the `TZEL_WALLET_ACCEPT_MISSING_LMS_FLOOR` override, or seed-only recovery) skips every address a random 512 to 2048 keys ahead (an address has 2^15 keys, so at least 16 such restores fit). The host-wide directory also keeps a random per-host install ID, which every save records in the sidecar: a wallet directory restored or copied onto another host (sidecar included) names another host's ID, or has signed with no host-wide floor there, and so is treated as restored too. A backup restored after more than 512 spends from the lost copy can still reuse keys: keep backups fresh. A wallet directory shared between machines through a sync service is unsafe: two machines signing before it syncs can reuse a key, and each switch of machine burns up to 2048 keys per address.
- **One wallet process at a time:** every signing command holds an OS advisory lock (`flock`) on `<wallet>.lock`; the kernel releases it however the process exits, so there is no stale-lock recovery path in which two processes could both proceed and sign with the same LM-OTS index. On load, a materialized address whose BDS state disagrees with its recorded key index is refused, and the floor sidecar is checked against the index signing will actually use.
- **Reference wallet files are plaintext:** the current wallet format stores `master_sk` and address state unencrypted on disk (mode `0600`). At-rest encryption and memory zeroization remain future hardening work.

## Deployment Notes

- **Unshield recipients are runtime-qualified strings:** unshield binds `recipient_id = H(UTF8(recipient))` over `tezos:<tz1|tz2|tz3|tz4|KT1 address>` or `ethereum:0x<40 lowercase hex digits>`, with no trimming or case folding, so each recipient has one encoding. A tez payout is a balance credit with no code execution, so an unshield cannot fail on or be re-entered by its recipient. Tez is paid to `tz1`, `tz2` and `tz3` accounts and to EVM accounts; `tz4` and `KT1` recipients, EVM precompiles and system addresses are refused. A token unshield pays nothing out: it leaves a claim keyed by the recipient, who must be in the token's home runtime and is not a vault, a precompile, a system address or an enshrined contract; the vault pays the claim out in the token. A change to the grammar must be versioned.
- **Shield proofs are signature-bound and domain-bound:** every prover-rewritable field (auth_domain, pubkey_hash, value, fees, recipient and producer commitments, memo ciphertext hashes, the asset) is in the shield sighash and signed by an in-circuit LMS signature under the recipient's auth tree. Cross-network replay fails because `auth_domain` is in both the sighash and the pubkey_hash. Prover-side redirection fails because the zone checks the proof's public outputs against the operation's fields, and a delegated prover holding the witness still cannot re-sign the sighash without the wallet's LMS signing key.
- **Deposits aggregate per pool:** every deposit adds to a balance keyed by `(asset_id, pubkey_hash)`: a tez deposit to `http://tzel/deposit/<pubkey_hash>` (that route credits tez only), a token deposit through the token's vault (`/vault/deposit`), where `pubkey_hash = H_pkh(auth_domain, auth_root, I, blind)`. Partial draws are supported. A dust attacker mirroring a victim's pool only donates to the victim: the wallet that knows the blind chooses any draw it can afford. A token shield also debits `fee + producer_fee` from the tez pool at the same `pubkey_hash`.
- **Shield delegation has the same trust profile as transfer / unshield:** the in-circuit LMS verification means the wallet must be online to sign each shield (one LM-OTS key consumed per request). A delegated prover can still see the witness, but cannot construct a different draw.
- **Proof verification must remain bound to the intended programs and authorization domain:** the programs, their hashes and `auth_domain` are kernel constants; changing them is a kernel upgrade.

## Multiasset Security

- **Per-asset balance is enforced via 2-accumulator constraints:** so that the guest never groups values by an unbounded set of asset ids (and its run does not depend on which assets the private notes carry), the witness declares one primary non-tez asset `A` per transaction, the guest requires `A != ASSET_TEZ`, and every input/output asset is pinned to `{ASSET_TEZ, A}`. The accumulators `tez_in/tez_out` and `primary_in/primary_out` close per asset. An unshield's `v_pub` is routed to the accumulator of `asset_pub`; an earlier implementation that added `v_pub` to the tez side regardless of `asset_pub` let tez-only inputs fund a token exit.
- **Producer fee is permanently tez:** asserted in-circuit (the shield's producer note is fixed to tez; `asset_4 == ASSET_TEZ` in transfer; `asset_fee == ASSET_TEZ` in unshield). The DAL publisher receives a tez note regardless of which asset moved. Justification: a publisher paid in an illiquid token would starve the inclusion market.
- **Token shields require a tez pool at the same pubkey_hash:** because the producer-fee output and the burned fee are tez, the zone debits `fee + producer_fee` from the `(ASSET_TEZ, pubkey_hash)` pool when shielding a token. Debiting them from the token pool would create tez out of nothing.
- **Tokens enter only through their own runtime's vault:** the ERC-20 vault can name only EVM tokens and the FA2 vault only Michelson runtime tokens; deposits credit the balance the vault actually received; a token unshield creates a claim paid in the token and never mints tez; supply is checked per asset (`specs/tezosx-detailed.md` §6–7).
- **Watch wallets iterate the candidate-asset list:** view-mode and outgoing-mode watch wallets cannot tell which asset a note carries from `cm` alone, so they recompute `cm_expected` under each candidate asset and pick the match. A watcher that assumes tez silently drops token notes.

## Known Open Issues

Found in audits and not yet fixed, because each needs a design decision. Proof aggregation has its own list in `specs/aggregation.md`; the zone's open questions are in `specs/tezosx-detailed.md` §11.

- **The Lean model is of the previous guest:** `lean/` models the RISC-V guest over BLAKE2s; its `[Impl]` theorems are not about the shipped zkDSL guest (`lean/STATUS.md`, "Pending migration"). Until the port, the circuit's soundness rests on review and on its tests against `tzel-core` and `tzel-hashes`.
- **Raw-preimage fallback in core:** `transition_public_outputs` treats an output preimage without a bootloader header as raw public outputs. It is unreachable on the verified paths (the verifier requires the header first, and the zone builds every preimage itself), and unit tests rely on it; any new caller that skips the verifier must not. `wrapped_public_outputs` has no fallback.
- **Program provenance rests on the build:** the program hashes are hashes of the compiled programs' Fiat-Shamir IVs, and the verifier embeds the programs it compiles at build time from `circuit/guests/tzel.py` with the pinned leanVM compiler, checking each embedded bytecode against the compiled one. Soundness therefore rests on the pinned compiler and the audited guest source; a reproducible build of the kernel is what lets others check the embedded programs.
- **The proving service sees the full witness:** a delegated prover learns the nullifier key of the addresses it proves for, and can link their past and future spends. It cannot redirect funds (the in-circuit signature binds outputs).

## Additional Cryptographic Assumptions and Review Burden

- **KEM failure is primarily a privacy failure:** memo confidentiality, recipient privacy, and detection degrade if FrodoKEM breaks; spend authority does not directly derive from the KEM. FrodoKEM was chosen over ML-KEM because it relies on unstructured LWE rather than module lattices, at roughly 14x the ciphertext and key size.
- **The hash-based spend-authority construction is standard-shaped, not standard-instantiated:** it has RFC 8554's structure (NIST SP 800-208): the digit extraction, checksum, chains, tree and the Appendix A private-element derivation (over BLAKE2s). The reference implementation is generic over the hash layout and checked against the RFC test vectors under SHA-256. The verifier's hashes are Keccak-256 roles with the identifier and indices in a tagged trailer (`circuit/HASHES.md`), which no registered parameter set allows. TzEL verifiers also accept only signatures whose verifier chain work hits a fixed target sum (the signer grinds the randomizer `C`); this rejects some valid RFC 8554 signatures but accepts none that RFC 8554 would reject, so it cannot weaken unforgeability, and it keeps the in-circuit verification cost independent of private data. The RFC 8554 security analysis models `H` as a random oracle, which is the property relied on for Keccak-256 with distinct role tags.
- **Proof shape must not depend on private witness data:** a zk proof reveals each leanVM table's height, so a row count that moves with private data leaks whenever it can cross a boundary. The guest is therefore written constant-flow on private values: LM-OTS chains visit all three steps (the target sum fixes the total work), and Merkle and LMS path ordering and the tez/primary asset routing take branches of equal cost. `table_heights_do_not_depend_on_the_witness` (circuit tests, transfer and unshield) checks that table heights are identical across private variations for a public shape.
- **KEM key anonymity should be treated as an explicit assumption:** the protocol benefits from recipient-key anonymity properties beyond plain IND-CCA2 confidentiality.
