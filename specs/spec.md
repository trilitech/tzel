# TzEL v2: Post-Quantum Private Transaction Spec

**WARNING: This protocol is under active development. Neither the design nor the implementation should be assumed secure. Do not use for real value.**

This document is the normative protocol and encoding specification. Security and operational commentary is collected in `specs/security.md`. Design rationale is collected in `specs/rationale.md`.

## Overview

A UTXO-based private transaction system with:

- **Merkle commitment tree** for note storage
- **Nullifiers** for double-spend prevention
- **STARKs from leanVM**: the circuits are one zkDSL guest (`circuit/guests/tzel.py`) compiled for upstream leanVM, one program per operation and input count. Each transaction has one zk proof, made in leanVM's zk mode; an aggregator may replace a batch's proofs by one aggregate root (`specs/aggregation.md`). See [Proof System](#proof-system).
- **A Tezos X zone**: TzEL runs as a runtime of the Tezos X kernel (`tezosx-tzel-runtime` in the Tezos X repository; `specs/tezosx.md`, `specs/tezosx-detailed.md`). Its operations are a Tezos X transaction kind of their own, unsigned and authorized by their proofs; value enters through deposits from the EVM and Michelson runtimes and leaves to accounts of either.
- **Post-quantum cryptography**: Keccak-256 for every hash a circuit computes (`circuit/HASHES.md`), BLAKE2s for client-side derivations, FrodoKEM-976-SHAKE for memos/detection, LMS / LM-OTS (RFC 8554's structure over the Keccak hash layer) for spend authorization verified inside the STARK, STARKs for proofs. No elliptic curves.
- **Delegated proving**: untrusted provers generate the STARK proof; the LMS signature is included in the witness and verified inside the STARK, so the proof itself proves spend authorization
- **Unlinkable spend authorization**: each spend uses a fresh one-time LM-OTS key from the address's LMS tree of one-time public keys. The tree root stays private inside the STARK, so on-chain outputs cannot be linked back to the spender's address.
- **Penumbra-inspired key hierarchy**: spending and address material in separate branches
- **Per-address nullifier binding**: nullifier keys are bound into commitments via owner tags

---

## Key Hierarchy

Notation: quoted labels such as `"spend"`, `"view"`, or `"lms-I"` denote **fixed felt domain-tag constants**, not UTF-8 strings that are themselves hashed first. The exact encoding of these tag constants is defined below in [Domain Tag Constants](#domain-tag-constants). In particular:

- `H("spend", x)` means `H(TAG_SPEND, x)`
- `H("view", x)` means `H(TAG_VIEW, x)`
- `H("rcm")` means `H(TAG_RCM)`

```text
master_sk
├── spend_seed = H(TAG_SPEND, master_sk)
│   ├── nk         = H(TAG_NK,  spend_seed)        — account nullifier root (never leaves user)
│   │   └── nk_spend_j = H_nksp(nk, d_j)         — per-address secret nullifier key
│   │       └── nk_tag_j  = H_nktg(nk_spend_j)   — per-address public binding tag
│   ├── ask_base   = H(TAG_ASK, spend_seed)         — base authorization secret
│   │   └── ask_j  = H(ask_base, j)               — per-address auth secret
│   │       ├── I_j    = BLAKE2s(TAG_LMS_I, ask_j)[0..16]   — LMS identifier (public)
│   │       ├── SEED_j = BLAKE2s(TAG_LMS_SEED, ask_j)        — LMS private seed
│   │       │   └── x_q[i] = H(I_j || u32str(q) || u16str(i) || 0xff || SEED_j) — RFC 8554 App. A
│   │       └── (auth_root_j, pub_seed_j = I_j || 0^16) = LMS public key of address j
│
├── incoming_seed = H(TAG_INCOMING, master_sk)
│   ├── dsk         = H(TAG_DSK, incoming_seed)     — diversifier derivation key
│   │   └── d_j     = H(dsk, j)                   — diversified address index
│   ├── view_root   = H(TAG_VIEW, incoming_seed)    — root for per-address FrodoKEM viewing keys
│   │   └── seed_v_j = KDF_view(view_root, j)     — exact KDF defined below
│   │       └── (ek_v_j, dk_v_j) = FrodoKEM-976.KeyGen(randomness = seed_v_j)
│   └── detect_root = H(TAG_DETECT, view_root)      — root for per-address detection keys
│       └── seed_d_j = KDF_detect(detect_root, j) — exact KDF defined below
│           └── (ek_d_j, dk_d_j) = FrodoKEM-976.KeyGen(randomness = seed_d_j)
│
└── outgoing_seed = H(TAG_OUTGOING, master_sk)       — sender-side recovery key for created outputs
```

**Spending branch** holds nullifier material (`nk`) and authorization (`ask`). **Incoming branch** holds address diversification and incoming memo keys. **Outgoing branch** lets the sender recover the notes it created without learning anything about other incoming notes. These branches are independent — address material reveals nothing about spending keys, and outgoing viewing material is not part of payment addresses.

Outgoing viewing is sender-side only: each output note carries an `outgoing_ct` encrypted to the creator's `outgoing_seed`. This ciphertext recovers enough note metadata for sender accounting and audit of sent outputs, but it does not give incoming viewing capability or spending authority.

Exact deterministic FrodoKEM derivation for interoperability:

The KEM is FrodoKEM-976-SHAKE in its salted (non-ephemeral, ISO) form: encapsulation key 15,632 bytes, decapsulation key 31,296 bytes, ciphertext 15,792 bytes, shared secret 24 bytes. FrodoKEM key generation draws a single 88-byte random string `s (24) || seedSE (48) || z (16)` and encapsulation draws a single 72-byte random string `mu (24) || salt (48)`; TzEL supplies both explicitly.

Let `Expand(prefix, x, n)` be the first `n` bytes of `H(felt_tag(prefix || "1"), x)[0..24) || H(felt_tag(prefix || "2"), x)[0..24) || ...`. Only the first 24 bytes of each hash are used, so every output byte is uniform (the top byte of `H` is masked to 3 bits).

1. Encode address index `j` as `j_felt`: a 32-byte little-endian felt with the low 4 bytes set to `u32_le(j)` and the remaining 28 bytes zero.
2. `view_root = H(TAG_VIEW, incoming_seed)`
3. `view_base_j = H(H(TAG_FRODO_V, view_root), j_felt)`
4. `seed_v_j = Expand("frodo-v", view_base_j, 88)` (tags `TAG_FRODO_V1` … `TAG_FRODO_V4`)
5. `detect_root = H(TAG_DETECT, view_root)`
6. `detect_base_j = H(H(TAG_FRODO_D, detect_root), j_felt)`
7. `seed_d_j = Expand("frodo-d", detect_base_j, 88)` (tags `TAG_FRODO_D1` … `TAG_FRODO_D4`)
8. `(ek_v_j, dk_v_j)` and `(ek_d_j, dk_d_j)` are FrodoKEM-976-SHAKE key generation with `seed_v_j` / `seed_d_j` as the 88-byte randomness `s || seedSE || z`.
9. Encapsulation from a 32-byte ephemeral `e` uses `mu || salt = Expand("frodo-e", e, 72)` (tags `TAG_FRODO_E1` … `TAG_FRODO_E3`).

Interoperable implementations MUST match the shared vectors in `specs/ocaml_vectors/protocol_v1.json`.

### Auth Key Tree

Each address `j` has an LMS tree of K one-time LM-OTS public keys (K = 2^AUTH_DEPTH, AUTH_DEPTH = 15, giving 32,768 keys per address). The construction is **LMS / LM-OTS with RFC 8554's structure (also NIST SP 800-208)**: the checksum, the digit extraction and the tree are the RFC's, but the hashes are those of the Keccak hash layer (`circuit/HASHES.md`, "LMS and LM-OTS"), with `I` and the indices in a tagged trailer instead of the RFC's byte prefixes. The private elements `x_q[i]` keep the RFC 8554 Appendix A layout over BLAKE2s-256 (client-side only). The reference implementation (`core/src/lms.rs`) is generic over the layout and is checked against the official RFC 8554 Test Case 2 vectors under SHA-256. The public authentication key for an address is the pair `(auth_root_j, pub_seed_j)`.

Parameters (shapes of the RFC's `LMOTS_SHA256_N32_W2` and `LMS_SHA256_M32_H15`):

- `H` = Keccak-256 with the role trailers of `circuit/HASHES.md`, full 256-bit output
- `n = m = 32`, Winternitz `w = 2` bits per digit, `p = 133` chains (128 message digits + 5 checksum digits), chain length `2^w - 1 = 3`, checksum left-shift `ls = 6`
- tree height `h = 15`

Per-address keys:

1. `I_j = BLAKE2s(TAG_LMS_I || ask_j)[0..16]` — the 16-byte LMS identifier; the payment address carries it as `pub_seed_j = I_j || 0^16` (verifiers reject non-zero padding)
2. `SEED_j = BLAKE2s(TAG_LMS_SEED || ask_j)` — 32-byte private seed
3. `x_q[i] = BLAKE2s(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)` — RFC 8554 Appendix A private element `i` of one-time key `q` (big-endian `u32str`/`u16str`/`u8str`)

Hashes: chain step `tmp' = H(tmp ‖ I ‖ T_LMOC(q + 2^32 i + 2^48 j))`, one-time public key `K_q = H(z_0 ‖ … ‖ z_132 ‖ I ‖ T_LMOP(q))`, message digest `Q = H(C ‖ message ‖ I ‖ T_LMOM(q))`, leaf `T[2^h + q] = H(K_q ‖ I ‖ T_LMSL(2^h + q))`, interior node `T[r] = H(T[2r] ‖ T[2r+1] ‖ I ‖ T_LMSI(r))`, `auth_root_j = T[1]` (`circuit/HASHES.md`).

Digits are the RFC's `coef(Q || Cksm(Q), i, 2)` for `i < 133`, most significant bits first, with `Cksm(Q) = (sum_i (3 - coef(Q, i, 2))) << 6` as a big-endian `u16`.

**Signatures.** A signature with one-time key `q` on the 32-byte sighash is `C || y[0..132]` (134 32-byte values, the RFC wire order without type codes) with `y[i] = chain_i(x_q[i], 0 .. a_i)`. TzEL adds one restriction on top of RFC 8554 verification: the verifier's chain work `sum_i (3 - a_i)` must equal `LMOTS_TARGET_SUM = 180`. The signer grinds its randomizer, `C = BLAKE2s_{"lmsCSP__"}(SEED || u32str(q) || message || u32str(attempt))` for `attempt = 0, 1, ...`, keeping the first `C` that meets the target (about 1 in 23 attempts). Every accepted signature is still a valid RFC 8554 signature, and rejecting more signatures cannot weaken unforgeability; the point is that in-circuit verification then always performs exactly 180 chain compressions, so the proof's trace shape does not depend on the private message digits. Verifiers accept any `C` that meets the target; the derivation above is only the reference signer's.

The `auth_root_j` and `pub_seed_j` are both included in the payment address and bound into commitments via `owner_tag`. Each key index is used at most once. When spending, the STARK:

1. computes the sighash from the public outputs
2. computes `Q` and the 133 digits from the witness `C` and checks the target sum
3. recovers each chain end `z_i = chain_i(y_i, a_i .. 3)` and hashes them into `K`
4. computes the leaf `T[2^h + q]` and climbs the 15-level authentication path to `auth_root_j`

No auth leaf, public key, or signature appears in the public outputs — the STARK proof itself proves spend authorization.

After exhausting all K keys for an address, generate a new address (increment j).

### Per-Address Nullifier Keys

The account-level `nk` never leaves the user's device. Instead, each address derives:

- `nk_spend_j = H_nksp(nk, d_j)` — per-address secret, given to the prover for a specific note
- `nk_tag_j = H_nktg(nk_spend_j)` — per-address public tag, included in the payment address

These are bound into the commitment via an owner tag:

- `owner_tag_j = H_owner(auth_root_j, nk_tag_j, I_j)` — fuses the full LMS public key + nullifier binding

This ensures the commitment cryptographically binds to the nullifier key material. Given a commitment `cm`, an attacker who wants to spend it with a fake `nk'` would need to find values that produce the same commitment under `H_commit`, which requires a second-preimage. Note that `auth_root_j` is public in the payment address (the sender needs it to create notes) but stays private on-chain (it never appears in proof outputs). The security rests on the collision resistance of `H_owner` and `H_commit`.

## Capability Levels

| Capability | Keys held | Can do |
|------------|-----------|--------|
| **Detection** | `dk_d_j` for one address, or `detect_root` for all addresses | Flag candidate transactions (with tunable false positives) |
| **Incoming view** | `incoming_seed` | Derive all `d_j`, `dk_v_j`, and `dk_d_j`; decrypt all incoming memos |
| **Outgoing view** | `outgoing_seed` | Decrypt sender-recovery ciphertexts for outputs created by this wallet |
| **Full view** | `(nk, incoming_seed)` | Incoming view + compute nullifiers + track spent/unspent for notes whose address metadata is known |
| **Spend** | `(nk, ask_base, incoming_seed)` | Full view + authorize transactions |

Detection ⊂ incoming view ⊂ full view ⊂ spend. Each level strictly adds capability. Outgoing view is orthogonal to that chain: it tracks sent outputs created with the account's `outgoing_seed`, but it cannot detect arbitrary incoming notes, compute nullifiers, or spend.

`incoming_seed` and `nk` alone do NOT reconstruct `(auth_root_j, pub_seed_j)`, so incoming-view and full-view holders cannot fully validate note spendability from keys alone. Independent note validation requires locally stored address metadata (or exported address records) containing at least `(d_j, auth_root_j, pub_seed_j, nk_tag_j)` for the recipient addresses being monitored.

## Payment Address

What the sender receives:

```
address_j = (d_j, auth_root_j, pub_seed_j, nk_tag_j, ek_v_j, ek_d_j)
```

- `d_j` — diversifier (32 bytes): identifies the address, appears in the note commitment
- `auth_root_j` — auth key tree root (32 bytes): bound into the commitment; stays private on-chain
- `pub_seed_j` — LMS identifier `I_j || 0^16` (32 bytes): part of the address's public spend-auth key, bound into the commitment
- `nk_tag_j` — nullifier binding tag (32 bytes): binds the commitment to the owner's nullifier key
- `ek_v_j` — FrodoKEM-976 encapsulation key (15,632 bytes): sender encrypts memos with this
- `ek_d_j` — FrodoKEM-976 encapsulation key (15,632 bytes): sender creates detection clues with this

Multiple addresses can be generated from one account (varying j). Each address has unrelated `d_j` values. FrodoKEM ciphertexts are randomized per encapsulation, so there is no deterministic ciphertext linkage between two notes sent to the same address. Stronger recipient unlinkability should be treated as relying on additional key-anonymity assumptions of the chosen KEM.

For circuit purposes, `d_j`, `auth_root_j`, and `nk_tag_j` matter. The FrodoKEM keys are application-layer.

## Note Structure

```
rseed       — random per-note seed
rcm         = H_rcm(rseed)                                      — commitment randomness
owner_tag   = H_owner(auth_root_j, nk_tag_j, I_j)               — fuses the LMS public key + nullifier binding
asset_id    — 32-byte asset identifier (ASSET_TEZ = 0 for tez; a token's = H("tzel:asset:" || token_ref || ";k=" || dec(k)))
cm          = H_commit(d_j, asset_id, rcm, owner_tag; v)        — note commitment
nf          = H_nf(nk_spend_j, cm, pos)                         — position-dependent nullifier
```

`H_rcm`, `H_owner`, `H_commit`, `H_nf`, `H_nktg` and every other hash a circuit computes are Keccak-256 roles with fixed layouts and tags, defined in `circuit/HASHES.md` (in `H_commit`, `v` sits in the trailer; in `H_nf`, `pos` does).

The commitment binds to the diversified address, value, **asset class**, and owner tag (which fuses the auth key tree root and nullifier key material). The nullifier uses the per-address `nk_spend_j` and includes the leaf position to prevent faerie gold attacks.

**Multiasset note**: `asset_id` is hidden inside the commitment preimage — it is NOT a separate field on the wire. Two notes with identical `(d_j, v, rcm, owner_tag)` but different `asset_id` produce different commitments, but an on-chain observer cannot tell which asset a given `cm` carries. The pre-multiasset spec (canonical wire v3 and earlier) used the 4-ary commitment `H_commit(d_j, v, rcm, owner_tag)`; the v4 wire bump adds the `asset_id` slot. Tez notes carry `ASSET_TEZ = 0x00..00` in that slot.

### Position-Dependent Nullifiers

The nullifier includes the Merkle tree leaf index (`pos`):

```
nf = H_nf(nk_spend, cm, pos)
```

This prevents an attacker from creating two identical commitments (same d_j, v, rcm, owner_tag) that resolve to a single nullifier. With position in the nullifier, each tree insertion produces a unique nullifier even for duplicate commitments.

## Multiasset

Notes can carry any asset. Tez is the default; tokens (FA2 and ERC-20) enter and leave through one vault contract per token runtime (`specs/tezosx-detailed.md` §6–7). A token's asset is `token_ref;k=<k>`, where `10^k` base units make one note unit; a token unshield creates a claim that the vault pays out in the token.

### Asset identity

The `asset_id` is a 32-byte felt:
- `ASSET_TEZ = 0x00..00` is reserved for tez.
- A token's `asset_id = H("tzel:asset:" || token_ref || ";k=" || dec(k))`, `token_ref` a canonical string naming the token in its runtime (`specs/tezosx-detailed.md` §6.2: a Michelson contract and token id, or an EVM address) and `k` the asset's exponent (`0 <= k <= 57`, one note unit being `10^k` base units). The token and `k` alone determine the identifier, so any observer can recompute it; the same token under two exponents is two assets.

The zone keeps a registry of assets (`/asset/<asset_id>`, holding the home runtime, `token_ref` and `k`), written by a vault's first `register` or `deposit` of the asset; registration is permissionless. A shield or unshield of an asset the registry does not hold is refused.

### Per-asset 2-accumulator balance

Transfer and unshield circuits prove value conservation per asset. So that the circuit never has to group values by an unbounded set of asset ids (and so that its execution trace does not depend on which assets the private notes carry), the circuit takes a witness-declared "primary non-tez asset" `A` per transaction, requires `A != ASSET_TEZ`, and pins every input and output asset to `{ASSET_TEZ, A}`. Two accumulators (`tez_in/tez_out`, `primary_in/primary_out`) close the per-asset balance:

```
tez_in = tez_out + fee  + (v_pub if asset_pub == ASSET_TEZ)
primary_in = primary_out + (v_pub if asset_pub == A)
```

For pure-tez transactions, no input/output has `asset = A`, so `primary_in = primary_out = 0` trivially; the witness still declares some `A != ASSET_TEZ`. The burned `fee` is always tez. The producer-fee output is pinned to `ASSET_TEZ` in-circuit (`asset_4 = ASSET_TEZ` in transfer; the producer note's asset in shield; `asset_fee = ASSET_TEZ` in unshield).

A transaction therefore spans at most TWO assets: tez and the witness's primary. A 3-asset transfer (`tez + token_A + token_B`) is rejected at the per-input asset check; clients must serialize cross-asset moves as a sequence of 2-asset transactions.

### Deposit pool keying

The zone's deposit pools are keyed by `(asset_id, pubkey_hash)` (`/tzel/state/pool/<hex(asset_id)>/<hex(pubkey_hash)>`, `specs/tezosx-detailed.md` §4.2). The same `pubkey_hash` can host distinct pools for tez and a token simultaneously; the token shield's split debit relies on this.

### Wire format

Canonical wire `version: 4`. The commitment is 5-ary; the encrypted note payload does NOT carry `asset_id`. The wallet's outgoing-recovery plaintext likewise omits `asset_id`; recovery iterates the candidate assets and picks the one whose commitment recomputes to the on-chain `cm`.

## Transaction Types

Shield, transfer and unshield are TzEL operations, members of a batch: a Tezos X transaction kind of their own (`specs/tezosx-detailed.md` §1) that carries 1 to 16 members' public outputs and a reference to a DAL payload holding one aggregate root over the members' zk proofs and their notes. The zone verifies the root, never a member's own proof, so a lone operation is a batch of one, whose root its user (or any aggregator) makes over its single proof. No account signs them and no account pays gas for them: the proofs are the authorization, and fees come out of shielded value.

Every operation MUST publish a burned fee in mutez, fixed in its statement before it is aggregated, that pays its own gas and its share of its batch's root:

```
fee(g)       = ceil(g × base_fee_per_gas / 10^12)       // mutez; 1 mutez = 10^12 wei
own gas      = a part per published note byte, and two applications
               (a fixed part, a part per note, a part per spent input)
root gas     = the root's worst-case verification + a part per root byte
coverage     : fee >= fee(own gas) for every member, and the members' surpluses
               fee - fee(own gas) cover fee(root gas) in full
```

So a batch of one pays its own gas and the whole root (about 21,000 mutez at 1 gwei), a member of a batch of 16 about a sixteenth of it (about 2,200 mutez); `specs/tezosx-detailed.md` §9 gives the constants. `base_fee_per_gas` is the Tezos X block's base fee (the minimum base fee when a forced batch is admitted). The whole `fee` of each applied member is burned: it is deducted from consumed value, recreated as no output, and paid to nobody, the sequencer included, so that flooding blocks costs everyone the same.

Each private transaction also carries a distinct `producer_fee > 0` that is paid as an ordinary shielded tez note to whoever publishes its payload on the DAL (the user or its aggregator). This is a separate resource price from the burned fee above.

### Shield (public -> private)

**Public outputs:** `[auth_domain, pubkey_hash, v_pub, fee, producer_fee, cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash, asset_new]` (10 felts as of multiasset; was 9 in the pre-multiasset spec).

`pubkey_hash` is the deposit-pool key (see [Deposit-Pool Identifiers](#deposit-pool-identifiers) below). The shield circuit additionally verifies an **in-circuit LMS signature** from the recipient's auth tree, mirroring the structure used by transfer and unshield. The signature binds the entire request payload, so a delegated prover that holds the witness still cannot redirect funds, change values, or swap recipients without the wallet's spending key.

**Circuit constraints:**
1. `rcm = H_rcm(rseed)`
2. `owner_tag = H_owner(auth_root, nk_tag, I)` where `auth_root`, `pub_seed`, and `nk_tag` are private inputs from the recipient's payment address
3. `cm_new = H_commit(d_j, asset_new, rcm, owner_tag; v_pub)`
4. `producer_rcm = H_rcm(producer_rseed)`
5. `producer_owner_tag = H_owner(producer_auth_root, producer_nk_tag, producer_I)`
6. `cm_producer = H_commit(producer_d_j, ASSET_TEZ, producer_rcm, producer_owner_tag; producer_fee)` — producer-fee output is permanently tez (DAL slot publisher liquidity argument)
7. `producer_fee > 0`
8. `pubkey_hash = H_pubkey(auth_domain, auth_root, I, blind)` (`circuit/HASHES.md`, tag `tzelPKH_`); the `blind` is a private input the wallet derives deterministically from `master_sk` per deposit
9. LMS signature verification under the recipient's auth tree: the circuit recovers the LM-OTS public key hash from the signature, computes the leaf, and verifies its inclusion in `auth_root`. The signed message is the shield sighash:
   ```
   sighash = H_sigh(3, 0; auth_domain, pubkey_hash, v_pub, fee, producer_fee,
                    cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash, asset_new)
   ```
   `asset_new` is the recipient note's asset; the producer note's asset is always `ASSET_TEZ` (asserted in-circuit, so it is not signed).

`memo_ct_hash` and `producer_memo_ct_hash` are computed client-side as `H(ct_d || tag || ct_v || nonce || encrypted_data || outgoing_ct)` and passed into the circuit as public inputs.

A deposit (an ordinary EVM or Michelson transaction of the depositor's public account, calling `POST http://tzel/deposit/<hex(pubkey_hash)>` with the value) credits the deposit pool keyed by `pubkey_hash`. The actual `(v, fee, producer_fee, cm_recipient, cm_producer)` is chosen at *shield time*, not at deposit time, and the in-circuit LMS sig is what binds it. This means the wallet must be online to sign each shield, but it also makes shielding much more flexible: the same pool can be drained over multiple shields, and the user can pick the recipient at shield time rather than committing at deposit time.

**Zone checks:** proof valid (including in-circuit LMS verify), `H(posted_client_note_calldata) == memo_ct_hash`, `H(posted_producer_note_calldata) == producer_memo_ct_hash`, `fee >= required_fee`, the operation's public values are the proved public outputs (the zone rebuilds the statement from them), `asset_new` is tez or an asset registered with the zone's vaults, the same shield has not been applied before (a replay after a top-up would mint a duplicate note), and the deposit pool(s) below are sufficiently funded.

**Aggregated deposit pools.** Every deposit for a `pubkey_hash` credits a per-pool aggregated balance keyed by `(asset_id, pubkey_hash)`: a tez deposit credits `(ASSET_TEZ, pubkey_hash)`, and a vault's token credit `(asset_id, pubkey_hash)`. Two deposits to the same pool sum into one balance; there is no per-deposit "slot" to brick. The same `pubkey_hash` can host distinct pools for tez and a token simultaneously. Properties:

- A wallet that doesn't reveal its `(auth_root, I, blind)` triple is the only entity that can produce a valid LMS sig under `auth_root`, and therefore the only entity that can shield against the pool.
- Dust attackers who mirror-deposit to the same `(asset_id, pubkey_hash)` simply add to the victim's pool balance; they pay to subsidize the victim's eventual shield.
- The user can top up an existing pool by depositing again; deposits compose linearly.

**Shield debits one or two pools.** For a tez shield (`asset_new == ASSET_TEZ`) the zone debits `v + fee + producer_fee` from `(ASSET_TEZ, pubkey_hash)`. For a token shield (`asset_new = X`), the zone debits `v` from `(X, pubkey_hash)` AND debits `fee + producer_fee` from `(ASSET_TEZ, pubkey_hash)`: the burned fee is tez, and the producer-fee output note is permanently tez (asserted in-circuit), so the zone must back both from the user's tez pool at the same `pubkey_hash`. **A token shield therefore requires the user to have BOTH a token pool AND a tez pool at the same `pubkey_hash`.** Without this split, a token shield would mint `producer_fee` tez out of nothing, backed only by other users' tez at unshield time. The user picks (recipient, value, fees, asset) at shield time. The zone:
1. Checks the fee, the asset, that the shield was not applied, and the pools' funding (steps 3 and 4) before any proof work.
2. Verifies the proof (which includes the in-circuit LMS sig and the in-circuit assertion that the producer note is tez) through its batch's root, against the statement rebuilt from the operation's public values, `asset_new` included.
3. Reads `asset_balance = pool[(asset_new, pubkey_hash)]`. Rejects if it cannot cover the asset-side debit (`v + fee + producer_fee` for tez shields, `v` for token shields).
4. For token shields ONLY: reads `tez_balance = pool[(ASSET_TEZ, pubkey_hash)]` and rejects if `tez_balance < fee + producer_fee`.
5. Decrements the asset pool by the asset-side debit. For token shields, ALSO decrements the tez pool by `fee + producer_fee`. If either new balance is zero, that entry is removed.
6. Appends `cm_new` and `cm_producer` to the global note tree.

Pool overfunding is fine: the surplus stays available for future shields. Underfunding (or a base-fee rise making `required_fee` exceed what the pool covers) just makes the shield fail; the user can top up with another deposit and retry. The shield circuit does not commit `fee` into the pool key, so a fee revision between deposit and shield does not strand the pool.

### Transfer (N->recipient + up to two change notes + producer fee, where 1 <= N <= 5)

Consumes N private notes and creates exactly 4 new private note slots (Phase C):

| slot | purpose | asset |
|------|---------|-------|
| `cm_1` | recipient note | sender-chosen (either `ASSET_TEZ` or the witness-declared primary non-tez asset `A`) |
| `cm_2` | change | `ASSET_TEZ` or `A` |
| `cm_3` | second change | `ASSET_TEZ` or `A`, or a zero-value placeholder |

The circuit only requires each of `cm_1`, `cm_2` and `cm_3` to carry `ASSET_TEZ` or `A`, and the two per-asset balances to close. Which change slot holds which asset is a wallet convention (the reference wallet puts the change of `cm_1`'s asset in `cm_2` and the other asset's change in `cm_3`), not a rule the circuit or the zone enforces; a verifier MUST NOT rely on it.
| `cm_4` | producer fee | permanently `ASSET_TEZ` (DAL slot publisher liquidity argument; asserted in-circuit) |

The guest is compiled once per input count, `1 <= N <= MAX_INPUTS = 5` (the same bound applies to unshield), so a transfer of `N` inputs is proved by the `N`-input transfer program; `N` is also in the sighash's trailer. The program hash names the kind and is the same for every `N` (see [Statement](#statement)). Each input independently carries a hidden asset, but the circuit's witness pins a single "primary non-tez asset" `A` per transaction so the per-asset balance equations close over exactly two accumulators.

**Public outputs:** `[auth_domain, root, nf_0..nf_{N-1}, fee, cm_1, cm_2, cm_3, cm_4, memo_ct_hash_1, memo_ct_hash_2, memo_ct_hash_3, memo_ct_hash_4]` — `2 + N + 9` felts total.

LMS signature verification happens inside the STARK. No auth leaves, public keys, or signatures appear in the public outputs. The witness-declared primary asset `A` is NOT public; only the commitments are, and the commitments hide which asset each note carries.

**Circuit constraints:**
1. For each input i (0..N):
   - `rcm_i = H_rcm(rseed_i)`
   - `nk_tag_i = H_nktg(nk_spend_i)`
   - `owner_tag_i = H_owner(auth_root_i, nk_tag_i, I_i)`
   - `cm_i = H_commit(d_j_i, asset_i, rcm_i, owner_tag_i; v_i)`
   - Merkle membership of `cm_i` at position `pos_i` against `root` (commitment tree)
   - `nf_i = H_nf(nk_spend_i, cm_i, pos_i)`
   - `asset_i ∈ {ASSET_TEZ, A}` (the witness-declared primary non-tez asset)
   - LMS verification (RFC 8554 Algorithms 4b and 6a, over the Keccak roles of `circuit/HASHES.md`): the circuit computes the sighash from the public outputs, `Q = H_LMOM(C, sighash, I; q)` from the witness randomizer `C`, and its 128 base-4 digits + 5 checksum digits, checks the target sum, then for each of the 133 chains recovers the end `z_j = chain_j(y_j, a_j .. 3)`. The digits are NOT witness data — they are derived inside the circuit.
   - `K = H_LMOP(z_0, ..., z_132, I; q)` and the leaf `H_LMSL(K, I; 2^15 + key_idx_i)`
   - the 15-level LMS authentication path from that leaf must reach `auth_root_i`
2. For each output slot k ∈ {1, 2, 3, 4}:
   - `owner_tag_k = H_owner(auth_root_k, nk_tag_k, I_k)`
   - `cm_k = H_commit(d_j_k, asset_k, rcm_k, owner_tag_k; v_k)`
   - `asset_k ∈ {ASSET_TEZ, A}` (same in-pair constraint as inputs)
3. `asset_4 = ASSET_TEZ` (producer-fee note permanently tez)
4. `v_4 > 0`
5. **Per-asset balance (2-accumulator).** Let `tez_in = sum_{i: asset_i = ASSET_TEZ} v_i`, `primary_in = sum_{i: asset_i = A} v_i`, and analogously `tez_out / primary_out` over the 4 output slots. The circuit asserts both
   - `tez_in = tez_out + fee`  (the public burned fee is always tez)
   - `primary_in = primary_out`
6. All values are u64 (range checked byte by byte; the balance equations are exact integer sums)

**Zone checks:** proof valid, `fee >= required_fee`, `root` valid, every public nullifier is unique within the transaction, and no public nullifier has already been spent. No signature verification needed — the STARK proof proves spend authorization.

### Unshield (N->withdrawal + up to two change notes + producer fee, where 1 <= N <= 5)

Consumes N private notes, pays `v_pub` units of `asset_pub` to an account of the EVM or Michelson runtime, and creates a producer-fee note plus up to two private change notes (one per asset under the 2-accumulator design).

**Public outputs:** `[auth_domain, root, nf_0..nf_{N-1}, v_pub, asset_pub, fee, recipient_id, cm_change, memo_ct_hash_change, cm_change_2, memo_ct_hash_change_2, cm_fee, memo_ct_hash_fee]` — `2 + N + 10` felts total.

`recipient_id` is defined in [Unshield Recipient Encoding](#unshield-recipient-encoding); it is the hash of the canonical, runtime-qualified recipient string. `asset_pub` is the asset of the unshielded value (`ASSET_TEZ` for a tez exit, a token's `asset_id` for a token exit). A tez payout is a credit to the recipient's balance in its runtime, with no code execution. A token payout is a claim: the zone records `v_pub` units owed to the recipient, who must be in the token's home runtime, and the token's vault pays the claim out in the token (`specs/tezosx-detailed.md` §7.4). Leaving for L1 is an unshield to an EVM address followed by the ordinary Tezos X withdrawal.

`cm_change` / `cm_change_2` (and their memo hashes) are 0 if their respective slot is unused. The circuit's witness flags `has_change` and `has_change_2` gate the change-slot computations.

**Circuit constraints:**
1. Same per-input verification as Transfer (including auth tree membership proof, LMS signature verification, and `asset_i ∈ {ASSET_TEZ, A}` per-input asset check where `A` is the witness-declared primary non-tez asset).
2. `asset_pub ∈ {ASSET_TEZ, A}` (the exit asset must be in the same in-pair set as inputs/outputs), and `v_pub` is counted in the accumulator of `asset_pub`: in `tez_out` if `asset_pub == ASSET_TEZ`, in `primary_out` otherwise. Counting it in `tez_out` regardless of `asset_pub` (a bug of an earlier implementation) would let a tez-only input set fund a token exit.
3. If `has_change`:
   - `owner_tag_c = H_owner(auth_root_c, nk_tag_c, I_c)`
   - `cm_change = H_commit(d_j_c, asset_change, rcm_c, owner_tag_c; v_change)`
   - `asset_change ∈ {ASSET_TEZ, A}`
4. If `has_change_2`:
   - Analogous for `cm_change_2`, `asset_change_2 ∈ {ASSET_TEZ, A}`.
5. If `!has_change` (resp. `!has_change_2`): all witness data for that slot is constrained to zero to eliminate prover malleability.
6. `cm_fee = H_commit(d_j_fee, ASSET_TEZ, rcm_fee, owner_tag_fee; v_fee)` for the DAL producer note (always tez, asserted in-circuit).
7. `v_fee > 0`.
8. **Per-asset balance (2-accumulator).** Let `tez_in / primary_in` be the input-side per-asset sums and `tez_out / primary_out` be the output-side per-asset sums over the change slots. The circuit asserts:
   - `tez_in = tez_out + [asset_pub == ASSET_TEZ] * v_pub + v_fee + fee`
   - `primary_in = primary_out + [asset_pub == A] * v_pub`
9. `v_pub > 0` (an unshield always withdraws something; the kernel and the wallet refuse `v_pub = 0` too).

**Zone checks:** proof valid, `fee >= required_fee`, `root` valid, every public nullifier is unique within the transaction, no public nullifier has already been spent, `asset_pub` is tez or a registered asset, the zone's supply covers the exit per asset (`supply[asset_pub] >= v_pub`, and `supply[tez] >= fee`, plus `v_pub` for a tez exit), and the recipient parses and can be paid (`specs/tezosx-detailed.md` §7.2–7.4; a token's recipient must be in the token's home runtime). Verify recipient binding per [Unshield Recipient Encoding](#unshield-recipient-encoding), pay `v_pub` out (a credit to the recipient for tez, a claim for a token), append `cm_change` / `cm_change_2` to T (if their slots are used), append `cm_fee` to T. No signature verification needed — the STARK proof proves spend authorization.

## Proof System

The shield, transfer and unshield circuits are one zkDSL program, `circuit/guests/tzel.py`, compiled with upstream leanVM's zkDSL compiler ([leanEthereum/leanVM](https://github.com/leanEthereum/leanVM), pinned by git revision in `Cargo.toml`) into one program per operation kind and input count: transfers and unshields of 1 to 5 inputs, and the shield, 11 programs. leanVM is a hash-based STARK over GF(2^128) with a Keccak-f[1600] instruction. Every hash the circuits compute is a Keccak-256 role of `circuit/HASHES.md`, implemented once in `hashes/` and shared by `tzel-core` and the circuit.

**Zero knowledge.** Transaction proofs are made in leanVM's zk mode (`prove_zk`, with fresh OS randomness per proof; the fork's zk-mode branch) and verified with `verify_execution_zk`, which refuses a plain proof (`tzel_verifier::ZERO_KNOWLEDGE`). They are made at rate 1/16, the protocol's fixed rate for TzEL (`tzel_circuit::LOG_INV_RATE`), the only one leanVM's aggregation leaf admits. Aggregation stays plain: its witness is the transaction proofs, which are public.

### Statement

The proof's public input is the transaction's sighash (see [Sighash](#sighash)): one hash of the public outputs in order, whose trailer holds the operation kind (`1` transfer, `2` unshield, `3` shield) and the input count `N`. The guest checks the constraints of [Transaction Types](#transaction-types), recomputes the sighash from its witness and requires it to equal the public input; the in-circuit LMS signatures are on that sighash.

The public outputs travel in a framed `output_preimage`, kept from the earlier implementations so the ledger parses outputs as before:

```text
output_preimage = [1, 3 + k, program_hash, k, public_outputs[0..k]]
```

`k` is 10 for shield, `11 + N` for transfer, `12 + N` for unshield. An amount is a 32-byte little-endian value below `2^64`. `program_hash` names the operation: it is `H(iv_1 ‖ … ‖ iv_m ‖ T_PRGM(kind))` over the Fiat-Shamir IVs (the hash of the compiled bytecode) of that kind's programs in input-count order, tag `tzelPRGM` (`ProgramHashes::leanvm()` in `core/src/lib.rs`, checked against the compiled table by `tzel-verifier`'s tests).

### Verification

A proof bundle carries `proof_bytes` and `output_preimage`. The reference verifier of a single proof (`tzel_verifier::ProofBundle::verify`, behind the verifier's default `single-proof` feature) is what wallets and aggregators run on a user's proof before aggregating it; the zone does not run it (below):

1. zstd-decompresses `proof_bytes` (exactly one standard frame, at most 2 MiB of output) and strips the 4-byte magic `LVZ1`;
2. parses `output_preimage`: the framing, the operation named by `program_hash`, `N` from `k`, integer outputs below `2^64`;
3. rebuilds the sighash from the public outputs;
4. verifies the zk-mode leanVM proof against the program of that operation and `N` (compiled into the verifier at build time from `circuit/guests/tzel.py`; its bytecode seeds the transcript), with the sighash as public input;
5. requires the proof to be at rate 1/16 (`batch_wire::BATCH_USER_LOG_INV_RATE`), so that a proof it accepts can always be aggregated: the rate the proof's header announces is checked before step 4, so a proof at another rate is refused unverified, and the verified rate after it.

The verifier then checks the program hash for the operation type ([Program binding](#program-binding-all-proof-verified-transactions)), and its caller checks the public outputs against the operation.

**Aggregation** (`specs/aggregation.md`): an aggregator proves one leanVM mixed tree over a batch of zk transaction proofs of any of the 11 programs, and a verifier checks its one root, a plain proof at rate 1/4, instead of each proof (`tzel_verifier::batch`). The batch's wire format carries the member count and the root only: the verifier's caller rebuilds each member's output preimage from the public values the member's operation carries, and the verifier checks the root against those statements, so an aggregator cannot pair a root with other public values. In the zone every operation is a batch: it carries its members' public values and one root, and the kernel verifies the root only, never the members' zk proofs, which do not reach the chain. The kernel links the verifier without its single-proof feature. A lone operation is a batch of one.

## Zone Consensus Rules

The circuit proves constraints over private inputs. The zone's runtime (`tezosx-tzel-runtime`, in the Tezos X kernel) enforces all remaining consensus rules. These are **not optional** — omitting any of them breaks the security model. They apply to every batch member; a member that fails one is skipped without affecting the other members.

### Root validation (all spending transactions)

The zone records every root its tree has had. For every transfer or unshield it MUST verify that `root` (from the proof's public outputs) is a root it recorded: within the window of recent roots for an operation the sequencer includes, or any past root for an operation forced through the delayed inbox (`specs/tezosx-detailed.md` §3.4). Rejection of unknown roots prevents an attacker from constructing a fake tree containing self-chosen notes and "spending" them with a valid proof against that fake root.

### Authorization-domain validation (all spending transactions)

The zone MUST verify that `auth_domain` (from the proof's public outputs) equals its authorization domain. Rejection of mismatched domains prevents replay of a valid spend authorization onto another network, fork, or deployment.

The authorization domain is **fixed for the lifetime of the zone**: it is computed once, when TzEL activates, as `H("tzel:tezosx:auth-domain:v1" || evm_chain_id || michelson_chain_id || deployment_salt)` (`specs/tezosx-detailed.md` §10.3), and stored; nothing can change it. Wallets that read `auth_domain` once therefore never have to worry about it changing under them.

### Verifier constants

There is no verifier configuration message. The programs, their program hashes (`ProgramHashes::leanvm()`) and the aggregation tree's guests are compiled into the kernel, and change only with a kernel upgrade. There is no privileged operator and no on-chain notion of a canonical producer-fee receiver — producer fees are paid in a permissionless market to whoever publishes an operation's payload on the DAL.

The producer-fee receiver is **not enforced in-circuit and not enforced on chain**. The shield / transfer / unshield circuits prove only that `cm_producer = H_commit(producer_d_j, ASSET_TEZ, producer_rcm, producer_otag; producer_fee)` (asset pinned to tez in-circuit, see Multiasset section) and that the witness is internally consistent. Enforcement of "the producer note is payable to me" is the publisher's own inclusion policy — they refuse to publish transactions whose producer note isn't routed to them, since that note is their revenue. A wallet that targets a publisher and routes the fee elsewhere simply doesn't get published by it, and can publish its payload itself.

### Wallet preflight

Deposits and operation submissions are irreversible. The reference wallet reads `auth_domain` from the zone's state (`/tzel/state/config/auth_domain`) before computing a `pubkey_hash` or a sighash, so that its deposits and proofs are for the network it reads; a zone with no authorization domain has not activated TzEL. It refuses to sign an operation whose burned fee exceeds its profile's cap (`max_fee_mutez`), whatever fee the node reports. These checks are reference behavior, not consensus rules — a custom wallet that skips them merely loses funds privately. There is intentionally no producer-fee-receiver preflight: that fee is a market price the wallet pays to a publisher of its own choosing, and the publisher gates inclusion themselves off-chain.

### Program binding (all proof-verified transactions)

The verifier environment MUST authenticate what was proved before interpreting the public outputs: the proof MUST verify against the pinned TzEL program of the operation and input count, and the `program_hash` word of the verified output preimage MUST equal the expected `shield`, `transfer`, or `unshield` program hash for the operation type being applied. Verifying "some valid leanVM proof" is not sufficient: a proof of another program, or a proof of the TzEL guest carrying another operation's program hash, MUST be rejected. In the reference implementation the first check is step 4 of [Verification](#verification) (the programs are compiled into the verifier) and the second is `validate_single_task_program_hash` against `CircuitKind::expected_program_hash` of `ProgramHashes::leanvm()`. In the zone the output preimage is not supplied by the operation: the runtime builds each member's from its public values, with the program hash of its kind, and checks the batch's root against those.

### Public nullifier uniqueness (all spending transactions)

The public output list determines `N`, the number of spent inputs, and exposes exactly `nf_0..nf_{N-1}`. Because those nullifiers and their count are public, pairwise distinctness is a consensus rule rather than a private circuit constraint. The zone MUST reject a transfer or unshield if the public nullifier list contains duplicates, and MUST also reject any `nf_i` that already exists in the global on-chain nullifier set. This prevents double-spends both within one transaction and across transactions. After all validation succeeds, the zone inserts all `nf_i` into the global set. The zone enforces this before verifying any proof, appending output notes, paying out, or inserting nullifiers.

For proof-verified transactions, the ledger MUST bind `N` to the exact verified public-output vector. The verified output preimage is `[1, 3 + k, program_hash, k, public_outputs...]` (see [Proof System](#proof-system)), so the ledger first validates and strips the three framing words and then the length word `k`, checking that `k` equals the number of remaining words. The resulting Transfer vector MUST have exactly `2 + N + 9` public felts (fee + 4 cms + 4 memo hashes), and the resulting Unshield vector MUST have exactly `2 + N + 10` public felts (v_pub + asset_pub + fee + recipient + 2× (cm,mh) for changes + 1× (cm,mh) for the fee note). Shield uses a fixed-size 10-felt vector with no `N`. Accepting a longer vector and interpreting only a suffix is forbidden, because that would make the public input count ambiguous.

### Commitment binding (all transactions with outputs)

For each output note, the zone MUST verify that the `cm` in the posted note data exactly matches the corresponding `cm` in the proof's public outputs. This binds the on-chain note data (encrypted memo, detection ciphertext) to the proven commitment.

### Memo integrity (all transactions with outputs)

For each output note, the zone MUST verify `H(posted_note_calldata) == memo_ct_hash` where `memo_ct_hash` is from the proof's public outputs. This prevents relayers or sequencers from swapping or stripping memo data.

### Shield deposit binding

Deposits for shielding MUST name their pool by `pubkey_hash = H_pkh(auth_domain, auth_root, I, blind)`, in the deposit route `POST http://tzel/deposit/<hex(pubkey_hash)>`. Each accepted deposit credits a **per-pool aggregated balance keyed by `(asset_id, pubkey_hash)`**: `ASSET_TEZ` for a tez deposit, the token's `asset_id` for a vault's credit. Multiple deposits to the same pool aggregate (top-ups); dust attackers depositing to a victim's pool simply add to the victim's balance.

The shield proof verifies an in-circuit LMS signature under the recipient's auth tree — the same signature scheme used by transfer and unshield. The signed message is the full shield sighash `H_sigh(auth_domain, pubkey_hash, v_pub, fee, producer_fee, cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash, asset_new; 3, 0)`, so the prover cannot redirect funds, change values, swap recipients, OR change the asset — only the wallet that holds the corresponding signing key in the auth tree can produce a valid shield.

The shield operation carries `(asset_id, pubkey_hash)` selecting the deposit pool plus the user-chosen `(v, fee, producer_fee, cm_recipient, cm_producer)`. The zone MUST verify that the proof is valid on the statement rebuilt from those fields (including `asset_new`), that `asset_new` is an asset it knows, that the shield has not been applied before, and that the deposit pool(s) are sufficiently funded as described in the Shield section above (one pool for tez shields; both the token pool and the tez pool at the same `pubkey_hash` for token shields). On success the relevant pool(s) are debited; entries reaching zero are removed.

### Spend authorization (all spending transactions)

LMS signature verification happens entirely inside the STARK circuit. The zone does not verify any signatures — it only verifies the STARK proof (or the batch root that covers it). A valid proof guarantees that:
1. Each input note's LM-OTS key is a leaf in the spender's auth tree (bound to the spent commitment)
2. A valid LMS signature over the sighash was provided for each input

No public keys, auth leaves, or signatures appear in the public outputs or on-chain calldata.

### Sighash

The LMS signature inside the STARK binds to the transaction's public outputs. The sighash is one Keccak-256 hash of the public outputs, in order, with the trailer `T_SIGH(kind + 256 · N)` (`circuit/HASHES.md`); amounts are 16-byte fields:

```
// Transfer (kind 1):
sighash = H_sigh(1, N; auth_domain, root, nf_0, ..., nf_{N-1}, fee,
                 cm_1, cm_2, cm_3, cm_4, mh_1, mh_2, mh_3, mh_4)

// Unshield (kind 2):
sighash = H_sigh(2, N; auth_domain, root, nf_0, ..., nf_{N-1}, v_pub, asset_pub, fee, recipient_id,
                 cm_change, mh_change, cm_change_2, mh_change_2, cm_fee, mh_fee)

// Shield (kind 3): see the Shield section.
```

The sighash is also the proof's public input ([Statement](#statement)).

**Multiasset binding**: in transfer the per-output `asset_k` is not hashed directly into the sighash, but every `cm_k` is, and `cm_k = H_commit(d_j_k, asset_k, rcm_k, owner_tag_k; v_k)` already binds the asset. In unshield `asset_pub` is hashed directly. In shield `asset_new` is hashed directly; the producer note's asset is pinned to tez in-circuit.

`auth_domain` is a deployment-specific public output enforced by the zone. It MUST uniquely identify the deployment context for spend authorizations; the zone derives it from the network's chain ids and a deployment salt (see [Authorization-domain validation](#authorization-domain-validation-all-spending-transactions)).

The kind in the trailer prevents cross-circuit replay (a transfer signature cannot be used for an unshield). `auth_domain` prevents replay across networks, forks, or deployments that would otherwise share the same Merkle root history. Nullifier uniqueness still prevents replay of an already-consumed authorization on the same deployment.

**Still out of scope:** `expiry` and per-transaction `nonce` are not currently included in the sighash. As a result, a valid authorization can remain usable until one of its nullifiers is consumed. These remain higher-level anti-withholding / anti-latency controls, not part of the base spend authorization proof.

### Change output handling (unshield)

If `cm_change == 0` in the proof's public outputs, the zone MUST NOT append any commitment to the tree. If `cm_change != 0`, the zone appends it.

### Tree append ordering

The zone appends commitments to the tree in sequential order (each new commitment gets the next available leaf index) and records the root after each transaction. The new root is added to the recorded roots. See Canonical Encodings for Merkle tree structure details.

## Delegated Proving

1. User constructs the transaction, computing the LMS signature over the sighash with `sk_i` for each input.
2. User gives the prover per-input: `(nk_spend_j, auth_root_j, pub_seed_j, auth_sig_i, auth_tree_path_i, d_j, v, rseed, commitment_tree_path, pos)`, plus output data including `auth_root`, `pub_seed`, and `nk_tag` for output notes.
3. Prover generates the STARK proof. The LMS signature is verified inside the circuit.
4. Prover returns proof to user. Public outputs contain only `[auth_domain, root, nullifiers, fee, cm_1..cm_4, memo_ct_hash_1..memo_ct_hash_4]` for transfer (Phase C 4-output layout), or `[auth_domain, root, nullifiers, v_pub, asset_pub, fee, recipient_id, cm_change, memo_ct_hash_change, cm_change_2, memo_ct_hash_change_2, cm_fee, memo_ct_hash_fee]` for unshield — no auth leaves, public keys, or signatures.
5. The user, or an aggregator it hands the proof and notes to, aggregates the proof (alone, as a batch of one, or with others), publishes the batch's payload on the DAL and submits the batch. No separate signatures or public keys needed. A remote prover learns the witness (privacy), so the reference wallet verifies the returned proof locally, against its own pinned program hashes and the statement it built, before publishing it.

## Detection (Fuzzy Message Detection)

Detection precision `k` is a protocol constant (e.g., k=10). Per note on-chain:

```
(ss_d, ct_d)     = FrodoKEM.Encaps(ek_d_j)   — encapsulate under detection key
tag_u16          = LE16(H(ss_d)[0], H(ss_d)[1]) & ((1 << k) - 1)
tag              = LE16(tag_u16)             — 2-byte little-endian field on chain
(ss_v, ct_v)     = FrodoKEM.Encaps(ek_v_j)   — encapsulate under viewing key
plaintext        = (v || rseed || memo)
nonce            = H_mnon(H(ss_v) || plaintext)[0..12)
encrypted_data   = ChaCha20-Poly1305(key=H(ss_v), nonce, plaintext)
```

The detection server (with `dk_d_j`) decapsulates `ct_d`, recomputes `tag_u16`, and compares it to the posted little-endian `tag` field. True matches always succeed. Non-matches succeed with probability 2^(-k) (false positives from FrodoKEM's implicit rejection).

## Outgoing Viewing

For each output created by a wallet, the sender also posts a fixed-size sender-recovery ciphertext:

```text
outgoing_plaintext = role || v || rseed || d_j || auth_root || pub_seed || nk_tag
outgoing_key       = H_ovk(outgoing_seed, cm)
outgoing_nonce     = H_ovn(outgoing_key, cm)[0..12)
outgoing_ct        = ChaCha20-Poly1305(outgoing_key, outgoing_nonce, outgoing_plaintext)
```

`role` distinguishes recipient, change, shield, unshield-change, and producer-fee outputs. The ciphertext is bound to `cm`, so copying it to another note does not decrypt under the same outgoing key. It intentionally stores the cryptographic note metadata needed for sender recovery, not the full 1024-byte user memo. Payment addresses are unchanged; recipients still use the incoming FrodoKEM viewing path above.

## Wallet Note Acceptance

Detection and successful memo decryption are only candidate filters. A wallet MUST accept an incoming note as belonging to one of its addresses only if it can match the note against locally known address metadata and recompute the commitment exactly:

1. Select a local address record containing `(d_j, auth_root_j, pub_seed_j, nk_tag_j)` for the candidate recipient address.
2. Decrypt the note to obtain `(v, rseed, memo)`.
3. Recompute `rcm = H_rcm(rseed)`.
4. Recompute `owner_tag = H_owner(auth_root_j, nk_tag_j, I_j)`.
5. Iterate the wallet's candidate-asset list (tez first, then each token it knows) and recompute `cm_expected = H_commit(d_j, asset, rcm, owner_tag; v)` for each candidate `asset`. The asset that yields `cm_expected == cm` is the asset this note carries.
6. Accept the note only if some candidate asset makes `cm_expected == cm`. Otherwise reject it as malformed, non-local, or unspendable.

**Multiasset note**: the encrypted note payload does NOT carry `asset_id` — that would force a wire-format bump and a circuit change that re-bound `mh` to `asset`. Instead the wallet re-derives `cm` against each candidate asset and picks whichever matches. Cost is one hash per candidate asset per decrypted note; for a handful of assets this is negligible.

## User Memo

Each note carries a 1024-byte user memo field, encrypted alongside `(v, rseed)` inside the AEAD ciphertext. The memo can contain arbitrary data: payment references, return addresses, human-readable messages, or structured metadata.

Memo format conventions (following Zcash ZIP 302):

- If the first byte is <= 0xF4: the memo is a UTF-8 string, zero-padded.
- If the first byte is 0xF6: "no memo" (remainder is zeros).
- If the first byte is >= 0xF5: application-defined binary format.

The memo is end-to-end encrypted — only the recipient (with `dk_v`) can read it. The on-chain ciphertext reveals nothing about the memo content or length (all memos are padded to exactly 1024 bytes before encryption).

## Memo Integrity (Anti-Tampering)

Each circuit includes a `memo_ct_hash` per output note in its public outputs. This is a hash of ALL on-chain note data (`H(ct_d || tag || ct_v || nonce || encrypted_data || outgoing_ct)`), computed **client-side** before proving. The circuit does not compute it — it simply passes it through as a public output. Including the detection ciphertext, tag, and outgoing-recovery ciphertext prevents a relayer from swapping discovery or sender-recovery data.

The zone verifies `H(posted_calldata) == memo_ct_hash` for each output note. If a malicious relayer, aggregator or sequencer swaps the encrypted memo data in transit, the hash won't match and the zone rejects the transaction.

## On-Chain Note Data

Each output note in a transaction carries the following on-chain data:

```
cm              —    32 bytes   note commitment
ct_d            — 15,792 bytes  FrodoKEM-976 detection ciphertext
tag             —     2 bytes   little-endian `u16`; low k bits are the detection tag, high bits are zero
ct_v            — 15,792 bytes  FrodoKEM-976 memo ciphertext
nonce           —    12 bytes   derived AEAD nonce `H_mnon(H(ss_v) || plaintext)[0..12)`
encrypted_data  — 1,080 bytes   ChaCha20-Poly1305(v:8 || rseed:32 || memo:1024) + 16 auth tag
outgoing_ct     —   185 bytes   ChaCha20-Poly1305(role:1 || v:8 || rseed:32 || d_j:32 || auth_root:32 || pub_seed:32 || nk_tag:32) + 16 auth tag
                ---------
                32,895 bytes per output note (~32 KB)
```

## Transaction Format

A TzEL operation is a batch of 1 to 16 members, in two parts (`specs/tezosx-detailed.md` §1): the Tezos X transaction, which carries each member's public outputs (as below) and a reference to a DAL payload (its pages, length and hash), a few hundred bytes per member; and the payload, published on the DAL, which carries one aggregate root for the whole batch (about 216 KB for one member, 252 KB for sixteen) and the members' output notes. The members' zk proofs (sizes below, at rate 1/16, `circuit/BENCH.md`, compressed) go to the aggregator, not on chain: a batch of one shield's payload is about 282 KB, a transfer's about 348 KB.

### Shield

```
proof             — ~140 KiB   circuit proof (LMS sig verified inside STARK)
public_outputs    —  320 B     [auth_domain, pubkey_hash, v, fee, producer_fee, cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash, asset_new] (10 x 32 bytes)
note_data         —  65.8 KB   2 output notes
```

### Transfer (N->recipient + up to two change notes + producer fee)

```
proof             — ~141-162 KiB circuit proof (LMS sig verified inside STARK)
public_outputs    — (N+11)*32 B [auth_domain, root, nf_0..nf_{N-1}, fee, cm_1, cm_2, cm_3, cm_4, mh_1, mh_2, mh_3, mh_4]
note_data         — 131.6 KB   4 output notes (recipient + two change slots + producer fee)
```

### Unshield (N->withdrawal + up to two change notes + producer fee)

```
proof             — ~140-162 KiB circuit proof (LMS sig verified inside STARK)
public_outputs    — (N+12)*32 B [auth_domain, root, nf_0..nf_{N-1}, v_pub, asset_pub, fee, recipient_id, cm_change, mh_change, cm_change_2, mh_change_2, cm_fee, mh_fee]
note_data         — 32.9-98.7 KB 1 to 3 output notes (producer fee plus up to two change notes)
```

The operation also carries the unshield's recipient string, which the zone hashes and compares to `recipient_id`.

For transfer and unshield public-output parsing, the verifier infers the input count as:
- Transfer: `N = total_public_output_felts - 11` (subtract `auth_domain + root + fee + 4 cms + 4 mhs`).
- Unshield: `N = total_public_output_felts - 12` (subtract `auth_domain + root + v_pub + asset_pub + fee + recipient_id + 2× (cm, mh) for changes + 1× (cm, mh) for fee`).

## Domain Separation

Every hash a circuit computes (Merkle nodes, nullifiers, commitments, `nk_tag`, owner tags, `rcm`, `pubkey_hash`, sighashes, LMS / LM-OTS) is a Keccak-256 role: fixed-width fields then a 16-byte trailer `le64(low) ‖ tag`, with an 8-byte ASCII tag per role (`circuit/HASHES.md`). Digests keep all 256 bits.

Client-side hashing uses BLAKE2s-256 truncated to 251 bits, with domain separation via BLAKE2s personalization (parameter block P[6..7]):

| Use | Personalization | Function |
|-----|----------------|----------|
| Key derivation | (none) | `hash1`, `hash2_generic` |
| Per-address nk_spend | `nkspSP__` | `derive_nk_spend` |
| LMS address keys `I_j`, `SEED_j` | (none) | `BLAKE2s(TAG_LMS_I \|\| ask_j)`, `BLAKE2s(TAG_LMS_SEED \|\| ask_j)` |
| LM-OTS private elements `x_q[i]` | (none, full output) | RFC 8554 Appendix A |
| LM-OTS signer randomizer | `lmsCSP__` | -- |
| Memo hash | `memoSP__` | `memo_ct_hash` |
| Asset identifiers, unshield `recipient_id` | (none) | `derive_asset_id`, `hash` |
| Outgoing recovery key | `ovkKSP__` | -- (sender recovery) |
| Outgoing recovery nonce | `ovkNSP__` | -- (sender recovery) |

## Canonical Encodings

### Felt Representation

A *felt* is a 256-bit value encoded as a 32-byte little-endian array. The name and the 251-bit bound come from the Cairo field element (`felt252`) used by the earlier implementation; leanVM has no such field, and a felt is now plain data. The guest holds a 32-byte value as two 16-byte little-endian cells of GF(2^128) (`circuit/HASHES.md`). An integer `v` is the felt whose first 8 bytes are `v` little-endian, the rest zero.

Client-side BLAKE2s outputs `H_*` are BLAKE2s-256 (32 bytes) with the top 5 bits cleared (`output[31] &= 0x07`), producing values in `[0, 2^251)`. The circuit's Keccak-256 roles (`circuit/HASHES.md`) keep the full 256 bits, so a value may use all 32 bytes.

### Domain Tag Constants

Quoted labels such as `"spend"` or `"frodo-v"` are shorthand for fixed felt constants. They are **not** UTF-8 strings hashed into felts.

The encoding matches the reference Rust implementation's `felt_tag` helper:

1. Interpret `UTF8(label)` as a big-endian unsigned integer `n`.
2. Encode `n` as a 32-byte little-endian felt, zero-extended.
3. No hashing is applied to the label itself.

Equivalently, for the short ASCII labels used here, the low bytes of the felt contain the label bytes in reverse order.

Examples:

| Constant | Label | Felt hex (32-byte little-endian) |
|----------|-------|--------------------------------------|
| `TAG_SPEND` | `"spend"` | `646e657073000000000000000000000000000000000000000000000000000000` |
| `TAG_NK` | `"nk"` | `6b6e000000000000000000000000000000000000000000000000000000000000` |
| `TAG_ASK` | `"ask"` | `6b73610000000000000000000000000000000000000000000000000000000000` |
| `TAG_INCOMING` | `"incoming"` | `676e696d6f636e69000000000000000000000000000000000000000000000000` |
| `TAG_OUTGOING` | `"outgoing"` | `676e696f6774756f000000000000000000000000000000000000000000000000` |
| `TAG_DSK` | `"dsk"` | `6b73640000000000000000000000000000000000000000000000000000000000` |
| `TAG_VIEW` | `"view"` | `7765697600000000000000000000000000000000000000000000000000000000` |
| `TAG_DETECT` | `"detect"` | `7463657465640000000000000000000000000000000000000000000000000000` |
| `TAG_RCM` | `"rcm"` | `6d63720000000000000000000000000000000000000000000000000000000000` |
| `TAG_LMS_I` | `"lms-I"` | `492d736d6c000000000000000000000000000000000000000000000000000000` |
| `TAG_LMS_SEED` | `"lms-seed"` | `646565732d736d6c000000000000000000000000000000000000000000000000` |

Examples of use:

- `H("spend", master_sk)` means `H(TAG_SPEND, master_sk)`
- `BLAKE2s("lms-I" || ask_j)` means `BLAKE2s(TAG_LMS_I || ask_j)` over the two 32-byte felts
- `H("rcm")` means `H(TAG_RCM)`

### Canonical Binary Wire Format

For cross-implementation interoperability, the stable protocol objects in this section have a **normative canonical binary encoding** based on **Tezos Data Encoding (TDE)**. The Rust reference implementation uses the `tezos_data_encoding` crate for this binary form, but the specification is the schema below, not the Rust crate itself.

This canonical binary format is the interoperability target for clean-room implementations. The current JSON HTTP API and proof-bundle JSON are convenience transports used by the reference CLI; they are **not** the normative binary compatibility layer.

Unless otherwise stated:

- all records are encoded in the field order listed below
- `felt` means exactly 32 raw little-endian bytes
- `bytes[N]` means exactly `N` raw bytes
- `bytes` means a TDE dynamic byte string
- `u16le` means exactly 2 raw little-endian bytes interpreted as an unsigned 16-bit integer
- `u64le` means exactly 8 raw little-endian bytes interpreted as an unsigned 64-bit integer

The following stable objects are standardized in v1:

```text
felt := bytes[32]

PaymentAddress := record {
  d_j:       felt,
  auth_root: felt,
  pub_seed:  felt,
  nk_tag:    felt,
  ek_v:      bytes[15632],  // FrodoKEM-976-SHAKE encapsulation key
  ek_d:      bytes[15632]   // FrodoKEM-976-SHAKE encapsulation key
}

EncryptedNote := record {
  ct_d:           bytes[15792],  // FrodoKEM-976-SHAKE ciphertext
  tag:            u16le,         // detection tag, little-endian on the wire
  ct_v:           bytes[15792],  // FrodoKEM-976-SHAKE ciphertext
  nonce:          bytes[12],     // derived AEAD nonce
  encrypted_data: bytes[1080],   // ChaCha20-Poly1305 ciphertext+tag
  outgoing_ct:    bytes[185]     // sender-recovery ciphertext+tag
}

PublishedNote := record {
  cm:  felt,
  enc: EncryptedNote
}

NoteMemo := record {
  index: u64le,
  cm:    felt,
  enc:   EncryptedNote
}
```

Notes:

- `PaymentAddress` and `EncryptedNote` are consensus-relevant application objects and MUST decode exactly as above in interoperable implementations.
- `PublishedNote` is the canonical binary form of posted note data (`cm` plus memo/detection ciphertexts).
- `NoteMemo` is the canonical binary form of a notes feed item: a note with its tree position.
- The STARK proof envelope carries `proof_bytes` and `output_preimage` outside this canonical core schema. Proof-system verifier metadata is not caller-supplied on the consensus path; the verifier uses the programs compiled into it and rebuilds the public input (the sighash) from the output preimage, which the zone itself builds from the operation's public values (see [Verification](#verification)).
- The repository includes deterministic reference vectors for this schema in `specs/test_vectors/canonical_wire_v1.json`.

### Reference JSON Mapping

The reference tools (proof bundles, the wallet's files, the proving service) exchange JSON. That JSON must map losslessly to the canonical binary objects above:

- `felt` fields are serialized as lowercase hex strings of exactly 64 hex characters, no `0x` prefix, representing the 32 raw little-endian bytes
- raw byte fields are serialized as lowercase hex strings, no `0x` prefix
- `index` is serialized as a JSON integer
- canonical binary `index` is `u64le`; the JSON mapping uses the same integer value
- shield requests carry `pubkey_hash` as a `felt` hex field
- unshield recipients remain JSON strings outside the circuit and are canonicalized before hashing into `recipient_id`

This JSON mapping is a convenience API, not the normative interoperability format.

### Deposit-Pool Identifiers

A deposit names its pool by its pubkey hash, in the deposit route:

```text
pubkey_hash   = H_pkh(auth_domain, auth_root, I, blind)
deposit_route = "POST http://tzel/deposit/" || lowercase_hex_32(pubkey_hash)
```

`H_pkh` is the Keccak-256 role with tag `tzelPKH_` (`circuit/HASHES.md`); its tag separates it from the sighashes. The route takes exactly 64 lowercase hex characters, any 32-byte value; the zone refuses any other spelling, a deposit of zero, and an amount that is not a whole number of mutez (an EVM caller sends wei).

`auth_domain` is the zone's fixed authorization domain. `auth_root` and `I` together name a specific LMS key tree that the wallet controls; only the holder of that tree's signing material can later produce a valid shield. `blind` is a per-deposit randomness the wallet derives deterministically from `master_sk` so each pool gets its own unlinkable identifier even when the same auth tree is reused.

#### Aggregated Deposit Pools

The zone maintains one aggregated balance per pool, keyed by `(asset_id, pubkey_hash)` (durable path `/tzel/state/pool/<hex(asset_id)>/<hex(pubkey_hash)>`, see [Deposit pool keying](#deposit-pool-keying)). A pool with zero balance is removed from storage to bound the durable footprint.

Each deposit naming a `pubkey_hash` increments the balance of `(asset_id, pubkey_hash)`, `asset_id` being tez for a tez deposit and the token's for a vault's credit. Multiple deposits to the same pool aggregate; this is how top-ups work.

This scheme is robust against dust bricking. Under a per-slot scheme, where a deposit committed to a specific debit and the shield demanded an exact match, an attacker depositing 1 mutez to a victim's slot created an orphan slot. Under aggregated pools, the dust just adds to the victim's pool balance — the victim drains whatever they want at shield time, and any extra in the pool is the user's to drain in a follow-up shield. **Mirror-depositing is therefore a donation to the victim**, not a brick.

#### Shield Authorization (in-circuit LMS sig)

A shield proof verifies an in-circuit LMS signature under the recipient's auth tree, mirroring the structure used by transfer and unshield. The signature signs the shield sighash `H_sigh(auth_domain, pubkey_hash, v_pub, fee, producer_fee, cm_new, cm_producer, memo_ct_hash, producer_memo_ct_hash, asset_new; 3, 0)`, so it binds the entire request payload including the chosen asset. A delegated prover with the witness still cannot redirect funds, change values, swap recipients, or change the asset because they don't have access to the wallet's LMS signing material.

This makes the wallet **not stateless**: each shield consumes one LM-OTS key index from the recipient's auth tree (the same index management used for transfer and unshield).

Top-ups, partial drains, and abandoned deposits are all natural under this scheme:

- **Top-up**: deposit again to the same `pubkey_hash`. The pool's balance increments. No new pool record is allocated.
- **Partial drain**: the user picks `(v, fee, producer_fee)` at shield time. The zone debits exactly that, leaves the rest. The same pool can be drained by multiple shields.
- **Abandoned deposits**: a user whose wallet is offline indefinitely can never sign a shield, so the funds remain locked. There is no protocol-level recall mechanism in this version of the design — abandonment is the user's responsibility.

#### Privacy of Aggregation

A deposit is a public transaction of the depositor's account, so multiple deposits to the same `pubkey_hash` are publicly correlatable, and each links its account to the pool. Whether a deposit reuses an existing pool or creates a fresh one is the wallet's choice. The reference wallet allocates a fresh pool per deposit (a new auth-tree address plus a new `deposit_nonce`-derived blind), so deposits are unlinkable to each other by default.

### Unshield Recipient Encoding

An unshield's recipient is a runtime-qualified account string, outside the circuit, hashed into a felt public output:

```text
recipient    = "tezos:" || <tz1 | tz2 | tz3 | tz4 | KT1 address, Base58Check>
             | "ethereum:0x" || <40 lowercase hex digits>
recipient_id = H(UTF8(recipient))
```

using unpersonalized BLAKE2s-256 truncated to 251 bits (`tzel_core::hash`).

- Unshield proves `recipient_id = H(UTF8(recipient))`.
- The operation carries the string; the zone parses it with no trimming or case folding (at most 64 bytes), refuses non-canonical spellings, re-hashes it and compares the hash to the proved felt (`tezosx-tzel-runtime`, `recipient.rs`).
- A tez payout credits the account's balance in its runtime with no code execution. It goes to a `tz1`, `tz2` or `tz3` account or to an EVM account; `tz4` and `KT1` recipients, EVM precompiles and system addresses are refused (`specs/tezosx-detailed.md` §7.2–7.3).
- A token unshield pays nothing out directly: it leaves a claim keyed by the recipient, which must be in the token's home runtime and is not a vault, a precompile, a system address or an enshrined contract (`specs/tezosx-detailed.md` §7.4). The vault pays the claim out in the token.

This string serialization is part of the consensus binding. Any change to the accepted recipient types or canonicalization rules MUST be versioned explicitly.

### Merkle Tree Structure

The commitment tree is a left-right Keccak-256 Merkle tree (the auth key tree is the LMS tree above):

- **Leaf encoding:** leaves are raw 32-byte values, not hashed before insertion.
- **Internal nodes:** `H_merkle(l, left, right)` at level `l` (0 for the parents of leaves), tag `tzelMRKL` (`circuit/HASHES.md`).
- **Zero nodes:** derived recursively: `zero[0] = [0u8; 32]`, `zero[d+1] = H_merkle(d, zero[d], zero[d])`.
- **Append-only:** the commitment tree is append-only. New leaves are added at the next available index. The root is recomputed after each append.
- **Bit ordering:** Merkle path indices use the standard convention: bit 0 of `pos` selects left (0) or right (1) at depth 0 (leaf level), bit 1 at depth 1, etc.

### Position and Index Canonicalization

- **Commitment tree position `pos`:** MUST satisfy `0 <= pos < 2^TREE_DEPTH` (TREE_DEPTH=48). The guest takes the position as a `u64` and rejects it if `pos >= 2^TREE_DEPTH`; the same `u64` feeds the nullifier. This prevents alias nullifiers via `pos = real_pos + k*2^TREE_DEPTH`.
- **Auth tree key index `key_idx`:** MUST satisfy `0 <= key_idx < 2^AUTH_DEPTH` (AUTH_DEPTH=15). The circuit rejects out-of-range indices. This prevents aliasing of auth tree leaves.
- **Values `v`:** MUST be u64. Arithmetic uses u128 to prevent overflow. Values are hashed as 16-byte fields (8 bytes little-endian, 8 zero bytes) or in a trailer, and become public outputs as 32-byte little-endian values.
  - In a Transfer or an Unshield, the guest range-checks every value and fee to 64 bits (its balance check).
  - In a Shield, the guest range-checks `v_note`, `fee` and `producer_fee` to 64 bits byte by byte, with the same gadget.
  - Every verifier (the zone, and anything that checks a statement) MUST still rebuild the sighash and the commitments from u64 amounts, never from the cells or felts it is given: each integer public output is converted with `felt_to_u64`, which refuses a felt with any nonzero byte above the low 8, and the sighash is recomputed from the resulting `u64`s (as `statement_of_preimage` in `verifier/src/programs.rs` does).

### Memo-Hash Preimage

The `memo_ct_hash` public output is defined as:

```
memo_ct_hash = H_memo(ct_d || tag_le || ct_v || nonce || encrypted_data || outgoing_ct)
```

where:

- `ct_d` is the FrodoKEM-976 detection ciphertext (15792 bytes)
- `tag_le` is the 2-byte little-endian encoding of `tag_u16 = LE16(H(ss_d)[0], H(ss_d)[1]) & ((1 << k) - 1)`
- `ct_v` is the FrodoKEM-976 viewing ciphertext (15792 bytes)
- `nonce` is the 12-byte derived AEAD nonce
- `encrypted_data` is the ChaCha20-Poly1305 ciphertext (1080 bytes)
- `outgoing_ct` is the ChaCha20-Poly1305 sender-recovery ciphertext (185 bytes)
- `H_memo` uses the `memoSP__` personalization, truncated to 251 bits

The zone verifies that hashing the posted note data (exactly these six fields in this order) produces the `memo_ct_hash` from the proof's public outputs. The commitment (`cm`) is NOT included in this hash — it is verified separately via the commitment binding check.
