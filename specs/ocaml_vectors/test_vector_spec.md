# TzEL v2 — Cross-Implementation Test Vector Specification

**Spec version:** 2 (multiasset; matches canonical-wire fixture v4)
**Purpose:** Any independent implementation of the TzEL v2 protocol can generate and consume these vectors to verify byte-exact compatibility with the reference implementation. The previous spec version (1) covered canonical wire v3 and the 4-ary commitment; this version describes the v4 wire bump and the 5-ary multiasset commitment `H_commit(d_j, v, asset_id, rcm, owner_tag)`.

## Overview

All test vectors are derived from a single fixed master secret key:

```
master_sk = felt252_le(12345)
          = 0x3930000000000000000000000000000000000000000000000000000000000000
```

(32-byte little-endian encoding of the integer 12345.)

Every operation below is fully deterministic given the inputs specified. There is no randomness. For operations that are normally randomized (KEM encaps), we use the deterministic variant (`encaps_derand`) with fixed coins.

## Conventions

- **felt252**: 32 bytes, little-endian, top 5 bits of byte 31 cleared (`b[31] &= 0x07`).
- **hex**: lowercase, no `0x` prefix, representing raw bytes. A felt is always 64 hex chars.
- **felt_of_int(n)**: 32 bytes LE with `n` in the low bytes, upper bytes zero, then truncate.
- **H(a, b)**: `felt252(BLAKE2s-256(a || b))` where `a`, `b` are 32-byte felts concatenated.
- **Domain tags are fixed felt constants**, not hashed UTF-8 strings. When this document writes `TAG_SPEND`, `TAG_DSK`, `TAG_FRODO_V`, etc., it refers to the exact felt constants defined in [`specs/spec.md`](../spec.md) under `Domain Tag Constants`.
- All domain-separated hashes use the personalizations from the protocol spec (§ Domain Separation).

## JSON Schema

The output file is a single JSON object. Each section is a key at the top level. All sections are REQUIRED.

```json
{
  "blake2s": [...],
  "key_hierarchy": {...},
  "addresses": [...],
  "kem_seeds": [...],
  "kem_keygen": [...],
  "kem_encaps_derand": [...],
  "chacha20": [...],
  "detection_tags": [...],
  "memo_ct_hash": {...},
  "cross_impl_encrypt": {...},
  "lms": [...],
  "merkle": [...],
  "notes": [...],
  "sighash": [...],
  "account_ids": [...],
  "wire_encoding": {...}
}
```

---

## Section: `blake2s`

Tests raw BLAKE2s-256 with and without personalization.

**Array of objects:**

| Field | Type | Description |
|-------|------|-------------|
| `input` | hex | Raw input bytes |
| `personal` | string | 8-byte ASCII personalization, or `""` for unpersonalized |
| `output` | hex | 32-byte BLAKE2s-256 output (NOT truncated to 251 bits) |

**Required cases (in order):**

| # | input (as string) | personal | Notes |
|---|---|---|---|
| 0 | `""` (empty) | `""` | RFC 7693 test vector |
| 1 | `"abc"` | `""` | RFC 7693 test vector |
| 2 | `"test"` | `"mrklSP__"` | Merkle personalization |
| 3 | `"test"` | `"nulfSP__"` | Nullifier personalization |
| 4 | `"test"` | `"cmmtSP__"` | Commitment personalization |
| 5 | `"test"` | `"nkspSP__"` | nk_spend personalization |
| 6 | `"test"` | `"nktgSP__"` | nk_tag personalization |
| 7 | `"test"` | `"ownrSP__"` | Owner tag personalization |
| 8 | `"test"` | `"lmsCSP__"` | LM-OTS signer randomizer personalization |
| 9 | `"test"` | `"sighSP__"` | Sighash personalization |
| 10 | `"test"` | `"memoSP__"` | Memo hash personalization |
| 11 | `"x" * 200` | `""` | Multi-block (>64 bytes) |
| 12 | `"x" * 200` | `"mrklSP__"` | Multi-block with personalization |

The `input` field in the JSON is the hex encoding of the raw bytes (e.g., `"abc"` → `"616263"`).

---

## Section: `key_hierarchy`

Tests the full account key derivation from `master_sk`.

**Single object:**

| Field | Type | Description |
|-------|------|-------------|
| `master_sk` | hex felt | `felt_of_int(12345)` |
| `nk` | hex felt | `H(TAG_NK, H(TAG_SPEND, master_sk))` |
| `ask_base` | hex felt | `H(TAG_ASK, H(TAG_SPEND, master_sk))` |
| `dsk` | hex felt | `H(TAG_DSK, H(TAG_INCOMING, master_sk))` |
| `incoming_seed` | hex felt | `H(TAG_INCOMING, master_sk)` |
| `outgoing_seed` | hex felt | `H(TAG_OUTGOING, master_sk)` |
| `view_root` | hex felt | `H(TAG_VIEW, incoming_seed)` |
| `detect_root` | hex felt | `H(TAG_DETECT, view_root)` |

---

## Section: `addresses`

Tests per-address derivation for address indices `j = 0, 1, 2`.

**Array of objects:**

| Field | Type | Description |
|-------|------|-------------|
| `j` | int | Address index |
| `d_j` | hex felt | `H(dsk, felt_of_int(j))` |
| `nk_spend` | hex felt | `H_nksp(nk, d_j)` |
| `nk_tag` | hex felt | `H_nktg(nk_spend)` |
| `auth_root` | hex felt | LMS root `T[1]` over `2^AUTH_DEPTH = 32768` one-time keys |
| `auth_pub_seed` | hex felt | `I \|\| 0^16`, `I = BLAKE2s(TAG_LMS_I \|\| ask_j)[0..16]` |
| `owner_tag` | hex felt | `H_owner(auth_root, auth_pub_seed, nk_tag)` |

---

## Section: `kem_seeds`

Tests FrodoKEM-976 keygen-seed derivation for address indices `j = 0, 1`.

**Array of objects (4 total: view×{0,1} + detect×{0,1}):**

| Field | Type | Description |
|-------|------|-------------|
| `kind` | string | `"view"` or `"detect"` |
| `root` | hex felt | `view_root` or `detect_root` from `key_hierarchy` |
| `j` | int | Address index |
| `seed` | hex (176 chars) | 88-byte FrodoKEM keygen randomness `s ‖ seedSE ‖ z` (see spec § FrodoKEM derivation) |

`Expand(prefix, x, n)` is the first `n` bytes of `H(felt_tag(prefix‖"1"), x)[0..24) ‖ H(felt_tag(prefix‖"2"), x)[0..24) ‖ …`.

**View seed derivation (kind="view"):**
```
base = H(H(TAG_FRODO_V, root), felt_of_int(j))
seed = Expand("frodo-v", base, 88)
```

**Detect seed derivation (kind="detect"):**
```
base = H(H(TAG_FRODO_D, root), felt_of_int(j))
seed = Expand("frodo-d", base, 88)
```

---

## Section: `kem_keygen`

Tests FrodoKEM-976-SHAKE deterministic key generation. This is the critical interoperability check — `keygen_det(seed)` must produce byte-identical encapsulation keys across implementations, and the decapsulation key from the same seed must successfully decapsulate the deterministic test ciphertexts below.

**Array of objects for j = 0, 1:**

| Field | Type | Description |
|-------|------|-------------|
| `j` | int | Address index |
| `view_seed` | hex (176 chars) | 88-byte view seed from `kem_seeds` |
| `ek_v` | hex (31264 chars) | 15632-byte FrodoKEM-976 encapsulation key |
| `detect_seed` | hex (176 chars) | 88-byte detect seed from `kem_seeds` |
| `ek_d` | hex (31264 chars) | 15632-byte FrodoKEM-976 encapsulation key |

The keygen function is FrodoKEM-976-SHAKE key generation (salted/ISO variant) with the 88-byte seed used verbatim as its single random draw `s (24) ‖ seedSE (48) ‖ z (16)`, exactly as in the reference implementation's `crypto_kem_keypair`. Official KAT vectors therefore apply directly; both implementations pin the first three entries of `PQCkemKAT_31296_shake.rsp`.

---

## Section: `kem_encaps_derand`

Tests FrodoKEM-976 deterministic encapsulation using the j=0 view key.

**Array of 3 objects:**

| Field | Type | Description |
|-------|------|-------------|
| `case` | int | 0, 1, or 2 |
| `ek` | hex (31264 chars) | `ek_v` from `kem_keygen[j=0]` |
| `coins` | hex (64 chars) | 32-byte deterministic ephemeral (see below) |
| `ss` | hex (48 chars) | 24-byte shared secret |
| `ct` | hex (31584 chars) | 15792-byte ciphertext |

The 32-byte ephemeral is expanded to the FrodoKEM encapsulation randomness `mu (24) ‖ salt (48) = Expand("frodo-e", coins, 72)`.

**Fixed coins per case:**

| Case | coins |
|------|-------|
| 0 | `00` × 32 (all zeros) |
| 1 | `ff` × 32 (all 0xFF) |
| 2 | `BLAKE2s-256("encaps-coins")` (unpersonalized, NOT truncated) |

Implementations MUST verify that `decaps(dk, ct) == ss` for each case, where `dk` is reconstructed from `view_seed` for `j=0`.

---

## Section: `chacha20`

Tests ChaCha20-Poly1305 AEAD encryption with the derived note nonce.

**Array of 2 objects:**

| Field | Type | Description |
|-------|------|-------------|
| `case` | int | 0 or 1 |
| `ss_v` | hex (64 chars) | 32-byte key material: `BLAKE2s-256("key-0")` or `BLAKE2s-256("key-1")` (unpersonalized, NOT truncated) |
| `v` | string | Value as decimal string |
| `rseed` | hex felt | 32-byte rseed |
| `memo` | hex (2048 chars) | 1024-byte memo |
| `nonce` | hex (24 chars) | 12-byte derived nonce `H_mnon(BLAKE2s(ss_v) || plaintext)[0..12)` |
| `encrypted_data` | hex (2160 chars) | 1080-byte ciphertext |

**Encryption spec:**
```
aead_key = BLAKE2s-256(ss_v)          // unpersonalized, NOT truncated, raw 32 bytes
plaintext = v_le64(8 bytes) || rseed(32 bytes) || memo(1024 bytes)    // 1064 bytes
nonce    = BLAKE2s-256(personal="mnonSP__", aead_key || plaintext)[0..12)
encrypted_data = ChaCha20-Poly1305.Encrypt(aead_key, nonce, plaintext)  // 1080 bytes
```

**Case 0:** `ss_v = BLAKE2s("")` of string `"key-0"`, `v = 1000`, `rseed = felt_of_int(42)`, `memo = no_memo()` (0xF6 then zeros).

**Case 1:** `ss_v = BLAKE2s("")` of string `"key-1"`, `v = 0`, `rseed = felt_zero`, `memo = text_memo("hello")` (UTF-8 "hello" then zeros).

---

## Section: `detection_tags`

Tests detection tag computation.

**Array of 4 objects:**

| Field | Type | Description |
|-------|------|-------------|
| `case` | int | 0–3 |
| `ss_d` | hex (64 chars) | 32-byte shared secret |
| `tag` | int | `LE16(BLAKE2s(ss_d)[0], BLAKE2s(ss_d)[1]) & 0x3FF` |

**Shared secrets:** `BLAKE2s-256(s)` (unpersonalized, NOT truncated) for `s` in `["ss-0", "ss-1", "ss-2", "all-zeros"]`.

---

## Section: `memo_ct_hash`

Tests `H_memo(ct_d || tag_le || ct_v || nonce || encrypted_data || outgoing_ct)`.

**Single object:**

| Field | Type | Description |
|-------|------|-------------|
| `ct_d` | hex | 1088 bytes: `byte[i] = i % 256` |
| `tag` | int | `42` |
| `ct_v` | hex | 1088 bytes: `byte[i] = (i + 100) % 256` |
| `nonce` | hex | 12 bytes: `0x44` repeated |
| `encrypted_data` | hex | 1080 bytes: `byte[i] = (i + 200) % 256` |
| `outgoing_ct` | hex | 185 bytes: `0xDD` repeated |
| `memo_ct_hash` | hex felt | `H_memo(ct_d || LE16(42) || ct_v || nonce || encrypted_data || outgoing_ct)` |

---

## Section: `cross_impl_encrypt`

End-to-end test: derives keys from `master_sk`, performs deterministic KEM encapsulation, encrypts a note, and computes the memo hash. Every intermediate value is included for debugging mismatches.

**Single object:**

| Field | Type | Description |
|-------|------|-------------|
| `master_sk` | hex felt | `felt_of_int(12345)` |
| `view_seed` | hex | 64-byte view seed for j=0 |
| `detect_seed` | hex | 64-byte detect seed for j=0 |
| `ek_v` | hex | View encapsulation key |
| `ek_d` | hex | Detect encapsulation key |
| `coins_v` | hex | `BLAKE2s-256("view-encaps-coins")` (NOT truncated) |
| `coins_d` | hex | `BLAKE2s-256("detect-encaps-coins")` (NOT truncated) |
| `ss_v` | hex | `encaps_derand(ek_v, coins_v).ss` |
| `ss_d` | hex | `encaps_derand(ek_d, coins_d).ss` |
| `ct_v` | hex | `encaps_derand(ek_v, coins_v).ct` |
| `ct_d` | hex | `encaps_derand(ek_d, coins_d).ct` |
| `v` | string | `"42000"` |
| `rseed` | hex felt | `felt_of_int(777)` |
| `memo` | hex | `text_memo("cross-impl test")` (1024 bytes) |
| `nonce` | hex | Derived note nonce |
| `encrypted_data` | hex | ChaCha20-Poly1305 output (1080 bytes) |
| `outgoing_ct` | hex | 185 bytes of `0xEE` used for cross-implementation memo hash coverage |
| `tag` | int | Detection tag from `ss_d` |
| `memo_ct_hash` | hex felt | `H_memo(ct_d \|\| LE16(tag) \|\| ct_v \|\| nonce \|\| encrypted_data \|\| outgoing_ct)` |

**Verification procedure:** an implementation MUST:
1. Derive `view_seed` and `detect_seed` from `master_sk` and `j=0`
2. Run `keygen_det` on both seeds, compare `ek_v` and `ek_d`
3. Run `encaps_derand(ek_v, coins_v)`, compare `ss_v` and `ct_v`
4. Run `encaps_derand(ek_d, coins_d)`, compare `ss_d` and `ct_d`
5. Encrypt the memo with `ss_v`, compare `nonce` and `encrypted_data`
6. Compute detection tag from `ss_d`, compare `tag`
7. Compute `H_memo(ct_d || LE16(tag) || ct_v || nonce || encrypted_data || outgoing_ct)`, compare `memo_ct_hash`

If any step fails, the intermediate values pinpoint the first divergence.

---

## Section: `lms`

Tests the LMS / LM-OTS spend-auth scheme (RFC 8554 structure, BLAKE2s-256 in place of SHA-256, full 256-bit outputs; see [`specs/spec.md`](../spec.md#auth-key-tree)): key derivation, the one-time public key hash, the leaf, the signer (including target-sum randomizer grinding), and one interior node.

**Array of 3 objects, `(ask_j, key_idx)` in `{(felt_of_int(42), 0), (felt_of_int(100), 5), (felt_of_int(999), 32767)}`:**

| Field | Type | Description |
|-------|------|-------------|
| `ask_j` | hex felt | Address auth secret input |
| `key_idx` | int | One-time key index `q` |
| `secret_seed` | hex felt | `SEED = BLAKE2s(TAG_LMS_SEED \|\| ask_j)` |
| `auth_pub_seed` | hex felt | `I \|\| 0^16` with `I = BLAKE2s(TAG_LMS_I \|\| ask_j)[0..16]` |
| `ots_pk_hash` | hex felt | `K = H(I \|\| u32str(q) \|\| D_PBLC \|\| z_0 \|\| ... \|\| z_132)` |
| `leaf` | hex felt | `H(I \|\| u32str(2^15 + q) \|\| D_LEAF \|\| K)` |
| `sighash` | hex felt | `H(UTF8("test-sighash"))` — same for all three |
| `signature` | array of 134 hex felts | `C` followed by `y[0..132]` |
| `interior` | object | `{level: 3, parent_idx: q >> 4, left, right, node}` with `node = H(I \|\| u32str(2^(15-4) + parent_idx) \|\| D_INTR \|\| left \|\| right)`, `left = H("lms-left")`, `right = H("lms-right")` |

**Keygen:**
```
x_i  = H(I || u32str(q) || u16str(i) || 0xff || SEED)            // RFC 8554 Appendix A
z_i  = chain_i(x_i, 0 .. 3)
chain step: tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)
```

**Sign:**
```
for attempt in 0, 1, ...:
    C = BLAKE2s_personal("lmsCSP__")(SEED || u32str(q) || sighash || u32str(attempt))
    Q = H(I || u32str(q) || D_MESG || C || sighash)
    a = coef(Q || Cksm(Q), i, 2) for i in 0..132          // MSB-first base-4 digits
    stop when sum_i (3 - a_i) == 180                      // target sum
y_i = chain_i(x_i, 0 .. a_i)
```

---

## Section: `merkle`

Tests binary Merkle tree root computation with `H_merkle` (`mrklSP__`).

**Array of 5 objects:**

| # | depth | leaves (as integers) |
|---|-------|---------------------|
| 0 | 3 | [1, 2, 3, 4] |
| 1 | 4 | [10, 20, 30] |
| 2 | 3 | [1] |
| 3 | 4 | [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |
| 4 | 3 | [] (empty tree) |

Each integer `n` is encoded as `felt_of_int(n)`. Unfilled leaves are `zero = [0u8; 32]`. Zero nodes: `zero[0] = [0u8; 32]`, `zero[d+1] = H_merkle(zero[d], zero[d])`.

| Field | Type | Description |
|-------|------|-------------|
| `depth` | int | Tree depth |
| `leaves` | array of hex felts | Leaf values |
| `root` | hex felt | Merkle root |

---

## Section: `notes`

Tests note commitment and nullifier computation.

**Array of 3 objects, all using address j=0 derived from `master_sk`:**

| # | v | rseed | pos |
|---|---|-------|-----|
| 0 | 1000 | `felt_of_int(777)` | 0 |
| 1 | 0 | `felt_of_int(1)` | 5 |
| 2 | 999999 | `felt_of_int(42)` | 100 |

| Field | Type | Description |
|-------|------|-------------|
| `d_j` | hex felt | From address j=0 |
| `v` | string | Decimal value |
| `rseed` | hex felt | Random seed |
| `auth_root` | hex felt | From address j=0 |
| `auth_pub_seed` | hex felt | From address j=0 |
| `nk_tag` | hex felt | From address j=0 |
| `rcm` | hex felt | `H(TAG_RCM, rseed)` |
| `owner_tag` | hex felt | `H_owner(auth_root, auth_pub_seed, nk_tag)` |
| `asset_id` | hex felt | Asset class carried by the note. `ASSET_TEZ = 0x00..00` for tez; for FA2 assets, `hash("tzel:asset:" \|\| ticketer_kt1_address)`. Wire fixtures in this v4 set use `ASSET_TEZ` throughout. |
| `cm` | hex felt | `H_commit(d_j, felt_of_int(v), asset_id, rcm, owner_tag)` — 5-ary as of canonical wire v4 (was 4-ary in v3). The asset is bound into the commitment so two notes that differ only by asset_id resolve to distinct cms. |
| `nk_spend` | hex felt | From address j=0 |
| `pos` | int | Leaf position |
| `nf` | hex felt | `H_nf(nk_spend, H_nf(cm, felt_of_int(pos)))` |

---

## Section: `sighash`

Tests sighash fold with `H_sighash` (`sighSP__`).

**Array of 3 objects:**

| # | Items |
|---|-------|
| 0 | `[felt_of_int(1), felt_of_int(2), felt_of_int(3)]` |
| 1 | `[felt_of_int(0x01), H(UTF8("domain")), H(UTF8("root")), H(UTF8("nf0")), felt_of_int(100000), H(UTF8("cm1")), H(UTF8("cm2")), H(UTF8("cm3")), felt_zero, felt_zero, felt_zero]` — simulated transfer sighash |
| 2 | `[felt_of_int(0x02), H(UTF8("domain")), H(UTF8("root")), H(UTF8("nf0")), felt_of_int(5000), felt_of_int(100000), H(UTF8("tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx")), felt_zero, felt_zero, felt_zero, felt_zero]` — simulated unshield sighash |

| Field | Type | Description |
|-------|------|-------------|
| `items` | array of hex felts | Input felts |
| `result` | hex felt | `fold_left H_sighash items` |

Fold: `result = items[0]`, then for each remaining item `x`: `result = H_sighash(result, x)`.

---

## Section: `account_ids`

Tests canonical string hashing used by unshield recipient binding.

**Array of 4 objects for strings `["alice", "bob", "", "a]very+long/identifier\x00with\nnulls"]`:**

| Field | Type | Description |
|-------|------|-------------|
| `string` | string | UTF-8 account string |
| `id` | hex felt | `felt252(BLAKE2s-256(UTF8(string)))` — unpersonalized, truncated |

---

## Section: `wire_encoding`

Tests canonical binary serialization byte layout.

**Single object:**

| Field | Type | Description |
|-------|------|-------------|
| `payment_address` | hex | 2496-byte PaymentAddress encoding for address j=0 from `master_sk` |
| `encrypted_note` | hex | 3455-byte EncryptedNote with deterministic fill (see below) |
| `published_note` | hex | 3487-byte PublishedNote |
| `note_memo` | hex | 3495-byte NoteMemo with `index=42` |

**Deterministic EncryptedNote fill:**
```
ct_d[i] = i % 256           for i in 0..1088
tag = 42
ct_v[i] = (i + 50) % 256    for i in 0..1088
nonce[i] = 0xAA             for i in 0..12
encrypted_data[i] = (i + 100) % 256  for i in 0..1080
outgoing_ct[i] = 0xBB       for i in 0..185
```

**PublishedNote:** `cm = H(UTF8("wire-test-cm"))` (i.e., `felt252(BLAKE2s-256(UTF8("wire-test-cm")))`), followed by the EncryptedNote above.

**NoteMemo:** `index = 42` as u64le, then the same `cm` and EncryptedNote.

**PaymentAddress:** the 6-field record for address j=0 derived from `master_sk`: `(d_j, auth_root, auth_pub_seed, nk_tag, ek_v, ek_d)`, serialized in that order as raw bytes.

---

## How to use

### Generating vectors

Implement a binary that computes every value above and emits the JSON. Use the same code paths as your protocol implementation — do not reimplement the crypto just for vectors.

### Consuming vectors

Load the JSON, recompute every value from the specified inputs, and compare byte-for-byte. On mismatch, the intermediate values in `cross_impl_encrypt` and elsewhere help pinpoint the first divergence.

### What this does NOT cover

| Thing | Why not | How to test instead |
|-------|---------|--------------------|
| Randomized KEM encaps | Non-deterministic by design | Property test: `decaps(dk, encaps(ek).ct) == encaps(ek).ss` |
| STARK proofs | Different provers produce different proofs | Verify-only: `tzel-verify --proof <file>` must accept |
| Proof malleability | Proofs are not unique | Verify the public outputs and program hash, not proof bytes |
| Network transport | Out of scope | Test the canonical wire encoding (covered above) |
