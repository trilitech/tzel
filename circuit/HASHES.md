# TzEL hash layer over Keccak-256

Every hash TzEL's circuits compute, with its exact input. The implementation is the `tzel-hashes` crate (`../hashes`), which `tzel-core` and the circuit share; `tests/hashes.rs` checks it against an independent Keccak-256 with each input written out byte by byte, and pins the known answers below. The guests (`guests/*.py`) compute the same digests, which their tests check on random transactions.

## Conventions

- `H` is Ethereum's Keccak-256 (`keccak256` in the `keccak256` crate): Keccak-f[1600], rate 136 bytes, padding `0x01 ‖ 0* ‖ 0x80`. It is not FIPS 202 SHA3-256, whose padding byte is `0x06`.
- A **value** is 32 bytes: a digest, a key, an asset identifier, a root, a randomness. Digests are the full 32 bytes of `H`'s output, with no truncation or masking.
- `I` is an LMS key identifier, 16 bytes (RFC 8554's `I`).
- An amount or a position is a `u64`. In a trailer it is 8 bytes little-endian; as a **field** of its own (the fee in a sighash) it is 16 bytes: 8 bytes little-endian, then 8 zero bytes.
- Every role hashes **fields, then a trailer**: `H(f_1 ‖ … ‖ f_n ‖ T)`, where `T` is 16 bytes, `T = le64(low) ‖ tag`. `tag` is 8 ASCII bytes naming the role, and `low` holds the role's small integers (0 when it has none).
- Each role takes a fixed number of fields of fixed widths, so its input has a fixed length and the encoding is injective. Two roles of the same input length differ in their tag, which sits at the same offset, so no input of one role is an input of another. The sighash's input length depends on the transaction kind and input count, which its trailer also holds.

In the VM a 32-byte value is two memory cells, bytes 0 to 16 and 16 to 32, each cell 16 bytes little-endian (its low limb `c0` is bytes 0 to 8, `c1` bytes 8 to 16; its top limb `c2`, the F192 word's third, is zero, as a `KECCAK` requires of every cell it reads or writes). `I`, a trailer and a 16-byte field are one cell each. A trailer's cell is the word `low + 2^64 · tag_le`, its high limb the tag read as a little-endian `u64`. The layouts below put every field on a cell boundary, which is why a trailer comes last and `I` takes a cell of its own.

## Roles

| role | input | bytes | `low` | tag |
| --- | --- | --- | --- | --- |
| commitment tree node | `left ‖ right ‖ T` | 80 | level, 0 for the parent of two leaves | `tzelMRKL` |
| nullifier | `nk_spend ‖ cm ‖ T` | 80 | the note's position `pos` | `tzelNULF` |
| note commitment `cm` | `d_j ‖ asset ‖ rcm ‖ otag ‖ T` | 144 | the note's value `v` | `tzelCMMT` |
| owner tag `otag` | `auth_root ‖ nk_tag ‖ I ‖ T` | 96 | 0 | `tzelOWNR` |
| `nk_tag` | `nk_spend ‖ T` | 48 | 0 | `tzelNKTG` |
| `rcm` | `rseed ‖ T` | 48 | 0 | `tzelRCM_` |
| shield `pubkey_hash` | `auth_domain ‖ auth_root ‖ I ‖ blind ‖ T` | 128 | 0 | `tzelPKH_` |
| sighash | the transaction's public fields `‖ T` | see below | `kind + 256 · n_inputs` | `tzelSIGH` |
| LM-OTS chain step | `tmp ‖ I ‖ T` | 64 | `q + 2^32 · i + 2^48 · j` | `tzelLMOC` |
| LM-OTS message digest `Q` | `C ‖ msg ‖ I ‖ T` | 96 | `q` | `tzelLMOM` |
| LM-OTS public key `K` | `z_0 ‖ … ‖ z_132 ‖ I ‖ T` | 4288 | `q` | `tzelLMOP` |
| LMS leaf | `K ‖ I ‖ T` | 64 | node number `2^15 + q` | `tzelLMSL` |
| LMS interior node | `left ‖ right ‖ I ‖ T` | 96 | node number `r` | `tzelLMSI` |

A Keccak-256 permutation absorbs 136 bytes, and an input of `len` bytes takes `floor(len / 136) + 1` permutations (the padding needs at least one byte), one `KECCAK` instruction each. Every input above of at most 128 bytes takes one. The commitment takes two, `K` 32, and the sighash three or four: a transfer's is `32 (11 + n)` bytes (384 to 512: three permutations for one input, four for 2 to 5), an unshield's `32 (10 + n) + 48` (400 to 528: three for one input, four for 2 to 5), a shield's 288 (three).

## Notes and nullifiers

- `nk_tag = H(nk_spend ‖ T_NKTG)`, `rcm = H(rseed ‖ T_RCM)`, `otag = H(auth_root ‖ nk_tag ‖ I ‖ T_OWNR)`.
- `cm = H(d_j ‖ asset ‖ rcm ‖ otag ‖ T_CMMT(v))`. The tez asset is 32 zero bytes. A transfer's or an unshield's primary non-tez asset, a witness, must not be (README.md), so each note's asset names exactly one balance.
- The commitment tree has depth 48. A leaf is a note's `cm`, an empty leaf 32 zero bytes. The node above `left` and `right` at level `l` (0 for the leaves' parents) is `H(left ‖ right ‖ T_MRKL(l))`; a leaf at position `pos` is the left child where bit `l` of `pos` is 0.
- `nf = H(nk_spend ‖ cm ‖ T_NULF(pos))`, one hash.

## Sighash and public input

A transaction's sighash is one hash of its public fields in a fixed order, then `T_SIGH(kind + 256 · n_inputs)`, `kind` 1 for a transfer, 2 an unshield, 3 a shield.

- **Transfer** (`kind` 1, `n` inputs, four outputs): `auth_domain ‖ root ‖ nf_1 ‖ … ‖ nf_n ‖ fee ‖ cm_1 ‖ … ‖ cm_4 ‖ memo_ct_hash_1 ‖ … ‖ memo_ct_hash_4 ‖ T`, the fee a 16-byte field: `32 (10 + n) + 16 + 16 = 32 (11 + n)` bytes.
- **Unshield** (`kind` 2, `n` inputs): `auth_domain ‖ root ‖ nf_1 ‖ … ‖ nf_n ‖ v_pub ‖ asset_pub ‖ fee ‖ recipient ‖ cm_change_1 ‖ memo_ct_hash_change_1 ‖ cm_change_2 ‖ memo_ct_hash_change_2 ‖ cm_fee ‖ memo_ct_hash_fee ‖ T`, `v_pub` and `fee` 16-byte fields: `32 (10 + n) + 48` bytes. A disabled change slot has commitment and memo hash 32 zero bytes.
- **Shield** (`kind` 3, `n = 0`): `auth_domain ‖ pubkey_hash ‖ v_note ‖ fee ‖ producer_fee ‖ cm_note ‖ cm_producer ‖ memo_ct_hash_note ‖ memo_ct_hash_producer ‖ asset_new ‖ T`, the three amounts 16-byte fields: 288 bytes. The note's LMS key signs the sighash, and `pubkey_hash = H(auth_domain ‖ auth_root ‖ I ‖ blind ‖ T_PKH)` names that key.

The sighash is what every input's LMS key signs, and it is also the proof's **public input**, its two cells. The public outputs of each kind are the sighash's fields, in this order: the `k` 32-byte felts (an amount a felt holding its `u64`) a proof bundle's output preimage carries after its header `[1, 3 + k, program_hash, k]` (`tzel_verifier::output_preimage`). The header is not hashed: the verifier knows the program it checks a proof against (its bytecode seeds the transcript), one program per kind and input count, and the trailer holds both. A verifier rebuilds the sighash from the outputs it is given and checks the proof against it.

## LMS and LM-OTS

RFC 8554's structure, with `H` and the layouts above in place of SHA-256 and RFC 8554's byte strings. Parameters: `w = 2` (chains of length 3), `p = 133` chains (128 message digits and 5 checksum digits, `ls = 6`), tree height 15, and a fixed verifier work: a signature is valid only if its digits `a_i` satisfy `sum_i (3 - a_i) = 180`.

- `Q = H(C ‖ msg ‖ I ‖ T_LMOM(q))`, `msg` the 32-byte sighash and `C` the signature's 32-byte randomizer.
- The digits are RFC 8554's `coef(Q ‖ Cksm(Q), i, 2)`: digit `i < 128` is bits `7 - 2 (i mod 4)` and `6 - 2 (i mod 4)` of byte `i / 4` of `Q` (most significant pair first). `Cksm(Q) = (sum_{i<128} (3 - a_i)) << 6` as 2 big-endian bytes, so the checksum digits `a_128..a_132` are the base-4 digits of `sum_{i<128} (3 - a_i)`, most significant first.
- Chain `i` from position `j` to `j + 1`: `tmp' = H(tmp ‖ I ‖ T_LMOC(q + 2^32 i + 2^48 j))`, `i` a `u16`, `j` a `u8`. The signer reveals `y_i` at position `a_i`; the verifier walks it to position 3, `z_i`.
- `K = H(z_0 ‖ … ‖ z_132 ‖ I ‖ T_LMOP(q))`, then the leaf `H(K ‖ I ‖ T_LMSL(2^15 + q))`.
- Node number `r` has children `2r` and `2r + 1`; leaf `q` is node `2^15 + q`, the root node 1. The interior node `r` is `H(left ‖ right ‖ I ‖ T_LMSI(r))`, `left` the child `2r`.
- The key index `q` is below `2^15`. The note's `auth_pub_seed` is `I`, 16 bytes (the BLAKE2s layer's 32-byte `auth_pub_seed` was `I ‖ 0^16`).

## Changes from the BLAKE2s layer

- Keccak-256 with a trailer tag in place of BLAKE2s-256 with a personalized IV; digests keep all 256 bits instead of being masked to 251.
- The nullifier is one hash of `nk_spend`, `cm` and `pos` (was `H(nk_spend, H(cm, pos))`).
- The sighash is one hash of the public fields (was a fold of pairwise hashes from a kind tag), and it is the public input. Its fields are the public outputs in their order; the Shield's old sighash had another order and also covered `asset_producer`, which the statement pins to tez.
- `otag` and `pubkey_hash` take the 16-byte `I` instead of the 32-byte `auth_pub_seed`.
- The commitment and the LMS hashes put each field on a 16-byte boundary and the integers in the trailer (RFC 8554 puts `I`, `q` and the domain bytes first).
- `rcm` is `H(rseed ‖ T)` (was `H(H(0x72636d), rseed)`).

## Known answers

With `a`, `b`, `c`, `d` the 32-byte values whose byte `k` is `0x10 + k`, `0x40 + k`, `0x70 + k` and `0xa0 + k`, and `I` the 16 bytes `0xd0 + k`:

| hash | digest |
| --- | --- |
| `merkle_node(7, a, b)` | `9ceb96d5a3f74620a79f08044e6e8af2ac23b4f58ac64116557411e872b11bc5` |
| `nullifier(a, b, 2^47)` | `54bee9170b2f65eb4385b1457236bfe95b3248749fe686e4fcb32d4b35a68603` |
| `commitment(d_j = a, v = 5, asset = b, rcm = c, otag = d)` | `5f61424bc5aac4a4c01f8c470ec80105991ce8ff75f230b27d2b6caf2c4e0058` |
| `owner_tag(auth_root = a, nk_tag = b, I)` | `6930f6e92a0ec03d45a5ea88904df30d24335469518ef905d983504ecb0162ee` |
| `nk_tag(a)` | `79be8958d88a07f67552a95b7a0a45835220542b455788b2b0d9b25d572cbcb4` |
| `rcm(a)` | `1a6fddce1d655a7934942306ce03fa75d8f37aca2ae658f43941f18e5743f82d` |
| `lmots_chain(I, q = 0x1234, i = 132, j = 2, tmp = a)` | `fc04e7275450d1e210d32fa0bcf57332a05230c4a038ce69a832f29889dc98e1` |
| `lms_intr(I, r = 77, a, b)` | `818a00921960010a459acc64310a15c4b9702b2ba9d2465d2e7624ca38cc9546` |
