# TzEL on leanVM's zkDSL

TzEL's three statements: Transfer, Unshield and Shield. They are written as one zkDSL guest, `guests/tzel.py`, and every hash in them is computed with leanVM's `KECCAK` instruction. The hash layer (each hash's bytes, tag and output form) is specified in [HASHES.md](HASHES.md); `tzel-hashes` (`../hashes`) is its one plain-Rust implementation, shared with `tzel-core`. Costs are in [BENCH.md](BENCH.md).

## What the guest proves

The host fills in two placeholders: `KIND` (1 Transfer, 2 Unshield, 3 Shield) and `N_INPUTS` (`n`, from 1 to 5; 0 for a Shield). That gives one program per kind and input count, 11 programs in all. `Statement::replacements` gives the values, `compile` builds the program. `Statement::check` in `src/{transfer,unshield,shield}.rs` is the native check of the same statement, and the tests hold the guest to it.

**Input notes** (Transfer and Unshield). Each of the `n` input notes satisfies all of the following:
- Its commitment `cm` is a leaf of the commitment tree under the public `root` (depth 48), at a position `pos < 2^48`.
- Its nullifier `H(nk_spend ‖ cm ‖ pos)` is the public one.
- Its owner's LMS key (`auth_root`, `I`) signs the sighash, with key index `q < 2^15` and the fixed verifier work (target sum 180).

The `n` nullifiers are pairwise distinct. The prover's private witness includes a primary non-tez asset, which **must not be tez's id (32 zero bytes)**. Every note (input, output, change, the public withdrawal) is of tez or of that primary asset, and its route bit (which balance it counts in) follows from its asset. So no note can count in both balances, or in the wrong one. A tez-only transaction still names some nonzero primary asset, which it never uses. Each balance is an exact integer equality over u64 values, with no wrap-around.

- **Transfer** (kind 1): `n` inputs to 4 outputs: the recipient's, two change notes, and the producer's fee note.
  - Output 3 is tez with a positive value.
  - Tez: inputs = outputs + fee. Primary asset: inputs = outputs.
- **Unshield** (kind 2): `n` inputs to a public withdrawal of `v_pub > 0` of `asset_pub` (tez or the primary asset) to `recipient`, plus two change slots and the producer's fee note (tez, positive).
  - A disabled change slot has every field zero (its memo hash too), and its public commitment is zero.
  - Tez: inputs = changes + fee note + fee (+ `v_pub` if tez). Primary asset: inputs = changes (+ `v_pub` if the primary asset).
- **Shield** (kind 3): a deposit of `v_note` of `asset_new`.
  - The deposit note's commitment has those public values.
  - The producer's note is tez with value `producer_fee > 0`.
  - `pubkey_hash = H(auth_domain ‖ auth_root ‖ I ‖ blind)` names the deposit note's own LMS key, and that key signs the sighash.
  - `v_note`, `fee` and `producer_fee` are each a u64: the guest range checks them byte by byte, as it does a Transfer's or an Unshield's values.
  - There is no balance inside the proof: the amounts are public, and the kernel debits them.

**Don't-care cells in the Shield.** Two witness cells of the Shield are hinted but never constrain anything, and the prover may set them as it likes:
- **The deposit note's route, `n[12]`.** The Shield does not call `note_asset`: it writes the public `asset_new` into the note's asset cells `n[10..12]` directly, and there is no balance to route the note into. The note's commitment (`output_cm`) reads only `d_j`, `v`, `rseed`, `auth_root`, `I`, `nk_tag` and the asset, never the route cell, so `n[12]` is not read at all, not even checked to be a bit.
- **The producer note's route, `pr`** (the fourth value `verify_output(0, 0)` returns). `note_asset` checks that it is a bit, but with a zero primary asset the note's asset is `(1 + b) · 0 = 0`, tez, whatever the bit. The Shield discards `pr`.

Neither cell reaches a hash, a balance, a range check or a public output. Two witnesses that differ only in them prove the same statement, with the same sighash, commitments and `pubkey_hash`, so they let a prover do nothing it could not do otherwise. They are left as they are on purpose: constraining them would change the Shield's program, its program hash and the proof shapes the leanVM fork pins.

## Public input

The proof's public input is two cells holding the statement's **sighash**. Each cell is 16 bytes little-endian: bytes 0 to 16 of the digest, then bytes 16 to 32. The sighash is one Keccak-256 hash of the statement's public outputs, in order, followed by a 16-byte trailer:

```
sighash = keccak256(fields ‖ le64(kind + 256·n) ‖ "tzelSIGH")
```

Each field is 32 bytes, except an amount, which is 16 bytes (u64 little-endian, then 8 zero bytes).

| kind | fields, in order |
| --- | --- |
| Transfer (1) | `auth_domain, root, nf_1..nf_n, fee (16 bytes), cm_1..cm_4, memo_ct_hash_1..memo_ct_hash_4` |
| Unshield (2) | `auth_domain, root, nf_1..nf_n, v_pub (16), asset_pub, fee (16), recipient, cm_change_1, memo_change_1, cm_change_2, memo_change_2, cm_fee, memo_fee` |
| Shield (3) | `auth_domain, pubkey_hash, v_note (16), fee (16), producer_fee (16), cm_note, cm_producer, memo_note, memo_producer, asset_new` |

The same digest is the message every LMS signature signs. `PublicOutputs::sighash` and `public_input` compute both. The guest hints the fields, hashes them, and publishes the digest. Each field it then computes (a nullifier, a commitment, `pubkey_hash`) must equal the hinted field. Each public amount it uses must also equal its hinted field.

## Binding the program, the kind and the input count (the kernel's verifier)

A proof is valid only for one program: `verify_execution(bytecode, public_input, proof)` seeds the transcript with the bytecode's Fiat-Shamir IV and checks the bytecode's evaluation. Unlike the RISC-V guest, nothing in the output names the program, so the kernel must bind it itself:

1. Keep a fixed table of the 11 programs, keyed by (kind, n): Transfer and Unshield for n = 1..5, and Shield.
   - Keep their bytecodes, or a digest the verifier checks them against. These are compiled from `guests/tzel.py` at a pinned commit.
   - Take kind and n from the operation's shape (the operation type and its number of nullifiers), never from the prover.
2. Rebuild the sighash from the operation's public fields, in the order above, with the trailer `kind + 256·n`.
3. Verify the proof against that program's bytecode, with the sighash as the public input.

The trailer binds kind and n a second time: a proof for one (kind, n) has a different sighash from any other. The program table is still what makes the statement the right one, so a proof produced by any other program must be refused.

## Tests and benchmarks

The workspace's `rust-toolchain.toml` pins Rust 1.99 (upstream leanVM needs 1.97 or later). Use a scratch `TMPDIR`.

```
cargo test --release -p tzel-circuit                      # hashes, transfer, unshield, shield
cargo run --release -p tzel-circuit --example bench       # KINDS, INPUTS, RATES, REPEAT, ZK=1
```

- `tests/hashes.rs` checks the reference against an independent Keccak-256 with each role's bytes written out, checks RFC 8554's digit rules, and pins the known answers of HASHES.md.
- Each statement's tests:
  - prove and verify random valid witnesses (every input count);
  - check that table heights do not depend on the witness;
  - check that each mutation of a valid witness is rejected both by `check()` and by the guest.
- `a_tez_note_is_never_counted_as_the_primary_asset` builds a witness that routes a tez note as the primary asset, with a primary asset of zero. It checks that the guest rejects it, and that the guest with the primary-asset check removed accepts it.

## Differences from the RISC-V/BLAKE2s guest's statement

This is what the tzel repository, its wallets and the Tezos X kernel have to follow. The old guest is `programs/tzel/guest` on the leanVM fork's `tzel` branch.

**Public output and verification**
- The old guest committed `[1, 3 + k, program_hash, k, outputs…]`: 32-byte felts, with amounts as `[v, 0, 0, 0]` felts and a constant `program_hash` per kind. The new public input is only the 32-byte sighash of the outputs. There is no bootloader header and no program hash; the kernel binds the program (above).
- The old guest was one program that read its `OpTag` and `n_inputs` from the advice tape, and checked `n_inputs` against the header. The new guest is one program per (kind, n), and kind and n are also in the sighash trailer.
- Kind numbering: the old `OpTag` was Shield 1, Transfer 2, Unshield 3. The new kind (the old sighash tags) is Transfer 1, Unshield 2, Shield 3.
- In the sighash, amounts are 16-byte fields (they were 32-byte felts).
- The sighash is one hash of the public outputs in their order. It was a pairwise fold from the kind tag.
  - Transfer and Unshield keep their old field order.
  - The Shield's old sighash had the order `auth_domain, pubkey_hash, v_note, fee, producer_fee, asset_new, asset_producer, cm_new, cm_producer, memo, producer_memo`. The new one follows the public outputs, and drops `asset_producer`, which the statement fixes to tez.

**Checks**
- Added: the primary non-tez asset must not be tez's id. The old guest allowed zero, and then counted every asset-0 note as tez. Wallets must now give a nonzero primary asset even for tez-only transfers and unshields. It is a witness only, never public.
- Dropped: `BadAuthPubSeed`, the requirement that the 32-byte `auth_pub_seed` have a zero high half. The LMS identifier `I` is now 16 bytes by type.
- Dropped: the header's `n_inputs` equality, since n is fixed by the program.
- Kept, in the same form:
  - producer note tez and positive;
  - `v_pub > 0`;
  - `asset_pub` tez or the primary asset;
  - disabled change slots all zero, committing to zero;
  - assets in {tez, primary};
  - `pos < 2^48` and `q < 2^15`;
  - target sum 180;
  - distinct nullifiers;
  - per-asset balances as exact integer equalities;
  - Shield's `pubkey_hash` and signature by the deposit note's own key.
- No longer hinted: the nullifiers and commitments. The old guest hinted them in its witness and checked them; the new one computes them and asserts them against the public fields. The statement is unchanged.

**Encodings** (details in HASHES.md)
- Every hash is Keccak-256 with a tag trailer; it was BLAKE2s with a personalized IV. Digests are full 256 bits (they were masked to 251), so commitments, nullifiers, roots and `pubkey_hash` change, and any code that assumes 251-bit felts must stop doing so.
- Commitment tree nodes now take their level (`H(left ‖ right ‖ level)`); they did not. The tree's empty leaf is 32 zero bytes. The tzel repo's empty-subtree hashes and its tree must follow both.
- Nullifier: `H(nk_spend ‖ cm ‖ pos)`, one hash (was `H(nk_spend, H(cm, pos))`).
- Commitment: `H(d_j ‖ asset ‖ rcm ‖ otag ‖ v)` (was `d_j, v, asset, rcm, otag`).
- `otag = H(auth_root ‖ nk_tag ‖ I)` (was `auth_root, auth_pub_seed, nk_tag`, with the 32-byte seed).
- `rcm = H(rseed)` (was `H(H(0x72636d), rseed)`).
- `pubkey_hash = H(auth_domain ‖ auth_root ‖ I ‖ blind)` (was a fold from tag 4).
- LMS and LM-OTS keep RFC 8554's structure and parameters (w = 2, p = 133, height 15). Each hash's layout changes: fields first, then `I`, then the integers in the trailer. Keys, signatures and signers must follow.
- Addresses and notes carry the 16-byte `I`, not a 32-byte `auth_pub_seed`.
