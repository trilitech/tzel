# OCaml Implementation

This directory contains the independent OCaml implementation of the protocol.

- `protocol/` contains the pure protocol modules.
- `services/` contains the reference ledger state machine.

- Canonical protocol spec: `../specs/spec.md`
- Shared cross-implementation vectors: `../specs/ocaml_vectors/`
- Canonical wire vectors: `../specs/test_vectors/`

Typical commands:

```bash
cd ocaml
opam exec -- dune runtest
```

Notes:

- The KEM (FrodoKEM-976-SHAKE, `protocol/frodokem.ml`) and its SHAKE dependency (`protocol/keccak.ml`) are implemented in pure OCaml, independently of the Rust side's RustCrypto `frodo-kem`, so the cross-implementation vectors genuinely compare two implementations. Both are checked against the official FrodoKEM KAT vectors. Operations take on the order of 100 ms each, which is fine for a reference implementation.
- The statement hashes (commitments, nullifiers, owner and nullifier tags, `rcm`, the level-tagged commitment tree, the sighashes, the deposit `pubkey_hash`, and the LMS / LM-OTS hashes) are TzEL's Keccak-256 layer with a tag trailer (`../circuit/HASHES.md`, mirrored from `../hashes/src/lib.rs` in `protocol/hash.ml` and `protocol/lms.ml`). They use digestif's native Keccak-256 for speed, because an LMS auth tree takes millions of hashes; the unit tests check it against the pure-OCaml `Keccak.keccak256`. Key derivation, memo hashes and account ids stay BLAKE2s.
