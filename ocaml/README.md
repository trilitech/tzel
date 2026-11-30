# OCaml Implementation

This directory contains the independent OCaml implementation of the protocol.

- `protocol/` contains the pure protocol modules.
- `services/` contains the higher-level ledger/prover service modules.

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
