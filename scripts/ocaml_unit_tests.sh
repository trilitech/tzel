#!/usr/bin/env bash
# Run every OCaml test:
#   - `dune test` runs the `test` stanzas in ocaml/test/dune: test_main
#     (unit tests) and test_interop (applies the Rust-generated interop
#     scenario on the OCaml ledger; it builds and runs the Rust
#     `gen-interop-scenario` binary with `cargo run`, so cargo must be on
#     PATH).
#   - test_vectors checks the OCaml outputs against the checked-in shared
#     vectors in specs/ocaml_vectors/protocol_v1.json. It is an executable
#     (it reads the vectors relative to ocaml/), so it is run explicitly.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root/ocaml"

if command -v dune >/dev/null 2>&1; then
  dune=(dune)
else
  dune=(opam exec -- dune)
fi

"${dune[@]}" test --force
"${dune[@]}" exec -- ./test/test_vectors.exe
