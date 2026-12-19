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
#     The address and wire-encoding vectors pin real depth-15 LMS auth
#     roots, so it opts out of CI's TZEL_TRAP_FULL_XMSS_REBUILDS trap.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root/ocaml"

if command -v dune >/dev/null 2>&1; then
  dune=(dune)
else
  dune=(opam exec -- dune)
fi

"${dune[@]}" test --force
TZEL_ALLOW_FULL_XMSS_REBUILD=1 "${dune[@]}" exec -- ./test/test_vectors.exe
