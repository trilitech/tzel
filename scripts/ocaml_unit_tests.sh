#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root/ocaml"

if command -v dune >/dev/null 2>&1; then
  exec dune exec -- ./test/test_main.exe
fi

exec opam exec -- dune exec -- ./test/test_main.exe
