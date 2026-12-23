#!/usr/bin/env bash
# Build and install the TzEL wallet (`tzel-wallet`), the watch-only detection
# service (`tzel-detect`) and the prover (`reprove`).
#
# Usage: ./scripts/install_tzel_binaries.sh [--prefix PATH] [--build-only | --skip-build]
#   --prefix PATH   install into PATH/bin (default: $PREFIX, else /usr/local)
#   --build-only    build the release binaries, do not install them
#   --skip-build    install binaries built earlier (e.g. as root, after --build-only)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-/usr/local}"
BUILD=1
INSTALL=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --build-only) INSTALL=0; shift ;;
    --skip-build) BUILD=0; shift ;;
    --help|-h) sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done

BINS=(tzel-wallet tzel-detect reprove)

if [[ $BUILD -eq 1 ]]; then
  (cd "$ROOT_DIR" && cargo build --release \
    -p tzel-wallet-app --bin tzel-wallet --bin tzel-detect \
    -p tzel-prover-app --bin reprove)
fi

if [[ $INSTALL -eq 0 ]]; then
  printf 'built %s\n' "${BINS[@]/#/$ROOT_DIR/target/release/}"
  exit 0
fi

install -d "${PREFIX%/}/bin"
for bin in "${BINS[@]}"; do
  install -m 0755 "$ROOT_DIR/target/release/$bin" "${PREFIX%/}/bin/$bin"
  echo "installed ${PREFIX%/}/bin/$bin"
done
