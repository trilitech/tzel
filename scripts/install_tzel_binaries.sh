#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-/usr/local}"
SKIP_BUILD=0
BUILD_ONLY=0
INSTALL_SP_CLIENT=1
PROVER_TOOLCHAIN="${PROVER_TOOLCHAIN:-}"

usage() {
  cat <<'USAGE'
Usage: ./scripts/install_tzel_binaries.sh [options]

Build and install the TzEL wallet (`tzel-wallet`), the watch-only detection
service (`tzel-detect`) and the leanVM prover (`reprove`).

Options:
  --prefix PATH             Install binaries into PATH/bin (default: /usr/local)
  --workspace-root PATH     Repo root to build from (default: current repo)
  --prover-toolchain NAME   Optional toolchain prefix for cargo builds
  --build-only              Build artifacts but do not install them
  --skip-build              Reuse existing build artifacts instead of rebuilding them
  --no-sp-client            Do not install the developer sp-client binary
  --help                    Show this help
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      PREFIX="$2"
      shift 2
      ;;
    --workspace-root)
      ROOT_DIR="$2"
      shift 2
      ;;
    --prover-toolchain)
      PROVER_TOOLCHAIN="$2"
      shift 2
      ;;
    --build-only)
      BUILD_ONLY=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --no-sp-client)
      INSTALL_SP_CLIENT=0
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

BINS=(tzel-wallet tzel-detect reprove)
if [[ $INSTALL_SP_CLIENT -eq 1 ]]; then
  BINS+=(sp-client)
fi

build_cargo() {
  local cmd=(cargo)
  if [[ -n "$PROVER_TOOLCHAIN" ]]; then
    cmd+=("$PROVER_TOOLCHAIN")
  fi
  cmd+=("$@")
  (cd "$ROOT_DIR" && "${cmd[@]}")
}

if [[ $SKIP_BUILD -eq 0 ]]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "missing required command: cargo" >&2
    exit 1
  fi
  build_cargo build --release -p tzel-wallet-app --bin tzel-wallet --bin tzel-detect
  if [[ $INSTALL_SP_CLIENT -eq 1 ]]; then
    build_cargo build --release -p tzel-wallet-app --bin sp-client
  fi
  build_cargo build --release -p tzel-prover-app --bin reprove
fi

if [[ $BUILD_ONLY -eq 1 ]]; then
  echo "built release artifacts in:"
  for bin in "${BINS[@]}"; do
    echo "  - $ROOT_DIR/target/release/$bin"
  done
  exit 0
fi

BIN_DIR="${PREFIX%/}/bin"
install -d "$BIN_DIR"
for bin in "${BINS[@]}"; do
  install -m 0755 "$ROOT_DIR/target/release/$bin" "$BIN_DIR/$bin"
done

echo "installed binaries into $BIN_DIR"
for bin in "${BINS[@]}"; do
  echo "  - $bin"
done
