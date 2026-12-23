#!/bin/sh
# run.sh ref|failopen <input>...: verify_batch's WASM instructions on each input, with the real guest
# (tools/batch-wasm-bench/guest) or the fail-open one (guest-failopen). Builds them first (see README.md for the dirs).
set -e
T=${ROOT_SEARCH_TARGET:-$(cd "$(dirname "$0")/../.." && pwd)/target/root-search}
case $1 in
  ref) G=$T/wasm-ref/wasm32-unknown-unknown/release/tzel_batch_wasm_bench.wasm ;;
  failopen) G=$T/wasm-failopen/wasm32-unknown-unknown/release/tzel_root_search_failopen.wasm ;;
  *) echo "ref|failopen"; exit 1 ;;
esac
shift
exec "$T/host/release/tzel-root-search-host" "$G" "$@"
