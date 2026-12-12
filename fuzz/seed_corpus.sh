#!/bin/sh
# Writes seed inputs for the fuzz targets into fuzz/corpus/<target>/.
# Valid encodings run from 60 bytes to 260 KB, far longer than a fuzzer
# builds from nothing, so start from these and pass -max_len (see README).
set -eu
cd "$(dirname "$0")/.."
TZEL_FUZZ_SEED_DIR="$PWD/fuzz/corpus" \
  cargo test -q -p tzel-core --lib write_fuzz_seeds -- --ignored >/dev/null
# decode_wire: the first byte selects the decoder (see the target).
mkdir -p fuzz/corpus/encrypted_note_validate fuzz/corpus/bootloader_output fuzz/corpus/felt_conversions
python3 - <<'PY'
import json, os
vectors = json.load(open("specs/test_vectors/canonical_wire_v1.json"))
out = "fuzz/corpus/decode_wire"
os.makedirs(out, exist_ok=True)
for selector, key in enumerate(["payment_address", "encrypted_note", "published_note", "note_memo"]):
    with open(os.path.join(out, key), "wb") as f:
        f.write(bytes([selector]) + bytes.fromhex(vectors[key]["canonical_hex"]))
PY
echo "seeds written to fuzz/corpus"
