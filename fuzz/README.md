# Fuzz targets

Needs `cargo install cargo-fuzz` and a nightly toolchain.

```sh
./fuzz/seed_corpus.sh                      # seeds in fuzz/corpus/<target>/
cd fuzz
cargo +nightly fuzz run decode_wire corpus/decode_wire -- -max_len=300000
```

| Target | What it checks |
|---|---|
| `decode_wire` | Payment addresses, encrypted notes, published notes and note memos (first byte selects): decoded notes validate and every decode round-trips. |
| `encrypted_note_validate` | `EncryptedNote::validate` with field lengths at or near the required ones: only exact lengths pass. |
| `bootloader_output` | Proof output preimage parsing. |
| `felt_conversions` | Felt conversions. |

Valid inputs run from 60 bytes to tens of KB, so start from the seeds and raise
`-max_len` (libFuzzer's default of 4096 bytes would only exercise the
length checks). Fuzzing is not run in CI.
