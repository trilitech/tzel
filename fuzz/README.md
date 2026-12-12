# Fuzz targets

Needs `cargo install cargo-fuzz` and a nightly toolchain.

```sh
./fuzz/seed_corpus.sh                      # seeds in fuzz/corpus/<target>/
cd fuzz
cargo +nightly fuzz run kernel_inbox corpus/kernel_inbox -- -max_len=300000
```

| Target | What it checks |
|---|---|
| `kernel_inbox` | The kernel's inbox parser (every message kind, batches, DAL pointers): no panic, and anything that decodes re-encodes to the same bytes. |
| `kernel_inbox_structured` | Builds inbox messages within the documented limits (every kind, batches, 1 to 256 DAL chunks): each must encode, decode and re-encode to the same bytes. Catches limits that refuse valid messages, which byte-level fuzzing cannot reach. Needs no seeds. |
| `kernel_aux` | Kernel results and verifier configs (first byte selects): same round trip. |
| `decode_wire` | Payment addresses, encrypted notes, published notes and note memos (first byte selects): decoded notes validate and every decode round-trips. |
| `encrypted_note_validate` | `EncryptedNote::validate` with field lengths at or near the required ones: only exact lengths pass. |
| `bootloader_output` | Proof output preimage parsing. |
| `felt_conversions` | Felt conversions. |

Valid inputs run from 60 bytes to 260 KB, so start from the seeds and raise
`-max_len` (libFuzzer's default of 4096 bytes would only exercise the
length checks). Fuzzing is not run in CI.
