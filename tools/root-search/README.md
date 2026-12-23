# Root search: the worst-case cost of verifying a batch root

What the Tezos X kernel can be made to spend verifying one aggregate root (`tzel_verifier::batch`,
`verify_aggregate_batch` after `decode_batch_root`), now that anyone can submit one. Costs are WASM instructions of
`verify_batch` (tools/batch-wasm-bench's guest and input format: `u32` member-list length, the member list, the
batch message), one fresh instance per input, as tools/batch-wasm-bench measures them.

Two guests:

- `ref`: tools/batch-wasm-bench/guest, the verifier as the kernel runs it (leanVM 8b31aa7).
- `failopen`: `guest-failopen`, the same on `verifier-failopen`, a copy of leanVM 8b31aa7's `verifier` crate in which
  every check on a proof's *values* (Merkle roots, grinding, GKR, sumcheck terminals, Keccak, WHIR, the bytecode
  value, leftover bytes) is counted and let through, and reading past the proof's end gives zeros (counted as the
  `deficit`). Shape checks (sizes, the rate, the stack's bounds, the WHIR ladder) stay fatal. A walk there costs what
  a proof of that shape that passes every check costs (a valid one, or a forgery that fails only at the end): an
  upper bound for any input of that shape. Instruction counts are data-independent (constant-time field arithmetic
  and Keccak), up to the Merkle openings' shared nodes. The fail-open guest runs about 0.49% fewer instructions than
  `ref` on the same honest root (code layout); scale its numbers by 1.0049 to compare.

Never use `verifier-failopen` as a verifier.

## Files

- `rootfile.py`: read and write `verify_batch` inputs; the proof's announced sizes.
- `gen.py`: the crafted inputs from an honest one (padding, truncation, byte flips, claims at their bounds, rates,
  high limbs, out-of-range sizes).
- `search.py`, `sweep.py`: search the announced sizes (log memory, six tables' rows; the rate is pinned at 2) for the
  costliest fail-open walk that fits in a 1 MiB proof.
- `worst.py`: the worst shapes found, as inputs.
- `run.sh ref|failopen <input>...`: the measurement (`host`).
- `inputs/`: honest roots (n = 1, 16) and the worst-shape inputs; `results/`: the measurements.
- `../../aggregator/examples/root_search_inputs.rs`: honest roots of heavy compositions (5-input transfers and
  unshields, every program).

## Build

    T=$(git rev-parse --show-toplevel)/target/root-search   # or ROOT_SEARCH_TARGET
    (cd ../batch-wasm-bench/guest && CARGO_TARGET_DIR=$T/wasm-ref cargo +1.99.0 build --release --target wasm32-unknown-unknown)
    (cd guest-failopen && CARGO_TARGET_DIR=$T/wasm-failopen cargo +1.99.0 build --release --target wasm32-unknown-unknown)
    (cd host && CARGO_TARGET_DIR=$T/host cargo +1.97.1 build --release)
    SIZES=1,16 OUT=target-inputs/honest cargo +1.97.1 run --release -p tzel-aggregator --example batch_bench

## Findings (2026-12-22, leanVM 8b31aa7, TzEL 3d05447)

Instructions of `verify_batch` (`ref` unless noted; fail-open figures scaled by 1.0049), ticks at 7.2 per instruction.

| input | n | accepted | instructions | ticks | vs honest |
|---|---|---|---|---|---|
| honest (largest of 5 compositions) | 1 | yes | 1.7396e9 | 1.2525e10 | 1 |
| honest (largest of 5 compositions) | 16 | yes | 1.7883e9 | 1.2876e10 | 1 |
| rate != 2, high limb, 1-byte proof, leading junk | any | no | 4.1e5 (n=1) / 1.25e6 (n=16) | ~1e7 | 0.001 |
| sizes out of range (stack > 2^30, memory or tables at 2^30) | any | no | 5.89e8 | 4.24e9 | 0.33 |
| claims tampered (value, 1 or 32 vars, all ones) | 1, 16 | no | 5.89e8 | 4.24e9 | 0.33 |
| byte flips, truncations, trailing junk | 1, 16 | no | 5.9e8 to 9.96e8 | up to 7.2e9 | <= 0.56 |
| junk between the cursors to 1 MiB, proof duplicated | 1, 16 | no | 1.2215e9 / 1.2703e9 | 9.15e9 | 0.71 |
| fail-open, honest shape (a valid root with a false claim value costs the same) | 1, 16 | — | = honest | | 1 |
| fail-open, worst announced shape [22,21,23,19,20,17,23] | 1, 16 | — | 1.8348e9 | 1.3211e10 | 1.055 / 1.026 |
| fail-open, worst shape with every log size <= the honest n=16's + 1 | 16 | — | 1.8056e9 | 1.3000e10 | 1.010 |

Every shape the search walked fits in 1 MiB (the worst reads about 313 KB). Honest root proofs are at most 215,720 B
(n = 1) and 251,848 B (n = 16).
