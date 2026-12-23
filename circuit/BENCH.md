# Costs

All on one 16-core machine, which another agent's jobs kept loaded through every run: the load average was 13 to 34. A wait of 30 minutes for it to fall below 4 never ended. Cycle counts, table heights and proof sizes are exact. **Prove times are noisy and pessimistic**, and verify times (6 to 40 ms) are noisy too. The stable prover's times varied about 3× between runs; the experimental prover's (`PROVER=experimental`) varied less.

To reproduce: `cargo run --release -p tzel-circuit --example bench` (environment variables `KINDS`, `INPUTS`, `RATES`, `REPEAT`, `PROVER`; the median of `REPEAT` runs is kept).

## Zero-knowledge proofs at the protocol's rate

TzEL user proofs are zk-mode proofs at rate 1/16 (`LOG_INV_RATE`), the only rate leanVM's aggregation leaf admits;
the verifier refuses any other. `ZK=1 RATES=1,4 REPEAT=5`, the median of 5 runs, stable prover, on the 16-core box
with a load average of 5.5 to 9 from other jobs (so the prove times are pessimistic). Proof sizes are raw (before
zstd, which barely shrinks them).

| statement | proof 1/2 | proof 1/16 | prove 1/2 | prove 1/16 | verify 1/2 | verify 1/16 |
| --- | --- | --- | --- | --- | --- | --- |
| Transfer, 1 input | 269.0 KiB | 140.8 KiB | 1.97 s | 2.09 s | 24 ms | 18 ms |
| Transfer, 2 inputs | 274.2 KiB | 144.9 KiB | 2.71 s | 3.21 s | 24 ms | 19 ms |
| Transfer, 3 inputs | 295.6 KiB | 160.0 KiB | 4.56 s | 5.53 s | 25 ms | 23 ms |
| Transfer, 4 inputs | 296.2 KiB | 161.6 KiB | 5.01 s | 5.76 s | 25 ms | 30 ms |
| Transfer, 5 inputs | 297.1 KiB | 161.6 KiB | 5.32 s | 5.54 s | 26 ms | 20 ms |
| Unshield, 1 input | 270.3 KiB | 140.1 KiB | 1.94 s | 2.26 s | 24 ms | 21 ms |
| Unshield, 2 inputs | 276.0 KiB | 144.2 KiB | 2.70 s | 3.06 s | 25 ms | 18 ms |
| Unshield, 3 inputs | 293.9 KiB | 160.3 KiB | 5.03 s | 5.74 s | 29 ms | 19 ms |
| Unshield, 4 inputs | 298.2 KiB | 162.0 KiB | 4.41 s | 5.14 s | 25 ms | 19 ms |
| Unshield, 5 inputs | 293.5 KiB | 161.8 KiB | 4.44 s | 5.18 s | 25 ms | 18 ms |
| Shield | 268.5 KiB | 139.5 KiB | 1.97 s | 2.16 s | 25 ms | 19 ms |

At 1/16 proofs are 45 to 48% smaller and took 4 to 21% longer to prove (under that load).

The Shield's u64 range check on its three public amounts (`u64_bytes`, after these runs) costs 166 cycles: XOR 666 → 687,
MUL 822 → 894, SET 2341 → 2342, DEREF 808 → 880 (JUMP and KECCAK unchanged), memory 6839 → 7026 cells (still `2^13`),
and its zk proof at 1/16 grew from 140.6 to 140.9 KiB. Its prove time did not move beyond the noise (2.42 s before,
2.33 s after, the median of 7 at a load average of 16).

The rest of this file measures plain proofs.

## Statements (`guests/tzel.py`)

Rate 1/2, the median of 5 runs, with the primary-asset check (b2390e2f62). The last run had a load average of 25 to 34. The "earlier" column is a run of the Transfer guest before that check (2 cycles fewer) at a lower but unmeasured load.

| statement | cycles | KECCAK | committed | bytecode | proof 1/2 | proof 1/4 | prove stable | prove stable, earlier | prove experimental |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Transfer, 1 input | 5866 | 302 | 2^17.46 | 16384 | 175 KiB | 126 KiB | 0.48 s | 0.13 s | 0.11 s |
| Transfer, 2 inputs | 9410 | 586 | 2^18.27 | 16384 | 175 KiB | 127 KiB | 0.62 s | 0.14 s | 0.24 s |
| Transfer, 3 inputs | 12960 | 869 | 2^18.68 | 16384 | 198 KiB | 138 KiB | 0.74 s | 0.19 s | 0.31 s |
| Transfer, 4 inputs | 16520 | 1152 | 2^19.16 | 16384 | 191 KiB | 141 KiB | 1.01 s | 0.24 s | 0.37 s |
| Transfer, 5 inputs | 20084 | 1435 | 2^19.23 | 16384 | 194 KiB | 143 KiB | 1.02 s | 0.21 s | 0.25 s |
| Unshield, 1 input | 5896 | 298 | 2^17.46 | 16384 | 174 KiB | 126 KiB | 0.36 s | | 0.15 s |
| Unshield, 2 inputs | 9441 | 582 | 2^18.27 | 16384 | 176 KiB | 126 KiB | 0.38 s | | 0.17 s |
| Unshield, 3 inputs | 12994 | 865 | 2^18.68 | 16384 | 199 KiB | 138 KiB | 0.52 s | | 0.19 s |
| Unshield, 4 inputs | 16550 | 1148 | 2^19.16 | 16384 | 192 KiB | 141 KiB | 1.14 s | | 0.33 s |
| Unshield, 5 inputs | 20114 | 1431 | 2^19.23 | 16384 | 196 KiB | 142 KiB | 1.07 s | | 0.40 s |
| Shield | 5177 | 241 | 2^17.49 | 32768 | 177 KiB | 126 KiB | 0.60 s | | 0.18 s |

Transfer, 2 inputs, by table: XOR 1530, MUL 2368, SET 2571, DEREF 1696, JUMP 653, KECCAK 586; memory 13061 cells. Proof size by rate (Transfer, 2 inputs): 1/2 176 KiB, 1/4 126 KiB, 1/8 107 KiB, 1/16 97 KiB.

An input costs about 3550 cycles and 283 KECCAK: 213 for its LM-OTS, 48 for its commitment path, 16 for its LMS leaf and path, and 6 for its note (`nk_tag`, `rcm`, `otag`, a two-block commitment) and nullifier.

## Phase 1: hash options (prototypes since removed)

The prototypes' zkDSL guests were a depth-48 commitment path, one LM-OTS verification and a scale loop. They were in commit d7fe0327cc and are no longer in the branch. Rate 1/2.

| prototype | cycles | KECCAK | other tables | bytecode | proof | prove stable | prove experimental |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Merkle path, depth 48, 1-bit windows | 806 | 48 | SET 392, DEREF 146 | 2048 | 148 KiB | 0.11 s | 0.05 s |
| Merkle path, 2-bit windows | 610 | 48 | SET 345, DEREF 74 | 2048 | 188 KiB | 0.16 s | 0.06 s |
| Merkle path, 4-bit windows (kept) | 600 | 48 | SET 417, MUL 61 | 8192 | 146 KiB | 0.08–0.12 s | 0.05 s |
| Merkle path, 6-bit windows | 883 | 48 | SET 728 | 32768 | 170 KiB | 0.12 s | 0.06 s |
| LM-OTS, w = 2, p = 133 | 2885 | 213 (1 mesg + 180 chain + 32 pblc) | XOR 585, MUL 414, SET 1049, DEREF 401, JUMP 223 | 8192 | 194 KiB | 0.12 s | 0.06 s |

Scale (stable / experimental prover):

| loop | cycles | committed | prove stable | prove experimental |
| --- | --- | --- | --- | --- |
| 2^16 MUL iterations | 1.18 M | 2^24.7 | 1.8–2.9 s | 1.37–1.46 s |
| 2^16 KECCAK iterations | 1.70 M | 2^25.3 | 6.0–7.0 s | 3.0–3.2 s |

So a KECCAK costs roughly 60–80 µs of stable proving, and a plain cycle 1.4–2.5 µs. The floor of a small proof is about 0.08–0.2 s.

Hash options compared, for a transfer of about 300 to 1435 compressions:

| hash | per compression | transfer | status |
| --- | --- | --- | --- |
| Keccak-256, `KECCAK` instruction | 1 KECCAK row plus about 3 cycles | 5.9 K to 20 K cycles | measured above |
| BLAKE2s in zkDSL, bit-sliced (estimate) | about 85 K cycles (about 1050 a G function: XOR 1 cycle a bit, add about 5 a bit) | about 60 M cycles, committed about 2^30, near `MAX_STACKED_LOG` | not implemented |
| BLAKE2s instruction (estimate) | like KECCAK | like Keccak | a new ISA opcode, its GKR in both provers, the Rust, Lean and recursive verifiers, a protocol version: dropped |

LM-OTS width (estimate): w = 2 needs about 213 KECCAK a signature, w = 4 (67 chains, about 500 steps) about 520, and w = 1 (265 chains) about 195, but twice the per-chain overhead. w = 2, RFC 8554's parameter set, is kept.
