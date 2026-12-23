"""Write the root search's crafted inputs from honest ones (tools/batch-wasm-bench's `verify_batch` format).

    python3 gen.py <honest.members-batch> <front_bytes> <out_dir>

`front_bytes` is where the honest proof's two cursors meet (the fail-open guest's `front`, `run.sh failopen`): what
the front cursor reads (the announced sizes, the scalars, the roots) ends there, and the Merkle openings, read from the
end, start there. Every input keeps the honest member list.
"""
import os
import random
import struct
import sys

from rootfile import WORD, Input, set_header

MAX_ROOT_PROOF_BYTES = 1 << 20


def main():
    src, front, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    os.makedirs(out, exist_ok=True)
    base = Input(src)
    tag = os.path.basename(src).split(".")[0]
    rnd = random.Random(1)
    p = base.proof
    assert front < len(p)

    def put(name, proof=None, claims=None):
        open(os.path.join(out, f"{tag}.{name}"), "wb").write(base.bytes(proof, claims))

    def junk(k):
        return bytes(rnd.getrandbits(8) for _ in range(k))

    put("honest")
    # 1. Padding to the largest proof the decoder takes.
    room = MAX_ROOT_PROOF_BYTES - len(p)
    put("pad-middle-1MiB", p[:front] + junk(room) + p[front:])  # between the cursors: all read, then ProofNotConsumed
    put("pad-middle-zeros-1MiB", p[:front] + bytes(room) + p[front:])
    put("pad-trailing-1MiB", p + junk(room))  # where the back cursor starts
    put("pad-leading-1MiB", junk(room) + p)
    put("dup-proof", p + p[: min(len(p), room)])
    # Truncations.
    put("truncated-half", p[: len(p) // 2])
    put("truncated-1", p[:-1])
    put("one-byte", b"\x00")
    # Single-byte tampers, late first: the last front scalar (the WHIR tail sumcheck's last message), the first
    # back token read last (the final level's opening), the very first back token (level 0's first row), the header.
    for name, at in [
        ("flip-last-front-scalar", front - WORD),
        ("flip-last-back-token", front),
        ("flip-first-back-token", len(p) - 1),
        ("flip-middle-front", front // 2),
        ("flip-first-root", (2 + 6) * WORD),
    ]:
        q = bytearray(p)
        q[at] ^= 1
        put(name, q)
    # 2. Claims at their bounds (the statement changes, so the proof's transcript does).
    nv, body = base.claims[0]
    w = [body[i * WORD : (i + 1) * WORD] for i in range(nv + 1)]
    put("claim-value-flipped", claims=[(nv, b"".join(w[:-1]) + bytes([w[-1][0] ^ 1]) + w[-1][1:])] + base.claims[1:])
    put("claim-32-vars", claims=[(32, b"".join(w[:-1]) + b"\xff" * WORD * (32 - nv) + w[-1])] + base.claims[1:])
    put("claim-1-var", claims=[(1, w[0] + w[-1])] + base.claims[1:])
    put("claim-all-ones-32", claims=[(32, b"\xff" * WORD * 33)] + base.claims[1:])
    # 3. Announced sizes: the rate (refused before the guests load), the high limbs, the largest accepted sizes.
    h = base.header()
    for rate in [1, 3, 4, 0, 5, 1 << 40]:
        q = bytearray(p)
        set_header(q, h[:7] + [rate])
        put(f"rate-{rate}", q)
    q = bytearray(p)
    q[WORD + 8] = 1  # a table's row count with a high limb
    put("high-limb", q)
    for name, hdr in [
        ("max-memory-30", [30] + h[1:]),
        ("max-tables-2^30", [h[0]] + [1 << 30] * 6 + [2]),
        ("all-max", [30] + [1 << 30] * 6 + [2]),
    ]:
        q = bytearray(p)
        set_header(q, hdr)
        put(name, q)


if __name__ == "__main__":
    main()
