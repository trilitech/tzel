"""Read and write `verify_batch` inputs (tools/batch-wasm-bench's format): `u32` member-list length, the member list,
then the batch message `"TZAB" ‖ 3 ‖ n u16 ‖ claim{1 or 3} ‖ proof_len u32 ‖ proof` (`tzel_core::batch_wire`)."""
import struct

WORD = 24
N_TABLES = 6


class Input:
    def __init__(self, path):
        b = open(path, "rb").read()
        (ml,) = struct.unpack_from("<I", b, 0)
        self.members = b[4 : 4 + ml]
        m = b[4 + ml :]
        assert m[:4] == b"TZAB" and m[4] == 3
        (self.n,) = struct.unpack_from("<H", m, 5)
        at = 7
        self.claims = []
        for _ in range(1 if self.n <= 16 else 3):
            nv = m[at]
            self.claims.append((nv, m[at + 1 : at + 1 + (nv + 1) * WORD]))
            at += 1 + (nv + 1) * WORD
        (pl,) = struct.unpack_from("<I", m, at)
        self.proof = bytearray(m[at + 4 : at + 4 + pl])
        assert at + 4 + pl == len(m)

    def header(self):
        """The announced sizes: log memory, the table rows, the rate (low limbs)."""
        return [struct.unpack_from("<Q", self.proof, WORD * i)[0] for i in range(2 + N_TABLES)]

    def bytes(self, proof=None, claims=None):
        proof = self.proof if proof is None else proof
        claims = self.claims if claims is None else claims
        m = b"TZAB" + bytes([3]) + struct.pack("<H", self.n)
        for nv, body in claims:
            m += bytes([nv]) + body
        m += struct.pack("<I", len(proof)) + bytes(proof)
        return struct.pack("<I", len(self.members)) + self.members + m


def set_header(proof, values):
    """Overwrite the announced sizes (low limbs; high limbs zeroed)."""
    for i, v in enumerate(values):
        proof[WORD * i : WORD * (i + 1)] = struct.pack("<QQQ", v, 0, 0)
