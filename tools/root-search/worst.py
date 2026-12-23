"""Write the worst shapes the search found as inputs, over an honest input's members and claims: a 1 MiB proof that
announces the shape (rate 2), its other bytes random (three fills each), for `run.sh ref` (what the real verifier
spends on it: it fails at the first value check) and `run.sh failopen` (the bound: a forgery passing every check).

    python3 worst.py <honest.members-batch> <out_dir>
"""
import os
import random
import sys

from rootfile import Input
from search import shape_input

SHAPES = {
    # log memory, then the log row counts of XOR, MUL, SET, DEREF, JUMP, KECCAK.
    "worst": [22, 21, 23, 19, 20, 17, 23],
    "keccak-23-rest-min": [1, 0, 0, 0, 0, 0, 23],
    "set-25": [22, 20, 25, 16, 21, 17, 22],
    "smallest": [1, 0, 0, 0, 0, 0, 9],
}


def main():
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    base = Input(src)
    tag = os.path.basename(src).split(".")[0]
    for name, shape in SHAPES.items():
        for fill in range(3):
            shape_input(base, shape, os.path.join(out, f"{tag}.shape-{name}.fill{fill}"), random.Random(100 + fill))


if __name__ == "__main__":
    main()
