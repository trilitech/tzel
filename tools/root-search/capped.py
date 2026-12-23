"""The fail-open cost under an early header check that caps each announced log size (default: the honest n = 16
root's plus one): the cap itself, each size one below it, and random shapes under it.

    python3 capped.py <honest.members-batch> <work_dir> [cap, e.g. 23,21,22,19,21,18,17]
"""
import os
import random
import sys

from rootfile import Input
from search import run, shape_input


def main():
    base = Input(sys.argv[1])
    work = sys.argv[2]
    cap = [int(v) for v in (sys.argv[3] if len(sys.argv) > 3 else "23,21,22,19,21,18,17").split(",")]
    os.makedirs(work, exist_ok=True)
    rnd = random.Random(5)
    cands = [cap]
    for i in range(7):
        c = list(cap)
        c[i] -= 1
        cands.append(c)
    floors = [1, 0, 0, 0, 0, 0, 9]
    cands += [[rnd.randint(max(floors[i], cap[i] - 4), cap[i]) for i in range(7)] for _ in range(30)]
    paths = []
    for c in cands:
        p = os.path.join(work, "shape-" + "-".join(map(str, c)))
        shape_input(base, c, p, rnd)
        paths.append(p)
    res = run(paths)
    for fuel, c, deficit in sorted(((res[p][0], c, res[p][1]) for c, p in zip(cands, paths)), reverse=True)[:8]:
        print("capped", c, "fuel", fuel, "deficit", deficit)
    for p in paths:
        os.remove(p)


if __name__ == "__main__":
    main()
