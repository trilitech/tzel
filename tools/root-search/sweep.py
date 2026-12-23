"""Sweep the announced sizes on the fail-open guest (see search.py): each size alone from its floor to 30, the others
at their floors or at the honest shape, and random shapes; prints each walked shape's cost and the best.

    python3 sweep.py <honest.members-batch> <work_dir> [random_samples]
"""
import os
import random
import sys

from rootfile import Input
from search import CEIL, FLOORS, run, shape_input


def main():
    src, work = sys.argv[1], sys.argv[2]
    samples = int(sys.argv[3]) if len(sys.argv) > 3 else 300
    os.makedirs(work, exist_ok=True)
    base = Input(src)
    rnd = random.Random(11)
    h = base.header()
    honest = [h[0]] + [max(f, (r - 1).bit_length()) for r, f in zip(h[1:7], FLOORS[1:])]
    cands = set()
    for anchor in (FLOORS, honest):
        for i in range(7):
            for v in range(FLOORS[i], CEIL[i] + 1):
                c = list(anchor)
                c[i] = v
                cands.add(tuple(c))
    for _ in range(samples):
        top = rnd.randint(16, 30)
        cands.add(tuple(rnd.randint(FLOORS[i], top) for i in range(7)))
    cands = sorted(cands)
    results = {}
    for k in range(0, len(cands), 40):
        chunk = cands[k : k + 40]
        paths = []
        for c in chunk:
            p = os.path.join(work, "shape-" + "-".join(map(str, c)))
            shape_input(base, list(c), p, rnd)
            paths.append(p)
        res = run(paths)
        for c, p in zip(chunk, paths):
            results[c] = res[p][:3]
            os.remove(p)
    walked = {c: v for c, v in results.items() if v[2]}
    fits = {c: v for c, v in walked.items() if v[1] == 0}
    print(f"{len(results)} shapes, {len(walked)} walked, {len(fits)} walked within 1 MiB")
    for c, v in sorted(walked.items(), key=lambda cv: -cv[1][0])[:25]:
        print("walked", list(c), "fuel", v[0], "deficit", v[1])
    refused = [v[0] for c, v in results.items() if not v[2]]
    print("refused: max fuel", max(refused, default=0))


if __name__ == "__main__":
    main()
