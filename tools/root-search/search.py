"""Search the announced sizes (log memory, the six tables' row counts; the rate is pinned at 2 by TzEL's early check)
for the most expensive root walk, on the fail-open guest (`run.sh failopen`): a proof of the announced shape, random
bytes to 1 MiB (the decoder's bound), whose failed value checks are let through, costs what a forgery that passes
every check up to the last would cost. A shape counts if its walk is not refused (stack at most 2^30, the ladder) and
fits in 1 MiB (no bytes read past the proof's end).

    python3 search.py <honest.members-batch> <work_dir> [rounds] [start shape, e.g. 22,20,21,18,20,17,23]

Hill climbing from the honest shape (or the one given) over single and paired moves of the log sizes; prints the best shapes.
"""
import os
import random
import subprocess
import sys

from rootfile import Input, set_header

HERE = os.path.dirname(os.path.abspath(__file__))
MAX = 1 << 20
FLOORS = [1, 0, 0, 0, 0, 0, 9]
CEIL = [30] * 7
# ROOT_SEARCH_CEIL=a,b,...: the largest log sizes tried (an early header check's bound), default 30 each.
if os.environ.get("ROOT_SEARCH_CEIL"):
    CEIL = [int(v) for v in os.environ["ROOT_SEARCH_CEIL"].split(",")]


def shape_input(base, logs, path, rnd):
    proof = bytearray(rnd.getrandbits(8 * MAX).to_bytes(MAX, "little"))
    set_header(proof, [logs[0]] + [1 << h for h in logs[1:]] + [2])
    open(path, "wb").write(base.bytes(proof))


def run(paths):
    out = subprocess.run([os.path.join(HERE, "run.sh"), "failopen", *paths], capture_output=True, text=True, check=True)
    res = {}
    for line in out.stdout.splitlines():
        f = line.split("\t")
        counters = dict(kv.split("=") for kv in f[6].split("failopen: ")[1].split())
        res[f[0]] = (int(f[3]), int(counters["deficit"]), int(counters["front"]) > 0, line)
    return res


def main():
    src, work = sys.argv[1], sys.argv[2]
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    os.makedirs(work, exist_ok=True)
    base = Input(src)
    rnd = random.Random(7)
    h = base.header()
    start = [h[0]] + [max(f, (r - 1).bit_length()) for r, f in zip(h[1:7], FLOORS[1:])]
    if len(sys.argv) > 4:
        start = [int(v) for v in sys.argv[4].split(",")]
    seen = {}

    def evaluate(cands):
        cands = [c for c in cands if tuple(c) not in seen]
        paths = []
        for c in cands:
            p = os.path.join(work, "shape-" + "-".join(map(str, c)))
            shape_input(base, c, p, rnd)
            paths.append(p)
        if not paths:
            return
        res = run(paths)
        for c, p in zip(cands, paths):
            fuel, deficit, walked, line = res[p]
            seen[tuple(c)] = (fuel, deficit, walked)
            os.remove(p)

    def score(c):
        fuel, deficit, walked = seen[tuple(c)]
        return fuel if walked and deficit == 0 else -1

    evaluate([start])
    best = start
    print("start", best, seen[tuple(best)], flush=True)
    for r in range(rounds):
        moves = []
        for i in range(7):
            for d in (1, 2, 4, -1):
                c = list(best)
                c[i] += d
                moves.append(c)
            for j in range(7):
                if i != j:
                    c = list(best)
                    c[i] += 1
                    c[j] -= 1
                    moves.append(c)
                    c = list(best)
                    c[i] += 2
                    c[j] -= 1
                    moves.append(c)
        moves = [c for c in moves if all(FLOORS[k] <= c[k] <= CEIL[k] for k in range(7))]
        evaluate(moves)
        cand = max(moves + [best], key=score)
        print(f"round {r}: best {cand} fuel {seen[tuple(cand)]}", flush=True)
        if cand == best:
            break
        best = cand
    ranked = sorted(((score(c), c, seen[c]) for c in seen), reverse=True)[:15]
    for s, c, v in ranked:
        print("top", list(c), v)
    refused = [(c, v) for c, v in seen.items() if not v[2]]
    print("refused shapes", len(refused), "max refused fuel", max((v[0] for c, v in refused), default=0))
    over = [(c, v) for c, v in seen.items() if v[2] and v[1] > 0]
    print("walked but over 1 MiB", len(over), "max fuel", max((v[0] for c, v in over), default=0))


if __name__ == "__main__":
    main()
