"""Prints the 10-minute means of every series in metrics.txt. Usage: bins.py <out dir>"""
import collections
import json
import sys

d = sys.argv[1]
t0 = json.load(open(f"{d}/k6-summary.json"))["started_at"] // 1000
sums = collections.defaultdict(lambda: collections.defaultdict(lambda: [0.0, 0]))
for line in open(f"{d}/metrics.txt"):
    ts, _, rest = line.partition(" ")
    name, _, value = rest.strip().rpartition(" ")
    try:
        cell = sums[name][int((int(ts) - t0) // 600)]
        cell[0] += float(value)
    except ValueError:
        continue
    cell[1] += 1
for name in sorted(sums):
    if sum(c[0] for c in sums[name].values()) == 0:
        continue
    scale = 2**20 if "_bytes" in name and "total" not in name else 1
    print(name, *(f"{c[0] / c[1] / scale:.4g}" for _, c in sorted(sums[name].items())))
