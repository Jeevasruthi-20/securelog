"""Compare MBT results with a simple scan on random ranges. No blockchain."""
import random

from mbt import build, prove, summary, verify

random.seed(1)
entries = [[random.randint(0, 2000), seq, f"h{seq}"] for seq in range(1, 3001)]
tree = build(entries)
root = summary(tree)[3]
for _ in range(100):
    start, end = sorted(random.sample(range(-50, 2100), 2))
    found = verify(prove(tree, start, end), start, end, root)
    assert sorted(found) == sorted(e for e in entries if start <= e[0] <= end)
print("MBT OK: 100 random ranges match a full scan")
