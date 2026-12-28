"""E2 experiment: fixed against adaptive, using the log timestamps."""
import sqlite3

from batching import plan
from store_logs import DB_FILE

times = [t for (t,) in sqlite3.connect(DB_FILE).execute(
    "SELECT timestamp FROM logs ORDER BY seq")]
adaptive = len(plan(times, "adaptive"))
same_cost = -(-len(times) // adaptive)  # fixed size giving as many batches

print("mode            batches  average wait (s)  longest wait (s)")
for name, mode, size in (("fixed 100", "fixed", 100),
                         (f"fixed {same_cost}", "fixed", same_cost),
                         ("fixed 100+limit", "limit", 100),
                         ("adaptive", "adaptive", 100)):
    batches = plan(times, mode, size)
    waits = [sent - times[seq - 1] for first, count, sent in batches
             for seq in range(first, first + count)]
    print(f"{name:15} {len(batches):7}  {sum(waits) / len(waits):16.1f}  {max(waits):16}")
