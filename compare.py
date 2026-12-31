"""Step 19: the base system alone against the base system plus E1, E2 and E3."""
import os
import random
import subprocess
import sys
import time
from pathlib import Path

from batching import plan

TRIALS = 50       # random attacks of each type
DELAY_TRIALS = 5  # attacks against the running monitor
EVERY = 10        # seconds between scheduled checks


def say(text=""):
    print(text, flush=True)
    report.write(text + "\n")


def run(*command):
    began = time.perf_counter()
    done = subprocess.run([sys.executable, *command], capture_output=True,
                          text=True, env=ENV)
    if done.returncode and command != ("attack.py", "restore"):  # restore exits with a message
        raise SystemExit(f"{command} failed:\n{done.stderr[-2000:]}")
    return time.perf_counter() - began, done.stdout


def batching_part():
    """E2. 'Base' means fixed batches of 100 (the paper gives no batch size)."""
    say("E2: batch size")
    say("system            batches        gas  average wait (s)  longest wait (s)")
    run("store_logs.py", "store")
    import sqlite3
    times = [t for (t,) in sqlite3.connect("logs.db").execute(
        "SELECT timestamp FROM logs ORDER BY seq")]
    layouts = {}
    for label, mode in (("base (fixed 100)", "fixed"), ("ours (adaptive)", "adaptive")):
        _, output = run("chain_batches.py", "upload", mode)
        gas = int(output.split("Total gas:")[1].split()[0])
        batches = plan(times, mode)
        waits = [sent - times[seq - 1] for first, count, sent in batches
                 for seq in range(first, first + count)]
        layouts[mode] = [(first, count) for first, count, _ in batches]
        say(f"{label:17} {len(batches):7} {gas:10}  {sum(waits) / len(waits):16.1f}"
            f"  {max(waits):16}")
    return layouts  # the adaptive upload is the one left on the chain


def location_part(base_layout):
    """E1. How many logs must a person examine after an attack?"""
    from crypto_basics import build_tree
    from detect import compare, load_reference
    from record import sha256_of

    reference = [content for _, content in load_reference()]
    size = len(reference)

    def roots(logs):
        hashes = [bytes.fromhex(sha256_of({"seq": n, "content": c}))
                  for n, c in enumerate(logs, 1)]
        return [build_tree(part)[-1][0] if part else None
                for part in (hashes[first - 1:first - 1 + count]
                             for first, count in base_layout)]

    original = roots(reference)
    numbered = list(map(list, enumerate(reference, 1)))
    say()
    say(f"E1: finding the changed log ({TRIALS} random attacks of each type)")
    say("The attacker renumbers the logs afterwards to hide gaps.")
    say("attack     base: detected  base: logs to examine  ours: exact answer")
    random.seed(7)
    for kind in ("EDITED", "DELETED", "INSERTED", "MOVED"):
        detected = examine = exact = 0
        for _ in range(TRIALS):
            logs = reference.copy()
            i, j = random.sample(range(size), 2)
            if kind == "EDITED":
                logs[i] = "changed"
                expected = (kind, i + 1, i + 1)
            elif kind == "DELETED":
                del logs[i]
                expected = (kind, i + 1, None)
            elif kind == "INSERTED":
                logs.insert(i, "new")
                expected = (kind, None, i + 1)
            else:
                logs.insert(j, logs.pop(i))
                expected = (kind, i + 1, j + 1)
            flagged = [count for (_, count), old, new in
                       zip(base_layout, original, roots(logs)) if old != new]
            extra = max(len(logs) - size, 0)  # rows the chain knows nothing about
            detected += bool(flagged or extra)
            examine += sum(flagged) + extra
            exact += compare(numbered, list(map(list, enumerate(logs, 1)))) == [expected]
        say(f"{kind:9} {detected:9}/{TRIALS} {examine / TRIALS:22.1f}"
            f" {exact:14}/{TRIALS}")


def monitor_part():
    """E3. Seconds from an attack to the alert."""
    Path("logs.db.bak").unlink(missing_ok=True)
    monitor = subprocess.Popen(
        [sys.executable, "-u", "monitor.py", "--every", str(EVERY)],
        stdout=subprocess.PIPE, text=True, env=ENV)

    def wait_for(word):
        for line in monitor.stdout:
            if word in line:
                return
        raise SystemExit("The monitor stopped")

    delays = []
    try:
        wait_for("OK")
        for _ in range(DELAY_TRIALS):
            time.sleep(random.uniform(0, EVERY))  # attack at any moment
            run("attack.py", "edit")
            began = time.perf_counter()
            wait_for("ALERT")
            delays.append(time.perf_counter() - began)
            run("attack.py", "restore")
            wait_for("OK")
    finally:
        monitor.terminate()
        Path("logs.db.bak").unlink(missing_ok=True)
    say()
    say(f"E3: check every {EVERY} s, {DELAY_TRIALS} attacks")
    say("seconds from attack to alert: " + ", ".join(f"{d:.1f}" for d in delays))
    say(f"average {sum(delays) / len(delays):.1f}, longest {max(delays):.1f}")
    say("base: no scheduled check, so nothing is reported until someone checks")


if __name__ == "__main__":
    size = int(sys.argv[1])
    part = Path(f"data/SSH_{size}.log")
    if not part.exists():
        raise SystemExit(f"Run 'python scale.py {size}' first.")
    ENV = dict(os.environ, LOG_FILE=str(part))
    Path("results").mkdir(exist_ok=True)
    with open(f"results/compare_{size}.txt", "w") as report:
        say(f"Step 19 on {size} logs")
        layouts = batching_part()
        snapshot_seconds, _ = run("detect.py", "snapshot")
        location_part(layouts["fixed"])
        say()
        say("Extra cost of E1")
        say(f"reference file: {Path('reference.json').stat().st_size} bytes")
        say(f"making it: {snapshot_seconds:.2f} s")
        monitor_part()
    print(f"Saved in results/compare_{size}.txt")
