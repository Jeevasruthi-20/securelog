"""Step 18: measure insert, search and verification time, storage and gas."""
import contextlib
import csv
import io
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from web3 import Web3

OUT = Path("results/measure.csv")


def run(*command):
    """Run one of our programs; return (seconds, its output)."""
    began = time.perf_counter()
    done = subprocess.run([sys.executable, *command], capture_output=True,
                          text=True, env=ENV)
    if done.returncode:
        raise SystemExit(f"{command} failed:\n{done.stderr[-2000:]}")
    return time.perf_counter() - began, done.stdout


def timed(work, repeats=5):
    """Median time of several runs, and the last result."""
    times = []
    for _ in range(repeats):
        began = time.perf_counter()
        with contextlib.redirect_stdout(io.StringIO()):
            result = work()
        times.append(time.perf_counter() - began)
    return statistics.median(times), result


def gas_used():
    """Add up the gas of every transaction sent to our three contracts."""
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
    saved = json.loads(Path("deployment.json").read_text())
    names = {saved["address"]: "batches", saved["access"]: "access",
             saved["roots"]: "roots"}
    total = dict.fromkeys(names.values(), 0)
    for number in range(w3.eth.block_number, 0, -1):
        for tx in w3.eth.get_block(number)["transactions"]:
            receipt = w3.eth.get_transaction_receipt(tx)
            name = names.get(receipt["to"])  # deployments have no "to"
            if name:
                total[name] += receipt["gasUsed"]
    return total


if __name__ == "__main__":
    size = int(sys.argv[1])
    part = Path(f"data/SSH_{size}.log")
    if not part.exists():
        raise SystemExit(f"Run 'python scale.py {size}' first.")
    ENV = dict(os.environ, LOG_FILE=str(part))
    row = {"logs": size}

    Path("logs.db").unlink(missing_ok=True)  # old free space would be counted
    print("Inserting...")
    for name, command in (("store_s", ["store_logs.py", "store"]),
                          ("upload_s", ["chain_batches.py", "upload"]),
                          ("access_s", ["access_demo.py"]),
                          ("mart_s", ["mart.py", "publish"]),
                          ("mbt_s", ["mbt.py", "publish"])):
        row[name], _ = run(*command)
    del row["access_s"]  # a demo, not part of inserting logs
    row["insert_total_s"] = sum(row[k] for k in
                                ("store_s", "upload_s", "mart_s", "mbt_s"))
    run("detect.py", "snapshot")

    # imported here because they need the files made above
    import chain_batches
    import detect
    import mart
    import mbt
    from keywords import words_of
    from store_logs import DB_FILE, check_row, load_key

    print("Searching...")
    saved = json.loads(Path("deployment.json").read_text())
    _, roots = mbt.roots_contract()
    mart_root = roots.functions.martRoot().call().hex()
    mbt_root = roots.functions.mbtRoot().call().hex()

    row["mart_build_s"], tree = timed(lambda: mart.build(
        json.loads(mart.INDEX_FILE.read_text())))
    row["mart_query_s"], _ = timed(
        lambda: mart.verify("invalid", mart.prove(tree, "invalid"), mart_root))
    row["mart_proof_bytes"] = len(json.dumps(mart.prove(tree, "invalid")))

    import sqlite3
    start = sqlite3.connect(DB_FILE).execute(
        "SELECT MIN(timestamp) FROM logs").fetchone()[0]
    end = start + 3600  # the first hour of the data
    row["mbt_build_s"], times = timed(mbt.server_tree, 3)
    row["mbt_query_s"], found = timed(
        lambda: mbt.verify(mbt.prove(times, start, end), start, end, mbt_root))
    row["mbt_results"] = len(found)
    row["mbt_proof_bytes"] = len(json.dumps(mbt.prove(times, start, end)))

    def text(seconds):
        return f"{datetime.fromtimestamp(seconds, timezone.utc):%Y-%m-%d %H:%M:%S}"

    _, output = run("search.py", "analyst", "invalid",
                    "--start", text(start), "--end", text(end))
    values = dict(line.split(": ", 1) for line in output.splitlines()
                  if line.startswith(("Matching logs", "Time taken")))
    row["search_results"] = int(values["Matching logs"])
    row["search_s"] = float(values["Time taken"].split()[0])

    # search.py reads the list of batches from the chain; time that part alone
    row["layout_s"], _ = timed(chain_batches.chain_layout, 1)

    def scan():  # no index: decrypt everything and look (for comparison)
        key = load_key()
        hits = 0
        for record_row in sqlite3.connect(DB_FILE).execute("SELECT * FROM logs"):
            r = check_row(key, record_row)
            hits += (start <= r.timestamp <= end
                     and "invalid" in words_of(r.message))
        return hits

    row["scan_s"], hits = timed(scan, 3)
    row["scan_results"] = hits

    print("Verifying...")
    row["chain_check_s"], _ = timed(chain_batches.check, 1)
    row["tamper_check_s"], findings = timed(lambda: detect.compare(
        detect.load_reference(), detect.current_logs(DB_FILE)), 3)
    if findings:
        raise SystemExit("Unexpected tampering found")

    print("Measuring storage and gas...")
    row["batches"] = len(chain_batches.chain_layout())
    row["raw_bytes"] = part.stat().st_size
    row["db_bytes"] = Path(DB_FILE).stat().st_size
    row["index_bytes"] = mart.INDEX_FILE.stat().st_size
    row["reference_bytes"] = detect.REFERENCE.stat().st_size
    # calculated: 4 storage slots of 32 bytes per batch, plus the 2 tree roots
    row["onchain_bytes"] = row["batches"] * 4 * 32 + 2 * 32
    gas = gas_used()
    row["gas_batches"] = gas["batches"]
    row["gas_roots"] = gas["roots"]

    row = {k: round(v, 5) if isinstance(v, float) else v for k, v in row.items()}
    OUT.parent.mkdir(exist_ok=True)
    old = []
    if OUT.exists():
        old = [r for r in csv.DictReader(OUT.open()) if int(r["logs"]) != size]
    rows = sorted(old + [row], key=lambda r: int(r["logs"]))
    with OUT.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(row))
        writer.writeheader()
        writer.writerows(rows)
    for name, value in row.items():
        print(f"{name:18} {value}")
    print("Python", platform.python_version(), "| saved in", OUT)
