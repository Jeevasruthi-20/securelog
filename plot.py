"""Step 18: draw the graphs from results/measure.csv."""
import csv

import matplotlib
matplotlib.use("Agg")  # save pictures, no window needed
import matplotlib.pyplot as plt

rows = list(csv.DictReader(open("results/measure.csv")))
logs = [int(r["logs"]) for r in rows]

GRAPHS = {
    "insert_time": ("Insert time", "seconds", {
        "encrypt and store": "store_s", "batches to chain": "upload_s",
        "keyword index (MART)": "mart_s", "time index (MBT)": "mbt_s"}),
    "search_time": ("Search for one word in one hour", "seconds", {
        "verified index search": "search_s", "scan of all logs": "scan_s"}),
    "verify_time": ("Verification time", "seconds", {
        "batch roots check": "chain_check_s",
        "find the tampered log": "tamper_check_s"}),
    "storage": ("Storage", "bytes", {
        "original log file": "raw_bytes", "encrypted database": "db_bytes",
        "reference file": "reference_bytes", "on-chain batch data": "onchain_bytes"}),
    "gas": ("Gas", "gas units", {
        "batches": "gas_batches", "tree roots": "gas_roots"}),
}

for name, (title, unit, lines) in GRAPHS.items():
    plt.figure(figsize=(6, 4))
    for (label, column), marker in zip(lines.items(), "os^D"):
        plt.plot(logs, [float(r[column]) for r in rows], marker=marker, label=label)
    plt.xscale("log")
    plt.yscale("log")
    plt.xlabel("number of logs")
    plt.ylabel(unit)
    plt.title(title)
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(f"results/{name}.png", dpi=200)
    plt.close()
    print("Saved results/" + name + ".png")