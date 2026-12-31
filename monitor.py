"""E3: check the logs on a schedule, raise an alert and write a tamper report."""
import argparse
import bisect
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from chain_batches import chain_layout
from crypto_basics import decrypt
from detect import compare, current_logs, describe, load_reference
from ledger import record
from store_logs import DB_FILE, load_key

REPORTS = Path("reports")


def inspect():
    """Return (list of problems, seconds taken). Any failure is a problem."""
    began = time.perf_counter()
    try:
        if not Path(DB_FILE).exists():
            findings = [("PROBLEM", "the log database is missing")]
        else:
            findings = compare(load_reference(), current_logs(DB_FILE))
    except (Exception, SystemExit) as error:  # never let the monitor stop
        findings = [("PROBLEM", f"check could not run: {error}")]
    return findings, time.perf_counter() - began


def current_message(number):
    """What the database holds now (it may be the attacker's text)."""
    row = sqlite3.connect(DB_FILE).execute(
        "SELECT ciphertext FROM logs WHERE seq = ?", (number,)).fetchone()
    try:
        return decrypt(load_key(), row[0]).decode()[:80]
    except Exception:
        return "(cannot be decrypted)"


def write_report(findings, seconds):
    REPORTS.mkdir(exist_ok=True)
    now = datetime.now()
    lines = ["# Tamper report", "",
             f"- Detected: {now:%Y-%m-%d %H:%M:%S}",
             f"- Findings: {len(findings)}",
             f"- Check took: {seconds:.2f} s", "",
             "| Finding | Batch | Content now |", "|---|---|---|"]
    try:
        firsts = [first for first, _ in chain_layout()]
    except Exception:
        firsts = []
    for finding in findings[:100]:
        if finding[0] == "PROBLEM":
            lines.append(f"| {finding[1]} | - | - |")
            continue
        kind, old, new = finding
        number = old if old is not None else new
        batch = bisect.bisect_right(firsts, number) - 1 if firsts else "-"
        content = current_message(new) if new is not None else "(removed)"
        lines.append(f"| {describe(*finding)} | {batch} | {content.replace('|', '/')} |")
    if len(findings) > 100:
        lines.append(f"\n{len(findings) - 100} more findings not listed.")
    path = REPORTS / f"tamper_{now:%Y%m%d_%H%M%S}.md"
    path.write_text("\n".join(lines) + "\n")
    return path


def monitor(every, once=False):
    previous = []
    while True:
        findings, seconds = inspect()
        stamp = f"{datetime.now():%H:%M:%S}"
        if not findings:
            print(stamp, "OK" if not previous else "OK again, database restored")
        elif findings != previous:  # one alert per new situation
            path = write_report(findings, seconds)
            alert = f"{stamp} ALERT: {len(findings)} finding(s), report {path}"
            print("\a" + alert)
            record(path, len(findings))
            with open("alerts.log", "a") as log:
                log.write(f"{datetime.now():%Y-%m-%d} {alert}\n")
        else:
            print(stamp, "still tampered")
        previous = findings
        if once:
            return
        time.sleep(every)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--every", type=int, default=60, help="seconds")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    try:
        monitor(args.every, args.once)
    except KeyboardInterrupt:
        print("Monitor stopped")
