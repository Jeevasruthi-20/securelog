"""E1: say which log was edited, deleted, inserted or moved."""
import json
import sqlite3
import sys
from collections import defaultdict
from difflib import SequenceMatcher
from pathlib import Path

from chain_batches import ARTIFACT, read_batches, w3
from crypto_basics import build_tree, decrypt
from record import LogRecord, sha256_of
from store_logs import DB_FILE, load_key

REFERENCE = Path("reference.json")  # [seq, content hash] of every log


def current_logs(db_file):
    """Hashes recomputed from the data itself; stored hashes are not trusted."""
    key = load_key()
    logs = []
    for seq, timestamp, source, blob in sqlite3.connect(db_file).execute(
            "SELECT seq, timestamp, source, ciphertext FROM logs ORDER BY seq"):
        try:
            message = decrypt(key, blob).decode()
            content = LogRecord(seq, timestamp, source, message).content_hash()
        except Exception:
            content = "unreadable-" + bytes(blob).hex()[:32]
        logs.append([seq, content])
    return logs


def chain_batches():
    address = json.loads(Path("deployment.json").read_text())["address"]
    abi = json.loads(ARTIFACT.read_text())["abi"]
    store = w3.eth.contract(address=address, abi=abi)
    return [store.functions.getBatch(i).call()
            for i in range(store.functions.batchCount().call())]


def snapshot():
    """Save the reference, only if the database matches the chain right now."""
    stored, local = chain_batches(), list(read_batches())
    if len(stored) != len(local) or any(
            tuple(s) != l[0] for s, l in zip(stored, local)):
        raise SystemExit("Database does not match the chain. Nothing saved.")
    REFERENCE.write_text(json.dumps(current_logs(DB_FILE)))
    print("Reference saved and matches", len(stored), "batch roots")


def load_reference():
    """The reference file is also checked against the chain before use."""
    logs = json.loads(REFERENCE.read_text())
    start = 0
    for number, batch in enumerate(chain_batches()):
        part = logs[start:start + batch[3]]
        hashes = [bytes.fromhex(sha256_of({"seq": s, "content": c}))
                  for s, c in part]
        if len(part) != batch[3] or build_tree(hashes)[-1][0] != batch[0]:
            raise SystemExit(f"Reference file damaged in batch {number}")
        start += batch[3]
    return logs[:start]


def compare(reference, current):
    """Return a list of (kind, original number, number now)."""
    matcher = SequenceMatcher(None, [c for _, c in reference],
                              [c for _, c in current], autojunk=False)
    changes = [op for op in matcher.get_opcodes() if op[0] != "equal"]
    removed, added = defaultdict(list), []
    for block, (_, i1, i2, j1, j2) in enumerate(changes):
        for i in range(i1, i2):
            removed[reference[i][1]].append((block, reference[i][0]))
        added += [(block, current[j][0], current[j][1]) for j in range(j1, j2)]

    found, new = [], []
    for block, seq, content in added:  # same content elsewhere = moved
        if removed[content]:
            found.append(("MOVED", removed[content].pop(0)[1], seq))
        else:
            new.append((block, seq))
    gone = sorted((block, seq) for items in removed.values() for block, seq in items)
    for block, seq in new:  # something else in the same place = edited
        match = next((g for g in gone if g[0] == block), None)
        if match:
            gone.remove(match)
            found.append(("EDITED", match[1], seq))
        else:
            found.append(("INSERTED", None, seq))
    found += [("DELETED", seq, None) for _, seq in gone]

    if not found:
        found = [("RENUMBERED", old[0], now[0])
                 for old, now in zip(reference, current) if old[0] != now[0]]
    return sorted(found, key=lambda f: f[1] if f[1] is not None else f[2])


def describe(kind, old, now):
    if kind == "DELETED":
        return f"DELETED: original log {old}"
    if kind == "INSERTED":
        return f"INSERTED: unknown log at number {now}"
    if kind == "EDITED":
        return f"EDITED: original log {old} (now number {now})"
    return f"{kind}: original log {old} is now number {now}"


def check(db_file=DB_FILE):
    findings = compare(load_reference(), current_logs(db_file))
    if not findings:
        print("No tampering found")
    for finding in findings[:20]:
        print(describe(*finding))
    if len(findings) > 20:
        print(f"... {len(findings)} findings in total")
    return findings


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "snapshot":
        snapshot()
    elif command == "check":
        check(*sys.argv[2:3])
    else:
        print("Use: python detect.py snapshot | check [database]")
