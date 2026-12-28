"""Merkle B+ Tree (paper section 4.5.2) for time-range search with proofs."""
import copy
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timezone

from mart import ADDRESS_FILE, chain
from store_logs import DB_FILE

SMALL, LARGE = 4, 16  # node sizes: our choice, the paper gives none


def digest(data):
    return hashlib.sha256(json.dumps(data).encode()).hexdigest()


def node_size(times_from, times_to, counts, average):
    """Dense stretches (high TD) get small nodes, sparse ones large nodes."""
    span = max(times_to[-1] - times_from[0], 1)
    return SMALL if sum(counts) / span > average else LARGE


def summary(node):
    """[first time, last time, number of logs, hash] of a node."""
    if "leaf" in node:
        entries = node["leaf"]
        return [entries[0][0], entries[-1][0], len(entries), digest(["leaf", entries])]
    parts = [c["skip"] if "skip" in c else summary(c) for c in node["node"]]
    return [parts[0][0], parts[-1][1], sum(p[2] for p in parts),
            digest(["node", parts])]


def build(entries):
    """entries: [time, seq, record_hash]. Built bottom-up in time order."""
    entries = sorted(entries)
    average = len(entries) / max(entries[-1][0] - entries[0][0], 1)
    level, i = [], 0
    while i < len(entries):
        ahead = entries[i:i + LARGE]
        size = node_size([e[0] for e in ahead], [e[0] for e in ahead],
                         [1] * len(ahead), average)
        level.append({"leaf": entries[i:i + size]})
        i += size
    while len(level) > 1:
        sums = [summary(n) for n in level]
        above, i = [], 0
        while i < len(level):
            ahead = sums[i:i + LARGE]
            size = node_size([s[0] for s in ahead], [s[1] for s in ahead],
                             [s[2] for s in ahead], average)
            above.append({"node": level[i:i + size]})
            i += size
        level = above
    return level[0]


def prove(node, start, end):
    """Open only the branches that overlap the range."""
    if "leaf" in node:
        return node
    children = []
    for child in node["node"]:
        first, last = summary(child)[:2]
        if last < start or first > end:
            children.append({"skip": summary(child)})
        else:
            children.append(prove(child, start, end))
    return {"node": children}


def collect(node, start, end):
    """Matching entries. Refuses a skipped branch that could hold results."""
    if "leaf" in node:
        return [e for e in node["leaf"] if start <= e[0] <= end]
    found = []
    for child in node["node"]:
        if "skip" in child:
            first, last = child["skip"][:2]
            if not (last < start or first > end):
                raise ValueError("a branch inside the range was skipped")
        else:
            found += collect(child, start, end)
    return found


def verify(proof, start, end, trusted_root):
    if summary(proof)[3] != trusted_root:
        raise ValueError("proof does not match the root on the blockchain")
    return collect(proof, start, end)


def server_tree():
    rows = sqlite3.connect(DB_FILE).execute(
        "SELECT timestamp, seq, record_hash FROM logs").fetchall()
    return build([list(row) for row in rows])


def roots_contract():
    w3, compiled = chain()
    saved = json.loads(ADDRESS_FILE.read_text())
    if "roots" not in saved:
        raise SystemExit("Run 'python mart.py publish' first.")
    return w3, w3.eth.contract(address=saved["roots"], abi=compiled["abi"])


def publish():
    w3, roots = roots_contract()
    root = bytes.fromhex(summary(server_tree())[3])
    tx = roots.functions.setMbtRoot(root).transact()
    gas = w3.eth.wait_for_transaction_receipt(tx).gasUsed
    print(f"Published MBT root, gas {gas}")


def to_seconds(text):
    t = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    return int(t.replace(tzinfo=timezone.utc).timestamp())


def search(first, last, tamper=False):
    _, roots = roots_contract()
    trusted = roots.functions.mbtRoot().call().hex()
    start, end = to_seconds(first), to_seconds(last)
    proof = prove(server_tree(), start, end)
    if tamper:  # a dishonest server drops one matching log
        proof = copy.deepcopy(proof)
        node = proof
        while "node" in node:
            node = next(c for c in node["node"] if "skip" not in c)
        inside = [e for e in node["leaf"] if start <= e[0] <= end]
        if inside:
            node["leaf"].remove(inside[0])
    try:
        found = verify(proof, start, end, trusted)
    except ValueError as error:
        print("REJECTED:", error)
        return
    numbers = sorted(e[1] for e in found)
    print(f"{len(found)} logs, verified, proof {len(json.dumps(proof))} bytes")
    if numbers:
        print("Sequence numbers", numbers[0], "to", numbers[-1])


if __name__ == "__main__":
    command, times = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if command == "publish":
        publish()
    elif command in ("search", "tamper") and len(times) == 2:
        search(*times, tamper=command == "tamper")
    else:
        print('Use: python mbt.py publish | search "START" "END" | tamper "START" "END"')
