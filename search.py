"""One search: verified keyword and time indexes, access control, verified logs."""
import argparse
import json
import time
from functools import lru_cache

import mart
import mbt
from keywords import words_of
from retrieve import ANALYST, access, admin, alice, ask, carol, serve, sign, store, w3

USERS = {"analyst": alice, "intern": carol}


def from_keywords(words):
    """Batches that hold every word, according to the verified MART."""
    _, roots = mbt.roots_contract()
    trusted = roots.functions.martRoot().call().hex()
    tree = mart.build(json.loads(mart.INDEX_FILE.read_text()))
    batches = None
    for word in words:
        found = mart.verify(word, mart.prove(tree, word), trusted)
        batches = set(found or []) if batches is None else batches & set(found or [])
    return batches


def from_time(start, end):
    """{seq: record hash} for the range, according to the verified MBT."""
    _, roots = mbt.roots_contract()
    trusted = roots.functions.mbtRoot().call().hex()
    proof = mbt.prove(mbt.server_tree(), start, end)
    return {seq: h for _, seq, h in mbt.verify(proof, start, end, trusted)}


def batches_of(numbers):
    """Which batches hold these logs? Binary search on the chain itself."""
    total = store.functions.batchCount().call()
    get = lru_cache(maxsize=None)(lambda i: store.functions.getBatch(i).call())
    found, end = set(), 0
    for seq in sorted(numbers):
        if seq < end:
            continue  # same batch as the previous log
        low, high = 0, total - 1
        while low < high:
            middle = (low + high + 1) // 2
            if get(middle)[2] <= seq:  # [2] is the batch's first log number
                low = middle
            else:
                high = middle - 1
        found.add(low)
        end = get(low)[2] + get(low)[3]
    return found


def search(user_name, words, first, last):
    began = time.perf_counter()
    user = USERS[user_name]
    words = [w.lower() for w in words]
    start = mbt.to_seconds(first) if first else 0
    end = mbt.to_seconds(last) if last else 2**40

    in_range = from_time(start, end)
    batches = batches_of(in_range)
    if words:
        batches &= from_keywords(words)

    results, refused = [], 0
    for batch_id in sorted(batches):
        request = ask(user, batch_id)  # recorded on the chain
        try:
            records = serve(request, sign(user, request))
        except PermissionError:
            refused += 1
            continue
        results += [r for r in records
                    if in_range.get(r.seq) == r.record_hash()
                    and all(w in words_of(r.message) for w in words)]

    print(f"Batches opened: {len(batches) - refused}, refused: {refused}")
    print(f"Matching logs: {len(results)}")
    for r in results[:3]:
        print(f"  {r.seq}: {r.message[:70]}")
    print(f"Time taken: {time.perf_counter() - began:.2f} s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("user", choices=USERS)
    parser.add_argument("words", nargs="*")
    parser.add_argument("--start", help='"YYYY-MM-DD HH:MM:SS" (UTC)')
    parser.add_argument("--end")
    args = parser.parse_args()
    # For the demo, make sure the analyst has the analyst role
    tx = access.functions.setRole(alice, ANALYST).transact({"from": admin})
    w3.eth.wait_for_transaction_receipt(tx)
    search(args.user, args.words, args.start, args.end)
