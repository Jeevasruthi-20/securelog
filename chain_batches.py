"""Send batch details to the chain, then check the database against them."""
import json
import sqlite3
import sys
from pathlib import Path

from web3 import Web3

from batching import plan
from crypto_basics import build_tree, sha256
from store_logs import DB_FILE, check_row, load_key

ARTIFACT = Path("artifacts/contracts/BatchStore.sol/BatchStore.json")
ADDRESS_FILE = Path("deployment.json")

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))


def contract_at_address():
    address = json.loads(ADDRESS_FILE.read_text())["address"]
    abi = json.loads(ARTIFACT.read_text())["abi"]
    return w3.eth.contract(address=address, abi=abi)


def chain_layout():
    """[(first seq, count)] of every batch, as recorded on the chain."""
    store = contract_at_address()
    batches = (store.functions.getBatch(i).call()
               for i in range(store.functions.batchCount().call()))
    return [(b[2], b[3]) for b in batches]


def read_batches(layout=None):
    """Return (summary, problem) for each batch of the layout."""
    key = load_key()
    db = sqlite3.connect(DB_FILE)
    for first, count in layout or chain_layout():
        rows = db.execute(
            "SELECT * FROM logs WHERE seq >= ? AND seq < ? ORDER BY seq",
            (first, first + count)).fetchall()
        records = [check_row(key, row) for row in rows]
        if not records or None in records:
            yield None, "rows are missing or fail their own hash"
            continue
        root = build_tree([bytes.fromhex(r.record_hash()) for r in records])[-1][0]
        data_hash = sha256("\n".join(r.message for r in records).encode())
        times = [r.timestamp for r in records]
        yield (root, data_hash, records[0].seq, len(records),
               min(times), max(times), 1), None


def upload(mode="adaptive"):
    compiled = json.loads(ARTIFACT.read_text())
    factory = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor().transact())
    contract = w3.eth.contract(address=receipt.contractAddress, abi=compiled["abi"])
    ADDRESS_FILE.write_text(json.dumps({"address": receipt.contractAddress}))

    times = [t for (t,) in sqlite3.connect(DB_FILE).execute(
        "SELECT timestamp FROM logs ORDER BY seq")]
    layout = [(first, count) for first, count, _ in plan(times, mode)]
    gas = []
    for summary, problem in read_batches(layout):
        if problem:
            raise SystemExit("Upload stopped: " + problem)
        tx = contract.functions.addBatch(summary).transact()
        gas.append(w3.eth.wait_for_transaction_receipt(tx).gasUsed)
    sizes = [count for _, count in layout]
    print(f"Uploaded {len(gas)} batches ({mode}), sizes {min(sizes)} to {max(sizes)}")
    print("Total gas:", sum(gas), " average per batch:", sum(gas) // len(gas))


def check():
    contract = contract_at_address()
    total = contract.functions.batchCount().call()
    bad = []
    for i, (summary, _) in enumerate(read_batches()):
        if summary != tuple(contract.functions.getBatch(i).call()):
            bad.append(i)
    rows = sqlite3.connect(DB_FILE).execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    if rows > sum(count for _, count in chain_layout()):
        print("Database has logs that are not on the chain")
    print(f"Checked {total} batches, {len(bad)} failed", bad[:10])


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command not in ("upload", "check"):
        raise SystemExit("Use: python chain_batches.py upload [adaptive|fixed] | check")
    if not w3.is_connected():
        raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
    w3.eth.default_account = w3.eth.accounts[0]
    if command == "upload":
        upload(*sys.argv[2:3])
    else:
        check()
