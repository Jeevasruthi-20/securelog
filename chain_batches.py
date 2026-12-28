"""Send batch details to the chain, then check the database against them."""
import json
import sqlite3
import sys
from pathlib import Path

from web3 import Web3

from crypto_basics import build_tree, sha256
from store_logs import DB_FILE, check_row, load_key

BATCH_SIZE = 100  # fixed for now; E2 will change it
ARTIFACT = Path("artifacts/contracts/BatchStore.sol/BatchStore.json")
ADDRESS_FILE = Path("deployment.json")

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))


def read_batches():
    """Return (summary, problem) for each group of BATCH_SIZE rows."""
    key = load_key()
    rows = sqlite3.connect(DB_FILE).execute(
        "SELECT * FROM logs ORDER BY seq").fetchall()
    for start in range(0, len(rows), BATCH_SIZE):
        records = [check_row(key, row) for row in rows[start:start + BATCH_SIZE]]
        if None in records:
            yield None, "a row fails its own hash"
            continue
        root = build_tree([bytes.fromhex(r.record_hash()) for r in records])[-1][0]
        data_hash = sha256("\n".join(r.message for r in records).encode())
        times = [r.timestamp for r in records]
        yield (root, data_hash, records[0].seq, len(records),
               min(times), max(times), 1), None


def upload():
    compiled = json.loads(ARTIFACT.read_text())
    factory = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor().transact())
    contract = w3.eth.contract(address=receipt.contractAddress, abi=compiled["abi"])
    ADDRESS_FILE.write_text(json.dumps({"address": receipt.contractAddress}))

    gas = []
    for summary, problem in read_batches():
        if problem:
            raise SystemExit("Upload stopped: " + problem)
        tx = contract.functions.addBatch(summary).transact()
        gas.append(w3.eth.wait_for_transaction_receipt(tx).gasUsed)
    # Made-up keywords, only to test the index until step 10
    tx = contract.functions.addKeywords(0, ["testword", "example"]).transact()
    w3.eth.wait_for_transaction_receipt(tx)
    print("Uploaded", len(gas), "batches")
    print("Average gas per batch:", sum(gas) // len(gas))
    print("Keyword 'testword' is in batches", contract.functions.search("testword").call())


def check():
    compiled = json.loads(ARTIFACT.read_text())
    address = json.loads(ADDRESS_FILE.read_text())["address"]
    contract = w3.eth.contract(address=address, abi=compiled["abi"])
    total = contract.functions.batchCount().call()
    local = list(read_batches())
    bad = []
    for i in range(total):
        stored = contract.functions.getBatch(i).call()
        if i >= len(local) or local[i][0] != tuple(stored):
            bad.append(i)
    if len(local) > total:
        print("Database has batches that are not on the chain")
    print(f"Checked {total} batches, {len(bad)} failed", bad[:10])


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command not in ("upload", "check"):
        raise SystemExit("Use: python chain_batches.py upload | check")
    if not w3.is_connected():
        raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
    w3.eth.default_account = w3.eth.accounts[0]
    upload() if command == "upload" else check()
