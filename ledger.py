"""E5: keep a record of tamper reports that cannot be quietly changed."""
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

from web3 import Web3

ARTIFACT = Path("artifacts/contracts/ReportLog.sol/ReportLog.json")
ADDRESS_FILE = Path("report_contract.json")  # separate: setup_all keeps it
REPORTS = Path("reports")

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).digest()


def contract(create=False):
    compiled = json.loads(ARTIFACT.read_text())
    if ADDRESS_FILE.exists():
        address = json.loads(ADDRESS_FILE.read_text())["address"]
        if w3.eth.get_code(address):
            return w3.eth.contract(address=address, abi=compiled["abi"])
    if not create:
        return None  # nothing recorded on this chain
    factory = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
    tx = factory.constructor().transact({"from": w3.eth.accounts[0]})
    address = w3.eth.wait_for_transaction_receipt(tx).contractAddress
    ADDRESS_FILE.write_text(json.dumps({"address": address}))
    return w3.eth.contract(address=address, abi=compiled["abi"])


def record(path, findings):
    """Called by the monitor. A failure must never stop the monitor."""
    try:
        tx = contract(create=True).functions.add(
            file_hash(path), Path(path).name, findings
        ).transact({"from": w3.eth.accounts[0]})
        gas = w3.eth.wait_for_transaction_receipt(tx).gasUsed
        print(f"Report recorded on the chain (gas {gas})")
    except Exception as error:
        print("WARNING: report NOT recorded on the chain:", type(error).__name__)


def verify():
    """Compare the report files with the records on the chain."""
    ledger = contract()
    total = ledger.functions.count().call() if ledger else 0
    recorded = set()
    for number in range(total):
        saved, name, when, findings = ledger.functions.get(number).call()
        recorded.add(name)
        path = REPORTS / name
        if not path.exists():
            state = "MISSING (deleted or renamed)"
        elif file_hash(path) != saved:
            state = "CHANGED"
        else:
            state = "OK"
        print(f"{name}  {datetime.fromtimestamp(when):%Y-%m-%d %H:%M:%S}  "
              f"findings={findings}  {state}")
    for path in sorted(REPORTS.glob("tamper_*.md")):
        if path.name not in recorded:
            print(f"{path.name}  NOT ON THE CHAIN")
    print(total, "reports recorded on the chain")


if __name__ == "__main__":
    if sys.argv[1:] != ["verify"]:
        raise SystemExit("Use: python ledger.py verify")
    if not w3.is_connected():
        raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
    verify()
