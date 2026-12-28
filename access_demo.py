"""Deploy the access contract and test who is allowed to read batch 0."""
import json
from pathlib import Path

from web3 import Web3

ADDRESS_FILE = Path("deployment.json")
ANALYST, AUDITOR, INTERN = 1, 2, 3  # our roles; the paper lists none
READ, WRITE = 1, 2

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
if not w3.is_connected():
    raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
admin, alice, bob, carol, stranger = w3.eth.accounts[:5]
w3.eth.default_account = admin


def load(name):
    path = Path(f"artifacts/contracts/{name}.sol/{name}.json")
    return json.loads(path.read_text())


def send(call, sender=admin):
    tx = call.transact({"from": sender})
    return w3.eth.wait_for_transaction_receipt(tx)


saved = json.loads(ADDRESS_FILE.read_text())  # written by chain_batches.py
compiled = load("AccessControl")
factory = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
receipt = send(factory.constructor(saved["address"]))
access = w3.eth.contract(address=receipt.contractAddress, abi=compiled["abi"])
saved["access"] = receipt.contractAddress
ADDRESS_FILE.write_text(json.dumps(saved))

send(access.functions.setRole(alice, ANALYST))
send(access.functions.setRole(bob, AUDITOR))
send(access.functions.setRole(carol, INTERN))

# Analysts may read at any hour. Auditors only in a window that is not now.
hour = (w3.eth.get_block("latest")["timestamp"] // 3600) % 24
send(access.functions.addPolicy((ANALYST, 1, READ, 0, 24)))
send(access.functions.addPolicy((AUDITOR, 1, READ, (hour + 2) % 24, (hour + 3) % 24)))


def ask(name, user, action, expected):
    r = send(access.functions.requestAccess(0, action), user)
    event = access.events.AccessRequested().process_receipt(r)[0]["args"]
    result = "GRANT" if event["granted"] else "DENY"
    mark = "ok" if event["granted"] == expected else "WRONG"
    print(f"request {event['requestId']}: {name:32} {result:5} {mark}  gas {r.gasUsed}")


ask("analyst reads", alice, READ, True)
ask("analyst tries to write", alice, WRITE, False)
ask("auditor outside allowed hours", bob, READ, False)
ask("intern with no policy", carol, READ, False)
ask("unregistered user", stranger, READ, False)
send(access.functions.setRole(alice, 0))
ask("analyst after removal", alice, READ, False)
