"""Allowed user fetches a batch from the log server and verifies it."""
import json
import sqlite3
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

from crypto_basics import build_tree
from record import LogRecord
from store_logs import DB_FILE, check_row, load_key

ANALYST, READ = 1, 1
VALID_SECONDS = 300
used_requests = set()  # each grant works once (while the server runs)

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
if not w3.is_connected():
    raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
admin, alice, bob, carol, stranger = w3.eth.accounts[:5]

saved = json.loads(Path("deployment.json").read_text())


def contract(name, address):
    path = Path(f"artifacts/contracts/{name}.sol/{name}.json")
    return w3.eth.contract(address=address,
                           abi=json.loads(path.read_text())["abi"])


store = contract("BatchStore", saved["address"])
access = contract("AccessControl", saved["access"])


def merkle_root(records):
    return build_tree([bytes.fromhex(r.record_hash()) for r in records])[-1][0]


def message_for(request_id):
    return f"securelog fetch {saved['access']} request {request_id}"


# ---------- log server ----------
def serve(request_id, signature):
    user, batch_id, action, granted, when = access.functions.requests(request_id).call()
    signer = Account.recover_message(
        encode_defunct(text=message_for(request_id)), signature=signature)
    if signer != user:
        raise PermissionError("you did not make this request")
    if not granted or action != READ:
        raise PermissionError("access was not granted")
    if not access.functions.decide(user, batch_id, action).call():
        raise PermissionError("permission has since been removed")
    if w3.eth.get_block("latest")["timestamp"] - when > VALID_SECONDS:
        raise PermissionError("grant has expired")
    if request_id in used_requests:
        raise PermissionError("grant already used")

    batch = store.functions.getBatch(batch_id).call()
    root, first, count = batch[0], batch[2], batch[3]
    rows = sqlite3.connect(DB_FILE).execute(
        "SELECT * FROM logs WHERE seq >= ? AND seq < ? ORDER BY seq",
        (first, first + count)).fetchall()
    key = load_key()
    records = [check_row(key, row) for row in rows]
    if len(records) != count or None in records or merkle_root(records) != root:
        raise ValueError(f"batch {batch_id} does not match the blockchain")
    used_requests.add(request_id)
    return records


# ---------- log querier ----------
def ask(user, batch_id):
    tx = access.functions.requestAccess(batch_id, READ).transact({"from": user})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    return access.events.AccessRequested().process_receipt(receipt)[0]["args"]["requestId"]


def sign(user, request_id):
    return w3.eth.sign(user, text=message_for(request_id))


def attempt(name, request_id, signature, batch_id=0):
    try:
        records = serve(request_id, signature)
    except (PermissionError, ValueError) as error:
        print(f"{name:28} REFUSED: {error}")
        return
    verified = merkle_root(records) == store.functions.getBatch(batch_id).call()[0]
    print(f"{name:28} got {len(records)} logs, verified={verified}")
    print("   first log:", records[0].message[:60])


def rewrite_log_3():
    """Attacker edits a log AND fixes its hashes. Returns the old row."""
    db = sqlite3.connect(DB_FILE)
    old = db.execute("SELECT * FROM logs WHERE seq = 3").fetchone()
    r = check_row(load_key(), old)
    fake = LogRecord(r.seq, r.timestamp + 1, r.source, r.message)
    with db:
        db.execute("UPDATE logs SET timestamp=?, content_hash=?, record_hash=? "
                   "WHERE seq=3", (fake.timestamp, fake.content_hash(), fake.record_hash()))
    return old


def restore(old):
    with sqlite3.connect(DB_FILE) as db:
        db.execute("UPDATE logs SET timestamp=?, content_hash=?, record_hash=? "
                   "WHERE seq=3", (old[1], old[3], old[4]))


if __name__ == "__main__":
    tx = access.functions.setRole(alice, ANALYST).transact({"from": admin})
    w3.eth.wait_for_transaction_receipt(tx)

    good = ask(alice, 0)
    attempt("stolen grant (stranger)", good, sign(stranger, good))
    attempt("analyst", good, sign(alice, good))
    attempt("analyst reuses grant", good, sign(alice, good))
    denied = ask(carol, 0)
    attempt("intern", denied, sign(carol, denied))

    second = ask(alice, 0)
    old_row = rewrite_log_3()
    try:
        attempt("analyst, database rewritten", second, sign(alice, second))
    finally:
        restore(old_row)
