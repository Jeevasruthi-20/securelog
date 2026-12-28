"""Attack copies of the database and see whether E1 reports the right thing."""
import random
import shutil
import sqlite3

from crypto_basics import encrypt
from detect import compare, describe, load_reference, current_logs
from store_logs import DB_FILE, load_key

COPY = "logs_test.db"


def attack(change):
    """Run one attack on a fresh copy; the attacker renumbers afterwards."""
    shutil.copy(DB_FILE, COPY)
    db = sqlite3.connect(COPY)
    rows = db.execute("SELECT * FROM logs ORDER BY seq").fetchall()
    change(rows)
    with db:
        db.execute("DELETE FROM logs")
        db.executemany("INSERT INTO logs VALUES (?,?,?,?,?,?)",
                       [(n, *row[1:]) for n, row in enumerate(rows, 1)])
    db.close()
    return current_logs(COPY)


def fake(row, text):
    return (*row[:5], encrypt(load_key(), text.encode()))


def edit(rows):
    rows[9] = fake(rows[9], "Dec 10 LabSZ sshd[1]: nothing happened")


def delete(rows):
    del rows[99]


def insert(rows):
    rows.insert(499, fake(rows[499], "Dec 10 LabSZ sshd[1]: Accepted password"))


def move(rows):
    rows.insert(1499, rows.pop(299))


reference = load_reference()
for name, change in [("edit log 10", edit), ("delete log 100", delete),
                     ("insert at 500", insert), ("move 300 to 1500", move)]:
    print(f"{name}:")
    for finding in compare(reference, attack(change))[:5]:
        print("   ", describe(*finding))

# Many random single changes, on the hash lists only (fast)
random.seed(7)
TRIALS = 100
for kind in ("EDITED", "DELETED", "INSERTED", "MOVED"):
    right_kind = exact = 0
    for _ in range(TRIALS):
        logs = [c for _, c in reference]
        i, j = random.sample(range(len(logs)), 2)
        if kind == "EDITED":
            logs[i] = "changed"
            expected = (kind, i + 1, i + 1)
        elif kind == "DELETED":
            del logs[i]
            expected = (kind, i + 1, None)
        elif kind == "INSERTED":
            logs.insert(i, "new")
            expected = (kind, None, i + 1)
        else:
            logs.insert(j, logs.pop(i))
            expected = (kind, i + 1, j + 1)
        got = compare(reference, list(map(list, enumerate(logs, 1))))
        right_kind += len(got) == 1 and got[0][0] == kind
        exact += got == [expected]
    print(f"{kind:8} right type {right_kind}/{TRIALS}, "
          f"exact log number {exact}/{TRIALS}")
