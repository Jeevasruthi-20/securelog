"""Demo attacker: changes the real database. 'restore' puts it back."""
import shutil
import sqlite3
import sys
from pathlib import Path

from crypto_basics import encrypt
from store_logs import DB_FILE, load_key

BACKUP = Path("logs.db.bak")
ACTIONS = ("edit", "delete", "insert", "move", "restore")

if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action not in ACTIONS:
        raise SystemExit("Use: python attack.py " + " | ".join(ACTIONS))
    if action == "restore":
        shutil.copy(BACKUP, DB_FILE)
        raise SystemExit("Database restored")
    if not BACKUP.exists():
        shutil.copy(DB_FILE, BACKUP)
    shutil.copy(BACKUP, DB_FILE)  # each attack starts from the clean copy

    db = sqlite3.connect(DB_FILE)
    rows = db.execute("SELECT * FROM logs ORDER BY seq").fetchall()
    fake = encrypt(load_key(), b"Dec 10 LabSZ sshd[1]: nothing happened")
    if action == "edit":
        rows[9] = (*rows[9][:5], fake)
    elif action == "delete":
        del rows[99]
    elif action == "insert":
        rows.insert(499, (*rows[499][:5], fake))
    else:
        rows.insert(1499, rows.pop(299))
    with db:  # the attacker renumbers to hide the gap
        db.execute("DELETE FROM logs")
        db.executemany("INSERT INTO logs VALUES (?,?,?,?,?,?)",
                       [(n, *row[1:]) for n, row in enumerate(rows, 1)])
    print("Attack done:", action)
