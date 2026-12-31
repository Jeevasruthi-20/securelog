"""Parse a log file, number each line, encrypt it and store it in SQLite."""
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_basics import decrypt, encrypt
from record import LogRecord

LOG_FILE = Path(os.environ.get("LOG_FILE", "data/OpenSSH_2k.log"))
DB_FILE = "logs.db"
KEY_FILE = Path("keys/aes.key")
START_YEAR = 2025  # our assumption: the log lines have no year


def load_key():
    if not KEY_FILE.exists():
        KEY_FILE.parent.mkdir(exist_ok=True)
        KEY_FILE.write_bytes(AESGCM.generate_key(bit_length=256))
    return KEY_FILE.read_bytes()


def parse(lines):
    """Turn lines like 'Dec 10 06:55:46 LabSZ sshd[1]: ...' into records."""
    year, last_month, seq = START_YEAR, None, 0
    for line in lines:
        line = line.rstrip("\r\n")
        if not line:
            continue
        month, day, clock, host = line.split()[:4]
        t = datetime.strptime(f"2000 {month} {day} {clock}", "%Y %b %d %H:%M:%S")
        if last_month == 12 and t.month == 1:
            year += 1  # the log ran past New Year
        last_month = t.month
        seq += 1
        when = t.replace(year=year, tzinfo=timezone.utc)
        yield LogRecord(seq, int(when.timestamp()), host, line)


def store():
    key = load_key()
    db = sqlite3.connect(DB_FILE)
    db.execute("DROP TABLE IF EXISTS logs")  # start fresh while testing
    db.execute("""CREATE TABLE logs (
        seq INTEGER PRIMARY KEY, timestamp INTEGER, source TEXT,
        content_hash TEXT, record_hash TEXT, ciphertext BLOB)""")
    with LOG_FILE.open(encoding="utf-8", errors="replace") as f, db:
        for r in parse(f):
            db.execute("INSERT INTO logs VALUES (?,?,?,?,?,?)",
                       (r.seq, r.timestamp, r.source, r.content_hash(),
                        r.record_hash(), encrypt(key, r.message.encode())))
    count = db.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    print("Stored", count, "logs")


def check_row(key, row):
    """Decrypt one row and recompute its hash. Return the record or None."""
    seq, timestamp, source, _, record_hash, blob = row
    try:
        message = decrypt(key, blob).decode()
    except Exception:  # wrong key or changed ciphertext
        return None
    r = LogRecord(seq, timestamp, source, message)
    return r if r.record_hash() == record_hash else None


def verify():
    key = load_key()
    rows = sqlite3.connect(DB_FILE).execute("SELECT * FROM logs ORDER BY seq")
    total, bad = 0, []
    for row in rows:
        total += 1
        if check_row(key, row) is None:
            bad.append(row[0])
    print(f"Checked {total} logs, {len(bad)} failed", bad[:10])


def show(seq):
    row = sqlite3.connect(DB_FILE).execute(
        "SELECT * FROM logs WHERE seq = ?", (seq,)).fetchone()
    if row is None:
        print("No such log")
        return
    r = check_row(load_key(), row)
    print(r.message if r else "FAILED verification")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "store":
        store()
    elif command == "verify":
        verify()
    elif command == "show" and len(sys.argv) > 2:
        show(int(sys.argv[2]))
    else:
        print("Use: python store_logs.py store | verify | show NUMBER")
