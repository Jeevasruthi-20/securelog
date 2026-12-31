"""E4: repair tampered logs from a backup, proven against the blockchain."""
import shutil
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path

import secure
from chain_batches import read_batches
from crypto_basics import build_tree, decrypt
from detect import chain_batches, compare, current_logs, describe, load_reference
from record import LogRecord, sha256_of
from store_logs import DB_FILE, check_row, load_key

BACKUP = Path("backup/logs_backup.db")
EVIDENCE = Path("evidence")


def make_backup():
    """Copy the database, but only while every batch matches the chain."""
    stored, local = chain_batches(), list(read_batches())
    if len(stored) != len(local) or any(
            tuple(s) != l[0] for s, l in zip(stored, local)):
        raise SystemExit("Database does not match the chain. No backup made.")
    BACKUP.parent.mkdir(exist_ok=True)
    shutil.copy(DB_FILE, BACKUP)
    print("Backup saved to", BACKUP)


def readable_rows(path):
    """{seq: (content hash, timestamp, source, ciphertext)} for good rows."""
    if not Path(path).exists():
        return {}
    key, rows = load_key(), {}
    try:
        for seq, timestamp, source, blob in sqlite3.connect(path).execute(
                "SELECT seq, timestamp, source, ciphertext FROM logs"):
            try:
                message = decrypt(key, blob).decode()
            except Exception:
                continue  # damaged: cannot be used
            content = LogRecord(seq, timestamp, source, message).content_hash()
            rows[seq] = (content, timestamp, source, blob)
    except sqlite3.DatabaseError:
        return {}
    return rows


def repair():
    began = time.perf_counter()
    reference = load_reference()  # already checked against the chain
    current = readable_rows(DB_FILE)
    if Path(DB_FILE).exists():
        findings = compare(reference, current_logs(DB_FILE))
    else:
        findings = [("DELETED", seq, None) for seq, _ in reference]
    if not findings:
        print("No tampering found. Nothing to repair.")
        return
    for finding in findings[:10]:
        print(describe(*finding))

    backup = readable_rows(BACKUP)
    # any row with the right content hash is genuine, wherever it is now
    in_current = {row[0]: row for row in current.values()}
    in_backup = {row[0]: row for row in backup.values()}
    rows, kept, moved_back, restored, lost = [], 0, 0, 0, []
    for seq, content in reference:
        if seq in current and current[seq][0] == content:
            donor, kept = current[seq], kept + 1
        elif content in in_current:
            donor, moved_back = in_current[content], moved_back + 1
        elif content in in_backup:
            donor, restored = in_backup[content], restored + 1
        else:
            lost.append(seq)
            continue
        _, timestamp, source, blob = donor
        rows.append((seq, timestamp, source, content,
                     sha256_of({"seq": seq, "content": content}), blob))
    if lost:
        raise SystemExit(f"{len(lost)} log(s) have no good copy, first: {lost[:5]}. "
                         "Database left unchanged.")

    # prove the repaired rows match every batch root before replacing anything
    key, start = load_key(), 0
    for number, batch in enumerate(chain_batches()):
        records = [check_row(key, row) for row in rows[start:start + batch[3]]]
        hashes = [bytes.fromhex(r.record_hash()) for r in records if r]
        if len(hashes) != batch[3] or build_tree(hashes)[-1][0] != batch[0]:
            raise SystemExit(f"Batch {number} still differs. Database unchanged.")
        start += batch[3]

    if Path(DB_FILE).exists():  # keep the tampered file as evidence
        EVIDENCE.mkdir(exist_ok=True)
        kept_as = EVIDENCE / f"tampered_{datetime.now():%Y%m%d_%H%M%S}.db"
        shutil.copy(DB_FILE, kept_as)
        print("Tampered database kept as", kept_as)

    new = Path(DB_FILE + ".new")
    new.unlink(missing_ok=True)
    db = sqlite3.connect(new)
    db.execute("""CREATE TABLE logs (
        seq INTEGER PRIMARY KEY, timestamp INTEGER, source TEXT,
        content_hash TEXT, record_hash TEXT, ciphertext BLOB)""")
    with db:
        db.executemany("INSERT INTO logs VALUES (?,?,?,?,?,?)", rows)
    db.close()
    new.replace(DB_FILE)
    secure.sign_database(DB_FILE)
    print(f"Repaired: {kept} logs kept, {moved_back} moved back, "
          f"{restored} restored from backup")
    print(f"All batch roots match the chain. Time: {time.perf_counter() - began:.2f} s")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "backup":
        make_backup()
    elif command == "repair":
        repair()
    else:
        print("Use: python recover.py backup | repair")
