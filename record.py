"""One log record and its two hashes (our design, not from the paper)."""
import hashlib
import json
from dataclasses import dataclass


def sha256_of(data):
    # Same data must always give the same bytes, so fix key order and spacing
    text = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class LogRecord:
    seq: int        # position in the log: 1, 2, 3 ...
    timestamp: int  # Unix time in seconds (UTC)
    source: str     # machine or program that wrote it
    message: str    # the original log line, unchanged

    def content_hash(self):
        """What the log says. Does not depend on its position."""
        return sha256_of({"timestamp": self.timestamp, "source": self.source,
                          "message": self.message})

    def record_hash(self):
        """What the log says AND where it sits."""
        return sha256_of({"seq": self.seq, "content": self.content_hash()})


if __name__ == "__main__":
    line = "Failed password for root from 10.0.0.5"  # made-up sample
    original = LogRecord(1, 1798428600, "server1", line)
    edited = LogRecord(1, 1798428600, "server1", line.replace("root", "admin"))
    moved = LogRecord(2, 1798428600, "server1", line)

    for name, r in [("original", original), ("edited", edited), ("moved", moved)]:
        print(f"{name:9} content={r.content_hash()[:12]} record={r.record_hash()[:12]}")

    assert edited.content_hash() != original.content_hash()
    assert moved.content_hash() == original.content_hash()
    assert moved.record_hash() != original.record_hash()
    print("All checks passed")