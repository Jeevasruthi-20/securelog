"""Step 17: run the whole system on N logs and time each stage."""
import os
import subprocess
import sys
import time
from itertools import islice
from pathlib import Path

FULL = Path("data/SSH.log")


def run(*command):
    began = time.perf_counter()
    done = subprocess.run([sys.executable, *command], capture_output=True,
                          text=True, env=ENV)
    seconds = time.perf_counter() - began
    text = f">>> {' '.join(command)}  [{seconds:.1f} s]\n{done.stdout}{done.stderr}"
    print(text, end="", flush=True)
    report.write(text)
    report.flush()
    if done.returncode and not command[0] == "attack.py":
        raise SystemExit("Stopped: this command failed")


if __name__ == "__main__":
    size = int(sys.argv[1])
    part = Path(f"data/SSH_{size}.log")
    with FULL.open("rb") as source:
        lines = list(islice(source, size))
    if len(lines) < size:
        raise SystemExit(f"{FULL} has only {len(lines)} lines")
    part.write_bytes(b"".join(lines))
    ENV = dict(os.environ, LOG_FILE=str(part))
    Path("results").mkdir(exist_ok=True)
    with open(f"results/scale_{size}.txt", "w") as report:
        run("setup_all.py")
        run("detect.py", "snapshot")
        run("chain_batches.py", "check")
        run("detect.py", "check")
        Path("logs.db.bak").unlink(missing_ok=True)
        for attack in ("edit", "delete", "insert", "move"):
            run("attack.py", attack)
            run("detect.py", "check")
        run("attack.py", "restore")
        Path("logs.db.bak").unlink(missing_ok=True)
    print(f"Done. Saved in results/scale_{size}.txt")
