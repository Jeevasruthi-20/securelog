"""Rebuild everything on a freshly started blockchain."""
import subprocess
import sys

for command in (["store_logs.py", "store"], ["chain_batches.py", "upload"],
                ["access_demo.py"], ["mart.py", "publish"], ["mbt.py", "publish"]):
    print(">>>", " ".join(command))
    subprocess.run([sys.executable, *command], check=True)
