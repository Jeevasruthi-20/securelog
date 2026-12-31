"""AWTFIDF keyword extraction (paper section 4.3) and the inverted index."""
import json
import math
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

from web3 import Web3

from chain_batches import ARTIFACT, chain_layout
from store_logs import DB_FILE, check_row, load_key

# Our choices: the paper gives no values for these
ALPHA = BETA = GAMMA = 1 / 3
WINDOW = 2   # eta: neighbours on each side
TOP_K = 40   # keywords kept per batch
IDF_PLUS_ONE = True  # False = paper's formula. True = our change
UNUSUAL = ("fail", "invalid", "break-in", "error", "refused")
STOP = set("the for from and not with port ssh sshd preauth this that was "
           "are has had you but all".split())

w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))


def words_of(message):
    text = message.split(": ", 1)[-1].lower()  # drop date, host, process
    found = re.findall(r"\d+\.\d+\.\d+\.\d+|[a-z][a-z_\-]{2,}", text)
    return [w for w in found if w not in STOP]


def read_documents():
    """One document = one batch of logs. Returns a list of lines per batch."""
    key = load_key()
    rows = sqlite3.connect(DB_FILE).execute("SELECT * FROM logs ORDER BY seq")
    messages = [check_row(key, row).message for row in rows]
    return [messages[first - 1:first - 1 + count]
            for first, count in chain_layout()]


def extract(documents):
    """Return the TOP_K (word, score) pairs for each document."""
    split = [[words_of(line) for line in doc] for doc in documents]
    lines_with = defaultdict(set)  # word -> line numbers, for similarity
    number = 0
    for doc in split:
        for line in doc:
            for w in line:
                lines_with[w].add(number)
            number += 1

    @lru_cache(maxsize=None)  # same pair, same answer: compute once
    def similarity(a, b):  # cosine similarity of "which lines contain it"
        shared = len(lines_with[a] & lines_with[b])
        return shared / math.sqrt(len(lines_with[a]) * len(lines_with[b]))

    S = len(split)
    docs_with = Counter(w for doc in split for w in {w for line in doc for w in line})
    result = []
    for raw, doc in zip(documents, split):
        counts, sims, unusual = Counter(), defaultdict(list), set()
        for original, line in zip(raw, doc):
            odd = any(mark in original.lower() for mark in UNUSUAL)
            for i, w in enumerate(line):
                counts[w] += 1
                near = line[max(0, i - WINDOW):i] + line[i + 1:i + 1 + WINDOW]
                sims[w].extend(similarity(w, other) for other in near)
                if odd:
                    unusual.add(w)
        total = sum(counts.values())
        scores = {}
        for w, n in counts.items():
            tf = n / total
            idf = math.log(S / (docs_with[w] + 1)) + (1 if IDF_PLUS_ONE else 0)
            phi = tf * idf                                        # equation 7
            g = 1 / (1 + tf)                                      # equation 10
            z = sum(sims[w]) / len(sims[w]) if sims[w] else 0
            f = ALPHA * g + BETA * (1 + z) + GAMMA * (2 if w in unusual else 1)
            scores[w] = f * phi                                   # equations 8, 9
        best = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_K]
        result.append([(w, s) for w, s in best if s > 0])
    return result


def contract():
    address = json.loads(Path("deployment.json").read_text())["address"]
    abi = json.loads(ARTIFACT.read_text())["abi"]
    return w3.eth.contract(address=address, abi=abi)


def build():
    store, gas = contract(), []
    for batch_id, best in enumerate(extract(read_documents())):
        if not best:
            continue
        words = [w for w, _ in best]
        tx = store.functions.addKeywords(batch_id, words).transact()
        gas.append(w3.eth.wait_for_transaction_receipt(tx).gasUsed)
        if batch_id == 0:
            print("Top words in batch 0:", words[:8])
    print("Indexed", len(gas), "batches, average gas", sum(gas) // len(gas))


def search(queries):
    store, documents = contract(), read_documents()
    for q in (q.lower() for q in queries):
        found = sorted(set(store.functions.search(q).call()))
        actual = [i for i, doc in enumerate(documents)
                  if any(q in words_of(line) for line in doc)]
        print(f"'{q}': index gives {len(found)} batches {found[:8]}; "
              f"the word is really in {len(actual)}")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if not w3.is_connected():
        raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
    w3.eth.default_account = w3.eth.accounts[0]
    if command == "build":
        build()
    elif command == "search" and len(sys.argv) > 2:
        search(sys.argv[2:])
    else:
        print("Use: python keywords.py build | search WORD ...")
