"""Merkle Adaptive Radix Tree (paper section 4.5.1) with search proofs."""
import copy
import hashlib
import json
import sys
from pathlib import Path

from web3 import Web3

from keywords import extract, read_documents

INDEX_FILE = Path("index.json")
ADDRESS_FILE = Path("deployment.json")
ARTIFACT = Path("artifacts/contracts/IndexRoots.sol/IndexRoots.json")


class Node:
    def __init__(self, prefix=""):
        self.prefix = prefix  # compressed path (several letters in one node)
        self.value = None     # batch ids, if a keyword ends here
        self.children = {}    # next letter -> Node


def insert(node, key, value):
    """Add a key below this node, splitting a compressed path if needed."""
    common = 0
    while (common < min(len(key), len(node.prefix))
           and key[common] == node.prefix[common]):
        common += 1
    if common < len(node.prefix):  # split this node
        child = Node(node.prefix[common + 1:])
        child.value, child.children = node.value, node.children
        node.children = {node.prefix[common]: child}
        node.prefix, node.value = node.prefix[:common], None
    rest = key[common:]
    if not rest:
        node.value = value
    elif rest[0] in node.children:
        insert(node.children[rest[0]], rest[1:], value)
    else:
        leaf = Node(rest[1:])      # lazy expansion
        leaf.value = value
        node.children[rest[0]] = leaf


def node_type(count):
    """The paper's node sizes, chosen by the number of children."""
    for size in (4, 16, 48, 256):
        if count <= size:
            return f"Node{size}"
    return "NodeBig"


def hash_node(prefix, value, child_hashes):
    kind = node_type(len(child_hashes)) if child_hashes else "Leaf"
    data = json.dumps([kind, prefix, value, sorted(child_hashes.items())])
    return hashlib.sha256(data.encode()).hexdigest()


def child_hashes(node):
    return {c: root_hash(n) for c, n in node.children.items()}


def root_hash(node):
    return hash_node(node.prefix, node.value, child_hashes(node))


def build(index):
    root = Node()
    for word in sorted(index):
        insert(root, word, index[word])
    return root


def prove(root, key):
    """The nodes passed while looking for the key."""
    node, path = root, []
    while True:
        path.append({"prefix": node.prefix, "value": node.value,
                     "children": child_hashes(node)})
        if not key.startswith(node.prefix):
            return path
        key = key[len(node.prefix):]
        if not key or key[0] not in node.children:
            return path
        node, key = node.children[key[0]], key[1:]


def verify(key, path, trusted_root):
    """Return the batch ids (or None if absent). Raise if the proof is false."""
    expected = trusted_root
    for step, node in enumerate(path):
        if hash_node(node["prefix"], node["value"], node["children"]) != expected:
            raise ValueError("proof does not match the root on the blockchain")
        if key.startswith(node["prefix"]):
            key = key[len(node["prefix"]):]
            if not key:
                result = node["value"]
            elif key[0] in node["children"]:
                expected, key = node["children"][key[0]], key[1:]
                continue
            else:
                result = None
        else:
            result = None
        if step != len(path) - 1:
            raise ValueError("proof has extra nodes")
        return result
    raise ValueError("proof stops too early")


def chain():
    w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
    if not w3.is_connected():
        raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
    w3.eth.default_account = w3.eth.accounts[0]
    return w3, json.loads(ARTIFACT.read_text())


def publish():
    w3, compiled = chain()
    index = {}
    for batch_id, best in enumerate(extract(read_documents())):
        for word, _ in best:
            index.setdefault(word, []).append(batch_id)
    INDEX_FILE.write_text(json.dumps(index))

    factory = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor().transact())
    roots = w3.eth.contract(address=receipt.contractAddress, abi=compiled["abi"])
    saved = json.loads(ADDRESS_FILE.read_text()) if ADDRESS_FILE.exists() else {}
    saved["roots"] = receipt.contractAddress
    ADDRESS_FILE.write_text(json.dumps(saved))

    root = bytes.fromhex(root_hash(build(index)))
    tx = roots.functions.setMartRoot(root).transact()
    gas = w3.eth.wait_for_transaction_receipt(tx).gasUsed
    print(f"Published MART of {len(index)} keywords, gas {gas}")


def search(words, tamper=False):
    w3, compiled = chain()
    address = json.loads(ADDRESS_FILE.read_text())["roots"]
    roots = w3.eth.contract(address=address, abi=compiled["abi"])
    trusted = roots.functions.martRoot().call().hex()
    tree = build(json.loads(INDEX_FILE.read_text()))  # the server's copy
    matches = None
    for word in (w.lower() for w in words):
        path = prove(tree, word)
        if tamper:  # a dishonest server hides one result
            path = copy.deepcopy(path)
            if path[-1]["value"]:
                path[-1]["value"] = path[-1]["value"][1:]
        try:
            found = verify(word, path, trusted)
        except ValueError as error:
            print(f"'{word}': REJECTED, {error}")
            return
        print(f"'{word}': {len(found or [])} batches, verified, "
              f"proof {len(json.dumps(path))} bytes")
        matches = set(found or []) if matches is None else matches & set(found or [])
    print("Batches containing ALL words:", sorted(matches))


if __name__ == "__main__":
    command, words = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if command == "publish":
        publish()
    elif command in ("search", "tamper") and words:
        search(words, tamper=command == "tamper")
    else:
        print("Use: python mart.py publish | search WORD ... | tamper WORD")
