"""AES encryption, SHA-256 and a basic Merkle tree."""
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key, plaintext):
    nonce = os.urandom(12)  # must be new for every message
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(key, blob):
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


def sha256(data):
    return hashlib.sha256(data).digest()


def build_tree(items):
    """Return all levels of the tree: leaves first, root last."""
    if not items:
        raise ValueError("need at least one item")
    levels = [[sha256(b"\x00" + item) for item in items]]
    while len(levels[-1]) > 1:
        below = levels[-1]
        above = [sha256(b"\x01" + below[i] + below[i + 1])
                 for i in range(0, len(below) - 1, 2)]
        if len(below) % 2:        # odd one out moves up unchanged
            above.append(below[-1])
        levels.append(above)
    return levels


def get_proof(levels, index):
    """The sibling hashes needed to rebuild the root from one leaf."""
    proof = []
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            proof.append((level[sibling], sibling < index))  # (hash, is_left)
        index //= 2
    return proof


def verify(item, proof, root):
    current = sha256(b"\x00" + item)
    for sibling, is_left in proof:
        pair = sibling + current if is_left else current + sibling
        current = sha256(b"\x01" + pair)
    return current == root


if __name__ == "__main__":
    key = AESGCM.generate_key(bit_length=256)
    logs = [f"log line {i}".encode() for i in range(1, 6)]

    blob = encrypt(key, logs[0])
    assert decrypt(key, blob) == logs[0]
    print("AES round trip: OK")

    changed = blob[:-1] + bytes([blob[-1] ^ 1])  # flip one bit
    try:
        decrypt(key, changed)
        raise SystemExit("FAIL: change not noticed")
    except InvalidTag:
        print("Changed ciphertext rejected: OK")

    levels = build_tree(logs)
    root = levels[-1][0]
    print("Merkle root:", root.hex())
    for i, item in enumerate(logs):
        assert verify(item, get_proof(levels, i), root)
    print("All 5 proofs verify: OK")
    assert not verify(b"log line 3 edited", get_proof(levels, 2), root)
    print("Edited log fails proof: OK")