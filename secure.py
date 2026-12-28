"""Paper section 4.2: certificates, Diffie-Hellman, RSA key protection, signature."""
import hashlib
import json
import sqlite3
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto_basics import decrypt, encrypt

KEYS = Path("keys")
PSS = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH)
OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)


def rsa_key(name):
    """Load an RSA private key, creating it the first time."""
    KEYS.mkdir(exist_ok=True)
    path = KEYS / f"{name}.pem"
    if not path.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def dh_parameters():
    """2048-bit prime p and generator 2 (paper, Table 2). Made once."""
    KEYS.mkdir(exist_ok=True)
    path = KEYS / "dh_params.pem"
    if not path.exists():
        print("Creating DH parameters once; this can take a few minutes...")
        params = dh.generate_parameters(generator=2, key_size=2048)
        path.write_bytes(params.parameter_bytes(
            serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3))
    return serialization.load_pem_parameters(path.read_bytes())


# Certificates: identity + DH public key, signed by the CA (equations 1 and 2)
def issue_certificate(identity, dh_private):
    y = dh_private.public_key().public_numbers().y
    body = json.dumps({"id": identity, "public_key": y}).encode()
    return body, rsa_key("ca").sign(body, PSS, hashes.SHA256())


def check_certificate(cert, expected_id):
    body, signature = cert
    rsa_key("ca").public_key().verify(signature, body, PSS, hashes.SHA256())
    data = json.loads(body)
    if data["id"] != expected_id:
        raise ValueError("certificate belongs to someone else")
    return data["public_key"]


def negotiated_key(my_private, their_y):
    numbers = my_private.parameters().parameter_numbers()
    their_public = dh.DHPublicNumbers(their_y, numbers).public_key()
    shared = my_private.exchange(their_public)
    # The paper uses the DH result directly; AES needs a shorter derived key
    return HKDF(hashes.SHA256(), 32, None, b"securelog channel").derive(shared)


def send_to_server(data):
    """Generator sends data to server. Both run in this one program."""
    params = dh_parameters()
    lg, ls = params.generate_private_key(), params.generate_private_key()
    cert_lg = issue_certificate("log-generator", lg)
    cert_ls = issue_certificate("log-server", ls)
    key_lg = negotiated_key(lg, check_certificate(cert_ls, "log-server"))
    key_ls = negotiated_key(ls, check_certificate(cert_lg, "log-generator"))
    in_transit = encrypt(key_lg, data)      # equation 5
    return decrypt(key_ls, in_transit)


def load_aes_key():
    """The AES key is saved only in RSA-encrypted form."""
    server = rsa_key("server")
    path = KEYS / "aes.key.enc"
    if not path.exists():
        aes = AESGCM.generate_key(bit_length=256)
        path.write_bytes(server.public_key().encrypt(aes, OAEP))
    return server.decrypt(path.read_bytes(), OAEP)


def _digest(db_file):
    """One SHA-256 over every ciphertext, in order."""
    h = hashlib.sha256()
    for seq, blob in sqlite3.connect(db_file).execute(
            "SELECT seq, ciphertext FROM logs ORDER BY seq"):
        h.update(seq.to_bytes(8, "big") + len(blob).to_bytes(8, "big") + blob)
    return h.digest()


def sign_database(db_file):
    signature = rsa_key("server").sign(_digest(db_file), PSS, hashes.SHA256())
    Path(db_file + ".sig").write_bytes(signature)


def verify_database(db_file):
    try:
        rsa_key("server").public_key().verify(
            Path(db_file + ".sig").read_bytes(), _digest(db_file),
            PSS, hashes.SHA256())
        return True
    except (InvalidSignature, FileNotFoundError):
        return False
