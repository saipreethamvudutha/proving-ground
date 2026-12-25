"""Signs evidence packages, so that a changed or made-up package can be told from a real one.

The signature is a plain Ed25519 one over the file SHA256SUMS, which names every other file. OpenSSL can check it, and so can
scripts/check_evidence.py, which needs nothing else of this platform. Only the API has the secret.
"""
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .config import settings


def _key() -> Ed25519PrivateKey | None:
    if not settings.signing_key:
        return None
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"proving-ground evidence 1\n" + settings.signing_key.encode()).digest())


def public_pem() -> bytes | None:
    key = _key()
    return key and key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def fingerprint() -> str | None:
    """What two people compare to be sure that they have the same key."""
    key = _key()
    return key and hashlib.sha256(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()


def sign(data: bytes) -> bytes | None:
    key = _key()
    return key and key.sign(data)
