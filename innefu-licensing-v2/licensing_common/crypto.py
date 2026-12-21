"""Thin, readable wrappers around the `cryptography` library.

Algorithms used across the system:
  Ed25519            licence and code-manifest signatures
  X25519 + HKDF      sealing secrets to a customer's public key (ECIES-style)
  AES-256-GCM        all symmetric encryption (authenticated)
  scrypt             turning a passphrase or install code into an encryption key
  HMAC-SHA256        tamper-evident state files and audit logs
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1


class CryptoError(Exception):
    """Data could not be decrypted or verified: wrong key, or it was modified."""


# ---- encoding helpers ------------------------------------------------------------------------
def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise CryptoError("expected base64 text")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as e:
        raise CryptoError("invalid base64") from e


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj) -> bytes:
    """Deterministic JSON bytes, so the same object always hashes and MACs the same way."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def consteq(a: str | bytes, b: str | bytes) -> bool:
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)


# ---- key derivation and symmetric encryption ----------------------------------------------
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def scrypt_key(secret: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(secret.encode())


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM. Output = 12-byte random nonce + ciphertext + 16-byte tag."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 12 + 16:
        raise CryptoError("ciphertext too short")
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    except (InvalidTag, ValueError) as e:
        raise CryptoError("cannot decrypt: wrong key or modified data") from e


def encrypt_with_passphrase(passphrase: str, plaintext: bytes, aad: bytes) -> dict:
    salt = os.urandom(16)
    key = scrypt_key(passphrase, salt)
    return {"kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": b64e(salt), "ct": b64e(aead_encrypt(key, plaintext, aad))}


def decrypt_with_passphrase(passphrase: str, box: dict, aad: bytes) -> bytes:
    try:
        if box.get("kdf") != "scrypt":
            raise CryptoError("unsupported key derivation")
        n, r, p = int(box["n"]), int(box["r"]), int(box["p"])
        if not (2 ** 14 <= n <= 2 ** 20 and 1 <= r <= 16 and 1 <= p <= 4):
            raise CryptoError("key derivation parameters out of range")
        key = scrypt_key(passphrase, b64d(box["salt"]), n, r, p)
        return aead_decrypt(key, b64d(box["ct"]), aad)
    except (KeyError, TypeError, ValueError) as e:
        raise CryptoError("encrypted box is malformed") from e


# ---- Ed25519 -----------------------------------------------------------------------------
def ed25519_public_b64(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return b64e(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def ed25519_private_raw(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def load_ed25519_public(b64: str) -> Ed25519PublicKey:
    raw = b64d(b64)
    if len(raw) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


# ---- X25519 (customer keys) ----------------------------------------------------------------
def x25519_public_raw(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_private_raw(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def load_x25519_private(raw: bytes) -> X25519PrivateKey:
    if len(raw) != 32:
        raise CryptoError("X25519 private key must be 32 bytes")
    return X25519PrivateKey.from_private_bytes(raw)


def customer_key_fingerprint(public_raw: bytes) -> str:
    """What a licence names to say which customer key it belongs to."""
    return sha256_hex(b"innefu-customer-key|" + public_raw)


def seal_to_public_key(recipient_public_raw: bytes, plaintext: bytes, context: bytes) -> dict:
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_public_raw))
    key = hkdf(shared, salt=context, info=b"innefu-seal-v2")
    return {"eph": b64e(x25519_public_raw(ephemeral)), "ct": b64e(aead_encrypt(key, plaintext, context))}


def open_sealed(private_key: X25519PrivateKey, sealed: dict, context: bytes) -> bytes:
    try:
        shared = private_key.exchange(X25519PublicKey.from_public_bytes(b64d(sealed["eph"])))
    except (KeyError, TypeError, ValueError) as e:
        raise CryptoError("sealed box is malformed") from e
    key = hkdf(shared, salt=context, info=b"innefu-seal-v2")
    return aead_decrypt(key, b64d(sealed["ct"]), context)


# ---- install codes -------------------------------------------------------------------------
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O/1/I to avoid misreading


def new_install_code() -> str:
    """Four groups of five characters from a 32-letter alphabet: 100 bits of randomness."""
    chars = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(20))
    return "-".join(chars[i:i + 5] for i in range(0, 20, 5))


def normalise_install_code(code: str) -> str:
    return "".join(c for c in code.upper() if c.isalnum())
