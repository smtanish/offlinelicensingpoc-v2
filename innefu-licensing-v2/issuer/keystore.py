"""The licence signing key, encrypted at rest.

File layout (JSON):
  {"version": 1, "active": "<kid>",
   "keys": {"<kid>": {"public": "<b64>", "created": "<iso>",
                      "private": <scrypt + AES-256-GCM box of the 32-byte Ed25519 seed>}}}

The passphrase comes from a Docker secret file. No API ever returns a private key; only public keys.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from licensing_common.crypto import (CryptoError, decrypt_with_passphrase, ed25519_private_raw,
                                     ed25519_public_b64, encrypt_with_passphrase, load_ed25519_public)


class KeystoreError(Exception):
    pass


def _aad(kid: str) -> bytes:
    return f"innefu-issuer-key|{kid}".encode()


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def create_or_rotate(path: Path, passphrase: str, kid: str | None = None) -> str:
    """Adds a new key and makes it active. Returns its kid. Old keys stay (clients may still pin them)."""
    data = json.loads(path.read_text()) if path.exists() else {"version": 1, "active": None, "keys": {}}
    kid = kid or "lic-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if kid in data["keys"]:
        raise KeystoreError(f"key {kid} already exists")
    key = Ed25519PrivateKey.generate()
    data["keys"][kid] = {"public": ed25519_public_b64(key),
                         "created": datetime.now(timezone.utc).isoformat(),
                         "private": encrypt_with_passphrase(passphrase, ed25519_private_raw(key), _aad(kid))}
    data["active"] = kid
    _write(path, data)
    return kid


class Keystore:
    def __init__(self, path: Path, passphrase: str):
        if not path.exists():
            raise KeystoreError(f"no keystore at {path}: run  issuer-cli init-keys")
        data = json.loads(path.read_text())
        self.active_kid: str = data["active"]
        self.public: dict[str, str] = {k: v["public"] for k, v in data["keys"].items()}
        try:
            seed = decrypt_with_passphrase(passphrase, data["keys"][self.active_kid]["private"],
                                           _aad(self.active_kid))
        except CryptoError:
            raise KeystoreError("cannot unlock the signing key: wrong passphrase or damaged keystore")
        self._key = Ed25519PrivateKey.from_private_bytes(seed)
        if ed25519_public_b64(self._key) != self.public[self.active_kid]:
            raise KeystoreError("keystore is inconsistent: private and public key do not match")

    @property
    def signing_key(self) -> Ed25519PrivateKey:
        return self._key

    def public_keys(self) -> dict[str, Ed25519PublicKey]:
        return {kid: load_ed25519_public(pub) for kid, pub in self.public.items()}
