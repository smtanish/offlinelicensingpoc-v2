"""Innefu's code-signing key (separate from the licence signing key). Keep it on the release machine only.

  python scripts/release_keys.py init   --dir release_keys --pass-file release_keys/passphrase.txt
  python scripts/release_keys.py public --dir release_keys --out keys/code_signing_public.json

The private key file is encrypted with the passphrase (scrypt + AES-256-GCM).
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from licensing_common.crypto import (decrypt_with_passphrase, ed25519_private_raw, ed25519_public_b64,  # noqa: E402
                                     encrypt_with_passphrase)

AAD = b"innefu-code-signing-key"


def load_private(key_file: Path, pass_file: Path) -> tuple[str, Ed25519PrivateKey]:
    data = json.loads(key_file.read_text())
    seed = decrypt_with_passphrase(pass_file.read_text().strip(), data["private"], AAD)
    return data["kid"], Ed25519PrivateKey.from_private_bytes(seed)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["init", "public"])
    ap.add_argument("--dir", default="release_keys")
    ap.add_argument("--pass-file")
    ap.add_argument("--out")
    a = ap.parse_args()
    d = Path(a.dir)
    key_file = d / "code_signing.key"
    if a.cmd == "init":
        if key_file.exists():
            print(f"{key_file} already exists", file=sys.stderr)
            return 1
        passphrase = Path(a.pass_file).read_text().strip()
        if len(passphrase) < 12:
            print("passphrase must be at least 12 characters", file=sys.stderr)
            return 1
        key = Ed25519PrivateKey.generate()
        kid = "code-" + datetime.now(timezone.utc).strftime("%Y%m%d")
        d.mkdir(parents=True, exist_ok=True)
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"kid": kid, "public": ed25519_public_b64(key),
                       "private": encrypt_with_passphrase(passphrase, ed25519_private_raw(key), AAD)}, f, indent=1)
        print(f"created code-signing key {kid} in {key_file}")
    else:
        data = json.loads(key_file.read_text())
        out = json.dumps({"kid": data["kid"], "public": data["public"]}, indent=1) + "\n"
        Path(a.out).write_text(out) if a.out else print(out, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
