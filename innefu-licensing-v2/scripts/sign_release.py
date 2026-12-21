"""Hash and sign the final image's code (runs in the final Docker stage, with the key as a build secret).

  python -B sign_release.py --app /app --venv /opt/venv --key KEYFILE --pass-file PASSFILE

Covers: /app (compiled manager, launcher, policy), the venv's packages, the Python standard library and the
Python executable. Writes /app/manifest.json (canonical JSON) and /app/manifest.sig, then verifies them.
The private key arrives through a BuildKit secret mount, so it never lands in an image layer.
"""
import argparse
import json
import os
import sys
import sysconfig
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", default="/app")
    ap.add_argument("--venv", default="/opt/venv")
    ap.add_argument("--key", required=True)
    ap.add_argument("--pass-file", required=True)
    a = ap.parse_args()
    sys.path.insert(0, a.app)
    from licensing_common.crypto import b64e, canonical_json, decrypt_with_passphrase
    from manager.integrity import MANIFEST_NAME, SIGNATURE_NAME, build_manifest, verify_release
    from manager import trusted

    key_data = json.loads(Path(a.key).read_text())
    seed = decrypt_with_passphrase(Path(a.pass_file).read_text().strip(), key_data["private"],
                                   b"innefu-code-signing-key")
    key = Ed25519PrivateKey.from_private_bytes(seed)
    if key_data["kid"] not in trusted.CODE_KEYS:
        print("this code-signing key is not the one pinned into the build", file=sys.stderr)
        return 1

    base_python = os.path.realpath(sys._base_executable if hasattr(sys, "_base_executable") else sys.executable)
    stdlib = sysconfig.get_paths()["stdlib"]
    singles = [base_python]
    libdir = sysconfig.get_config_var("LIBDIR") or ""
    ldlib = sysconfig.get_config_var("LDLIBRARY") or ""
    if ldlib.endswith(".so") or ".so." in ldlib:
        cand = os.path.realpath(os.path.join(libdir, ldlib))
        if os.path.isfile(cand):
            singles.append(cand)
    trees = [a.app, a.venv, stdlib]
    manifest = build_manifest(trees, singles, key_data["kid"])
    body = canonical_json(manifest)
    (Path(a.app) / MANIFEST_NAME).write_bytes(body)
    (Path(a.app) / SIGNATURE_NAME).write_text(b64e(key.sign(body)) + "\n")
    problem = verify_release(Path(a.app), trusted.code_keys())
    if problem:
        print(f"self-check failed: {problem}", file=sys.stderr)
        return 1
    print(f"signed manifest: {len(manifest['files'])} files across {trees} + {singles}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
