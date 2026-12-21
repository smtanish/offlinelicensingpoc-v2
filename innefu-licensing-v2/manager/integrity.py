"""Code integrity of a release build.

At build time (scripts/build_manager_release.py) every regular file under these trees is hashed:
  the release folder (compiled licence manager, launcher, policy.toml), the Python standard library,
  the installed third-party packages, and the Python executable.
The list is signed with Innefu's code-signing key (Ed25519, separate from the licence key) and the
public half is compiled into the build.

At run time the same trees are walked again: any changed, missing or EXTRA file fails the check, and
the manager then treats every licence as invalid (fail closed). This catches edited or swapped modules,
planted sitecustomize.py / .pth files, and patched libraries. It is checked at start and every
`integrity_recheck_minutes`.

Limit: the checker runs inside the process it checks. Someone who patches the checker itself, or edits
the process in memory, is not stopped. This makes tampering visible and costly, not impossible.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from licensing_common.crypto import b64d, canonical_json

MANIFEST_NAME, SIGNATURE_NAME = "manifest.json", "manifest.sig"


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk(root: Path) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink():
                out.append(p)          # recorded as a link target below
            elif p.is_file():
                out.append(p)
    return out


def describe(path: Path) -> str:
    return "link:" + os.readlink(path) if path.is_symlink() else hash_file(path)


def build_manifest(trees: list[str], single_files: list[str], kid: str) -> dict:
    files = {}
    for t in trees:
        for p in walk(Path(t)):
            files[str(p)] = describe(p)
    for f in single_files:
        files[str(Path(f))] = describe(Path(f))
    return {"format": 1, "kid": kid, "trees": sorted(trees), "single_files": sorted(single_files), "files": files}


def verify_release(release_dir: Path, code_keys: dict) -> str | None:
    """Returns None if intact, otherwise a short description of the first problem found."""
    try:
        manifest_bytes = (release_dir / MANIFEST_NAME).read_bytes()
        signature = b64d((release_dir / SIGNATURE_NAME).read_text().strip())
        manifest = json.loads(manifest_bytes)
    except (OSError, ValueError) as e:
        return f"release manifest missing or damaged ({type(e).__name__})"
    key = code_keys.get(manifest.get("kid"))
    if key is None:
        return "release manifest signed by an unknown key"
    try:
        key.verify(signature, manifest_bytes)
    except Exception:
        return "release manifest signature does not match"
    if canonical_json(manifest) != manifest_bytes:
        return "release manifest is not in canonical form"
    expected: dict = manifest["files"]
    seen = set()
    for t in manifest["trees"]:
        for p in walk(Path(t)):
            name = str(p)
            seen.add(name)
            if name == str(release_dir / MANIFEST_NAME) or name == str(release_dir / SIGNATURE_NAME):
                continue
            if name not in expected:
                return f"unexpected file: {name}"
            try:
                if describe(p) != expected[name]:
                    return f"modified file: {name}"
            except OSError:
                return f"unreadable file: {name}"
    for f in manifest["single_files"]:
        seen.add(f)
        try:
            if describe(Path(f)) != expected[f]:
                return f"modified file: {f}"
        except OSError:
            return f"missing file: {f}"
    missing = set(expected) - seen
    if missing:
        return f"missing file: {sorted(missing)[0]}"
    return None


def check(release_dir: Path | None = None) -> str | None:
    """None = fine. In a development (non-release) checkout nothing is enforced."""
    from manager import trusted
    if not trusted.RELEASE:
        return None
    release_dir = release_dir or Path(__file__).resolve().parent.parent
    return verify_release(release_dir, trusted.code_keys())
