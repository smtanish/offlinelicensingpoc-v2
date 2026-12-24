"""Files the licence manager keeps on the client server, and how they resist editing.

  <data_dir>/server.json     this server's private key, encrypted with a key derived from the machine's anchor
                             identifier: copied to another machine, the file cannot be opened
  <data_dir>/pending.json    a replacement key, waiting for a licence that names it
  <data_dir>/licence.lic     the installed licence key (read-only; immutable when the filesystem allows)
  <data_dir>/state.json      latest time seen, installed licence hash and sequence, audit-log head
  <backup_dir>/state.json    a second copy of the state, on a different volume
  <data_dir>/audit.log       one JSON line per event, each line's MAC chained to the previous one

state.json and audit.log carry HMAC-SHA256 tags keyed from the server's private key, so a hand-edited value
is detected. Root on this machine can unlock that key and recompute the tags: this raises effort, it is not a
guarantee.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from licensing_common.crypto import (CryptoError, aead_decrypt, aead_encrypt, b64d, b64e, canonical_json, consteq,
                                     hkdf, hmac_hex)

try:                                   # Linux (the real deployment)
    import fcntl
except ImportError:                    # Windows: only so the test suite runs on a developer laptop
    fcntl = None
    import msvcrt

GENESIS = "genesis"


class StoreError(Exception):
    """A protected file is missing, damaged or was edited. `code` is a short reason for logs and status."""
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _chattr(flag: str, path: Path) -> bool:
    if os.name != "posix" or os.geteuid() != 0 or not shutil.which("chattr"):
        return False
    return subprocess.run(["chattr", flag, str(path)], capture_output=True).returncode == 0


class Paths:
    def __init__(self, data_dir: Path, backup_dir: Path):
        self.data, self.backup_dir = Path(data_dir), Path(backup_dir)
        self.server = self.data / "server.json"
        self.pending = self.data / "pending.json"
        self.licence = self.data / "licence.lic"
        self.state = self.data / "state.json"
        self.backup = self.backup_dir / "state.json"
        self.audit = self.data / "audit.log"
        self.lock = self.data / ".lock"


@contextmanager
def locked(paths: Paths):
    """One writer at a time across processes (the running service and the CLI)."""
    paths.data.mkdir(parents=True, exist_ok=True)
    with open(paths.lock, "a+") as f:
        if fcntl:
            fcntl.flock(f, fcntl.LOCK_EX)
        else:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_UN)
            else:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


# ---- the server's key, locked to the machine ------------------------------------------------------------
_KEY_AAD = b"innefu-server-key-v3"


def _lock_key(anchor: str, anchor_value: str, salt: bytes) -> bytes:
    return hkdf(anchor_value.encode(), salt=salt, info=b"innefu-machine-lock|" + anchor.encode())


def write_server_key(path: Path, private_raw: bytes, anchor: str, raw_ids: dict[str, str], created_at: str) -> None:
    salt = os.urandom(16)
    box = aead_encrypt(_lock_key(anchor, raw_ids[anchor], salt), private_raw, _KEY_AAD)
    _atomic_write(path, json.dumps({"anchor": anchor, "salt": b64e(salt), "key": b64e(box), "created_at": created_at}))


def read_server_key(path: Path, raw_ids: dict[str, str]) -> bytes | None:
    """Returns the private key, or None if there is no key file. Raises StoreError if it does not open here."""
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
        anchor, salt, box = str(data["anchor"]), b64d(data["salt"]), b64d(data["key"])
    except (ValueError, KeyError, TypeError, OSError, CryptoError):
        raise StoreError("server_key_damaged", "the server key file is damaged")
    if anchor not in raw_ids:
        raise StoreError("machine_id_unavailable", f"this server's {anchor} cannot be read; check the /host mounts")
    try:
        return aead_decrypt(_lock_key(anchor, raw_ids[anchor], salt), box, _KEY_AAD)
    except CryptoError:
        raise StoreError("different_machine", "these licence files belong to a different machine")


def archive_records(paths: Paths, stamp: str) -> None:
    """Moves records that can no longer be verified out of the way (kept for support, never read again)."""
    for p in (paths.server, paths.state, paths.audit, paths.backup):
        if p.exists():
            p.rename(p.with_name(f"{p.name}.old-{stamp}"))


# ---- licence file ------------------------------------------------------------------------------------
def write_licence(paths: Paths, token: str) -> None:
    if paths.licence.exists():
        _chattr("-i", paths.licence)
        os.chmod(paths.licence, stat.S_IRUSR | stat.S_IWUSR)
    _atomic_write(paths.licence, token.strip() + "\n", 0o444)
    os.chmod(paths.licence, 0o444)
    _chattr("+i", paths.licence)                  # best effort; not all filesystems support it


def read_licence(paths: Paths) -> str | None:
    try:
        return paths.licence.read_text().strip() if paths.licence.exists() else None
    except OSError:
        raise StoreError("licence_unreadable", "licence file cannot be read")


# ---- state and audit (HMAC-protected) -------------------------------------------------------------------
class StateStore:
    def __init__(self, paths: Paths, server_private_raw: bytes):
        self.paths = paths
        self.key = hkdf(server_private_raw, salt=b"innefu-manager-state", info=b"v3")

    def _mac(self, data: bytes) -> str:
        return hmac_hex(self.key, data)

    def _read(self, path: Path, label: str) -> dict | None:
        if not path.exists():
            return None
        try:
            wrapper = json.loads(path.read_text())
            body = wrapper["body"]
            ok = consteq(wrapper["mac"], self._mac(body.encode()))
        except (ValueError, KeyError, TypeError, OSError):
            raise StoreError("state_damaged", f"{label} is damaged")
        if not ok:
            raise StoreError("state_tampered", f"{label} was edited by hand")
        return json.loads(body)

    def load(self) -> tuple[dict | None, dict | None]:
        return self._read(self.paths.state, "state file"), self._read(self.paths.backup, "backup state file")

    def save(self, data: dict) -> None:
        body = canonical_json(data).decode()
        text = json.dumps({"body": body, "mac": self._mac(body.encode())})
        _atomic_write(self.paths.state, text)
        _atomic_write(self.paths.backup, text)

    # audit log
    def audit_lines(self) -> list[dict]:
        if not self.paths.audit.exists():
            return []
        try:
            return [json.loads(l) for l in self.paths.audit.read_text().splitlines() if l.strip()]
        except (ValueError, OSError):
            raise StoreError("audit_damaged", "audit log is damaged")

    def audit_verify(self) -> tuple[str, datetime | None, int]:
        """Returns (head MAC, time of last entry, count). Raises StoreError if the chain is broken."""
        prev, last, n = GENESIS, None, 0
        for e in self.audit_lines():
            try:
                body = canonical_json({k: e[k] for k in ("ts", "event", "detail", "prev")})
                good = e["prev"] == prev and consteq(e["mac"], self._mac(body))
                ts = datetime.fromisoformat(e["ts"])
            except (KeyError, TypeError, ValueError):
                raise StoreError("audit_damaged", "audit log is damaged")
            if not good:
                raise StoreError("audit_tampered", "audit log was edited")
            prev, last, n = e["mac"], ts, n + 1
        return prev, last, n

    def audit_append(self, event: str, detail: dict, now: datetime) -> str:
        head, _, _ = self.audit_verify()
        entry = {"ts": now.isoformat(), "event": event, "detail": detail, "prev": head}
        entry["mac"] = self._mac(canonical_json(entry))
        self.paths.data.mkdir(parents=True, exist_ok=True)
        with open(self.paths.audit, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return entry["mac"]

    def newest_mtime(self) -> datetime | None:
        """Files written earlier carry real earlier timestamps: a clock moved back shows up against them."""
        times = [p.stat().st_mtime for p in (self.paths.licence, self.paths.state, self.paths.backup,
                                            self.paths.audit) if p.exists()]
        return datetime.fromtimestamp(max(times), timezone.utc) if times else None
