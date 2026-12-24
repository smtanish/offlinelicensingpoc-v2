"""HMAC-chained audit log in the database.

Each row's MAC covers its own content and the previous row's MAC, keyed with a secret that is NOT in
the database. Someone with database access alone can delete or edit rows, but cannot produce a
chain that verifies. On PostgreSQL a trigger also refuses UPDATE and DELETE outright, and the running issuer
connects as a role that may only SELECT and INSERT here.

A chain cannot show that its NEWEST entries were cut off. Anchors close that gap: periodically the current
entry count and head MAC are appended (HMAC-tagged) to a file outside the database, and verification checks
the log still contains every anchored state. Copy the anchor file off the server (log shipping, backup).
"""
from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from issuer.db import AuditEntry, utcnow
from licensing_common.crypto import canonical_json, consteq, hmac_hex

GENESIS = "0" * 64


def _mac(key: bytes, e: AuditEntry) -> str:
    body = {"id": e.id, "ts": e.ts.isoformat(), "actor": e.actor, "action": e.action,
            "target": e.target, "detail": e.detail, "prev": e.prev_mac}
    return hmac_hex(key, canonical_json(body))


def append(db: Session, key: bytes, actor: str, action: str, target: str = "", detail: dict | None = None) -> None:
    """Call inside the same transaction as the change it records."""
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(7311)"))      # one writer at a time: no forks
    last = db.execute(select(AuditEntry).order_by(AuditEntry.id.desc()).limit(1)).scalar_one_or_none()
    e = AuditEntry(id=(last.id + 1) if last else 1, ts=utcnow(), actor=actor[:64], action=action,
                   target=target[:64], detail=detail or {}, prev_mac=last.mac if last else GENESIS, mac="")
    e.mac = _mac(key, e)
    db.add(e)
    db.flush()


def verify(db: Session, key: bytes, anchor_path: Path | None = None) -> dict:
    """Checks the chain, then every anchor written earlier: an anchor proves the log once had at least N entries
    ending in a given MAC, so deleting the newest entries (which the chain alone cannot show) is caught."""
    prev, count, macs = GENESIS, 0, {}
    expected_id = 1
    for e in db.execute(select(AuditEntry).order_by(AuditEntry.id)).scalars():
        if e.id != expected_id:
            return {"ok": False, "entries": count, "problem": f"entry {expected_id} is missing"}
        if e.prev_mac != prev or not consteq(e.mac, _mac(key, e)):
            return {"ok": False, "entries": count, "problem": f"entry {e.id} was altered"}
        prev, count, expected_id = e.mac, count + 1, expected_id + 1
        macs[e.id] = e.mac
    anchors = read_anchors(key, anchor_path) if anchor_path else []
    for a in anchors:
        if a is None:
            return {"ok": False, "entries": count, "problem": "an audit anchor was edited"}
        if a["entries"] > count:
            return {"ok": False, "entries": count,
                    "problem": f"log has {count} entries but an anchor from {a['ts']} saw {a['entries']}: entries removed"}
        if a["entries"] and macs.get(a["entries"]) != a["head"]:
            return {"ok": False, "entries": count, "problem": f"log differs from the anchor written at {a['ts']}"}
    return {"ok": True, "entries": count, "head": prev, "anchors_checked": len(anchors)}


def _anchor_mac(key: bytes, a: dict) -> str:
    return hmac_hex(key, canonical_json({"ts": a["ts"], "entries": a["entries"], "head": a["head"]}))


def write_anchor(db: Session, key: bytes, path: Path) -> dict:
    """Appends the current chain head to the anchor file. Refuses if the chain or older anchors fail."""
    result = verify(db, key, path)
    if not result["ok"]:
        raise ValueError(f"not anchoring a broken audit log: {result['problem']}")
    a = {"ts": utcnow().isoformat(), "entries": result["entries"], "head": result["head"]}
    a["mac"] = _anchor_mac(key, a)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(a, sort_keys=True) + "\n")
    return a


def read_anchors(key: bytes, path: Path) -> list[dict | None]:
    """Each anchor, or None for one whose MAC does not check out."""
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            a = json.loads(line)
            out.append(a if consteq(a["mac"], _anchor_mac(key, a)) else None)
        except (ValueError, KeyError, TypeError):
            out.append(None)
    return out
