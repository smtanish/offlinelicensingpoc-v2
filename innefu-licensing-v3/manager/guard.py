"""The licence decision, made fully offline.

A licence is valid on this server only if ALL of these hold (checked in this order):

  0. code integrity      the release's signed manifest matches the files on disk (release builds)
  1. registered here     this server's own key exists and opens: it is encrypted with the machine's anchor
                         identifier, so copied files do not open on another machine
  2. licence present     and identical to the one recorded at install (no silent file swap)
  3. state intact        both state copies verify (HMAC) and agree; the audit chain verifies and its head
                         matches the head recorded in the state (no truncated or replaced log)
                         no product file is older than one already used here (no going back to looser rules)
  4. signature           Ed25519, by an issuer key pinned into this build
  5. machine binding     the licence names this server's key; the anchor identifier matches; and enough
                         identifiers match in total (one replaced network card or disk is tolerated)
  6. clock               not earlier than the issue date, the latest time this server has seen, the
                         newest protected file, or the time implied by the running process's own
                         monotonic clock (each with a tolerance)
  7. expiry              before expires_at (active) or within the grace days after it (grace)

Installing a licence additionally requires a sequence number >= the installed one (no going back to an
older licence) and fails if the licence has already run out.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from licensing_common.crypto import (b64e, load_x25519_private, server_key_fingerprint, sha256_hex,
                                     x25519_private_raw, x25519_public_raw)
from licensing_common.formats import (MIN_COMPONENTS, FormatError, Licence, ServerIdentity, compare_machine,
                                      make_server_request, verify_licence)
from manager.config import Policy
from manager.hostid import choose_anchor, component_hashes, default_host
from manager.store import (Paths, StateStore, StoreError, archive_records, locked, read_licence, read_server_key,
                           write_licence, write_server_key)

HIGH_WATER_EVERY = timedelta(seconds=60)
HEAVY_RECHECK_SECONDS = 30


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class InstallError(Exception):
    pass


@dataclass
class Evaluation:
    state: str                         # active | grace | invalid | not_installed
    reason: str = ""                   # short code when not valid
    message: str = ""
    customer: str | None = None
    licence_id: str | None = None
    seq: int | None = None
    expires_at: datetime | None = None
    grace_until: datetime | None = None
    products: dict[str, frozenset] = field(default_factory=dict)
    server: str | None = None
    machine: dict | None = None            # how many identifiers matched, and which changed

    @property
    def valid(self) -> bool:
        return self.state in ("active", "grace")

    def allows(self, product: str, feature: str | None) -> bool:
        if not self.valid or product not in self.products:
            return False
        return feature is None or feature in self.products[product]

    def minimal(self, now: datetime) -> dict:
        """For the open status endpoint: only what a client app needs to warn about renewal. No customer name,
        no product list, no reasons (those are in  licence-manager status, which needs access to the server)."""
        out = {"state": "active" if self.state == "active" else "grace" if self.state == "grace" else "invalid"}
        if self.valid and self.expires_at:
            out["days_left"] = max(0, (self.expires_at - now).days)
        return out

    def public(self, now: datetime) -> dict:
        """Summary for the local CLI: no secrets, no detailed reasons."""
        out = {"state": self.state, "customer": self.customer, "server": self.server,
               "expires_at": self.expires_at.isoformat() if self.expires_at else None,
               "products": {k: sorted(v) for k, v in self.products.items()} if self.valid else {}}
        if self.expires_at and self.valid:
            out["days_left"] = max(0, (self.expires_at - now).days)
        if not self.valid:
            out["reason"] = "renewal_required" if self.reason in ("expired", "no_licence") else "licence_problem"
        return out


class Guard:
    def __init__(self, paths: Paths, policy: Policy, licence_keys: dict, now_fn=utcnow, mono_fn=time.monotonic,
                 ids_fn: Callable[[], dict[str, str]] | None = None):
        self.paths, self.policy, self.keys = paths, policy, licence_keys
        self.now_fn, self.mono_fn = now_fn, mono_fn
        self.ids_fn = ids_fn or default_host().raw          # this machine's raw identifiers
        self.tol = timedelta(minutes=policy.clock_tolerance_minutes)
        self.integrity_problem: str | None = None
        self._wall0, self._mono0 = now_fn(), mono_fn()
        self._heavy_key, self._heavy_at, self._heavy = None, 0.0, None
        self._last_reason: str | None = None
        self._last_changed: list[str] | None = None

    # ---- registration: this server's key and identifiers ------------------------------------------
    def _server_key(self) -> bytes | None:
        """This server's private key, or None before registration. Raises StoreError if it does not open here."""
        return read_server_key(self.paths.server, self.ids_fn())

    def _identity(self, priv_raw: bytes, ids: dict[str, str]) -> ServerIdentity:
        return ServerIdentity(public_key=b64e(x25519_public_raw(load_x25519_private(priv_raw))),
                              anchor=choose_anchor(ids), components=component_hashes(ids))

    def register_server(self, replace: bool = False) -> tuple[str, ServerIdentity]:
        """Creates this server's key, locked to this machine, and returns the request the rep enters at the
        portal. Running it again returns a request for the same key.
        replace=True makes a new key: after hardware changes the licence no longer accepts, or if the key may have
        leaked. The current licence keeps working until one that names the new key is installed."""
        now, ids = self.now_fn(), self.ids_fn()
        if choose_anchor(ids) is None or len(ids) < MIN_COMPONENTS:
            raise InstallError(f"cannot identify this machine (found: {', '.join(sorted(ids)) or 'nothing'}); "
                               "check the /host mounts in the compose file")
        path = self.paths.pending if replace else self.paths.server
        with locked(self.paths):
            if replace and not self.paths.server.exists():
                raise InstallError("this server is not registered yet; run register-server without --replace")
            try:
                priv_raw = read_server_key(path, ids)
            except StoreError as e:
                if not replace:
                    raise InstallError(f"{e}. If this server was moved or rebuilt, use register-server --replace")
                priv_raw = None                             # an unusable pending key: make a fresh one
            if priv_raw is None:
                if not replace:                             # records without their key cannot be verified
                    archive_records(self.paths, now.strftime("%Y%m%d%H%M%S"))
                priv_raw = x25519_private_raw(X25519PrivateKey.generate())
                write_server_key(path, priv_raw, choose_anchor(ids), ids, now.isoformat())
                if not replace:
                    StateStore(self.paths, priv_raw).audit_append("server.registered", {"identifiers": sorted(ids)}, now)
        identity = self._identity(priv_raw, ids)
        return make_server_request(identity), identity

    def _rekey(self, old: StateStore, new: StateStore) -> None:
        """New server key on the same machine: carry the verified state and audit history over to it."""
        state, backup = old.load()
        old.audit_verify()
        entries = old.audit_lines()
        self.paths.audit.unlink(missing_ok=True)
        for e in entries:
            new.audit_append(e["event"], e["detail"], datetime.fromisoformat(e["ts"]))
        if state or backup:
            new.save(dict(state or backup, audit_head=new.audit_verify()[0]))

    # ---- licence install -------------------------------------------------------------------------
    def _check_machine(self, lic: Licence, priv_raw: bytes, ids: dict[str, str]) -> dict:
        """Raises StoreError unless the licence is for this server. Returns the match summary."""
        if lic.server.key_fp != server_key_fingerprint(x25519_public_raw(load_x25519_private(priv_raw))):
            raise StoreError("licence_invalid", "this licence was issued for a different server")
        ok, changed = compare_machine(lic.server, component_hashes(ids))
        total = len(lic.server.components)
        if not ok:
            raise StoreError("different_machine",
                             f"this licence belongs to a different machine ({total - len(changed)} of {total} "
                             f"identifiers match, changed: {', '.join(changed)})")
        return {"matched": total - len(changed), "of": total, "changed": changed}

    def install_licence(self, token: str) -> str:
        now, ids = self.now_fn(), self.ids_fn()
        try:
            lic = verify_licence(token, self.keys)
        except FormatError as e:
            raise InstallError(f"licence refused: {e}")
        with locked(self.paths):
            if not self.paths.server.exists():
                raise InstallError("this server is not registered yet: run register-server first")
            # A replacement key takes over only when a licence that names it arrives.
            try:
                pending = read_server_key(self.paths.pending, ids)
            except StoreError:
                pending = None
            adopt = pending is not None and \
                lic.server.key_fp == server_key_fingerprint(x25519_public_raw(load_x25519_private(pending)))
            try:
                current = read_server_key(self.paths.server, ids)
            except StoreError as e:
                if not adopt:
                    raise InstallError(f"{e} ({e.code}). If this server was moved or rebuilt, use "
                                       "register-server --replace")
                current = None                              # old records do not open any more
            priv_raw = pending if adopt else current
            try:
                self._check_machine(lic, priv_raw, ids)
                old = StateStore(self.paths, current) if current else None
                state, backup = old.load() if old else (None, None)
                if old:
                    old.audit_verify()
            except StoreError as e:
                raise InstallError(f"licence refused: {e}" if e.code in ("licence_invalid", "different_machine") else
                                   f"local records fail verification ({e.code}); contact Innefu support")
            sha = sha256_hex(token.strip().encode())
            prior = state or backup
            if prior:
                if lic.server.server_id != prior["server_id"]:
                    raise InstallError("this server is already set up under a different registration")
                if lic.seq < prior["seq"]:
                    raise InstallError(f"licence #{lic.seq} is older than the installed licence #{prior['seq']}")
                if lic.seq == prior["seq"] and sha != prior["licence_sha256"]:
                    raise InstallError("a different licence with the same sequence number is installed")
            hw = datetime.fromisoformat(prior["high_water"]) if prior else None
            newest = StateStore(self.paths, priv_raw).newest_mtime()
            if now < lic.issued_at - self.tol:
                raise InstallError("system clock is earlier than the licence issue date")
            if (hw and now < hw - self.tol) or (newest and now < newest - self.tol):
                raise InstallError("system clock is earlier than a time this server has already seen")
            if now >= lic.expires_at + timedelta(days=lic.grace_days):
                raise InstallError("this licence has already expired")

            store = StateStore(self.paths, priv_raw)
            if adopt:
                if current:
                    self._rekey(old, store)
                else:
                    archive_records(self.paths, now.strftime("%Y%m%d%H%M%S"))
                self.paths.pending.replace(self.paths.server)
                store.audit_append("server.key_replaced", {"records_kept": bool(current)}, now)
            write_licence(self.paths, token)
            head = store.audit_append("licence.installed", {"licence_id": lic.licence_id, "seq": lic.seq,
                                                            "expires_at": lic.expires_at.isoformat()}, now)
            store.save({"licence_sha256": sha, "seq": lic.seq, "licence_id": lic.licence_id,
                        "server_id": lic.server.server_id, "high_water": max(now, hw or now).isoformat(),
                        "installed_at": now.isoformat(), "audit_head": head,
                        "product_files": self._merge_revisions(prior)})
        self._heavy_key = None
        return (f"licence #{lic.seq} installed for {lic.customer_name} / {lic.server.name}: "
                f"{', '.join(f'{p}({len(f)} features)' for p, f in lic.products.items())}, "
                f"valid until {lic.expires_at:%Y-%m-%d}")

    def _merge_revisions(self, state: dict | None) -> dict[str, int]:
        """The newest revision of each product file ever used here."""
        seen = dict((state or {}).get("product_files", {}))
        for code, revision in self.policy.revisions.items():
            seen[code] = max(revision, seen.get(code, 0))
        return seen

    # ---- evaluation (every request) -------------------------------------------------------------
    def _file_signature(self) -> tuple:
        sig = []
        for p in (self.paths.server, self.paths.licence, self.paths.state, self.paths.backup, self.paths.audit):
            try:
                st = p.stat()
                sig.append((st.st_mtime_ns, st.st_size, st.st_ino))
            except FileNotFoundError:
                sig.append(None)
        return tuple(sig)

    def _heavy_checks(self):
        """File-level checks. Cached until a protected file changes, and redone every 30 seconds anyway."""
        key = self._file_signature()
        if key == self._heavy_key and self.mono_fn() - self._heavy_at < HEAVY_RECHECK_SECONDS:
            return self._heavy
        ids = self.ids_fn()
        priv_raw = read_server_key(self.paths.server, ids)
        if priv_raw is None:
            raise StoreError("not_installed", "this server is not registered yet")
        token = read_licence(self.paths)
        if token is None:
            raise StoreError("no_licence", "no licence installed")
        store = StateStore(self.paths, priv_raw)
        with locked(self.paths):
            state, backup = store.load()
            head, _, _ = store.audit_verify()
            if state is None and backup is None:
                raise StoreError("state_missing", "licence present but its state records are gone")
            if state and backup and any(state[k] != backup[k] for k in ("licence_sha256", "seq", "server_id")):
                raise StoreError("state_mismatch", "the two state copies disagree")
            if state is None or backup is None:          # one copy lost: repair it from the other
                store.save(state or backup)
            st = state or backup
            if state and backup and backup["high_water"] > state["high_water"]:
                st = backup
            merged = self._merge_revisions(st)
            for code, revision in self.policy.revisions.items():
                if revision < merged[code]:
                    raise StoreError("product_file_old", f"the {code} product file is revision {revision}, but this "
                                                         f"server has already used revision {merged[code]}")
            if merged != st.get("product_files"):
                st = dict(st, product_files=merged)
                store.save(st)
        if sha256_hex(token.encode()) != st["licence_sha256"]:
            raise StoreError("licence_file_changed", "the licence file is not the one that was installed")
        if st.get("audit_head") != head:
            raise StoreError("audit_mismatch", "audit log does not match the state (truncated or replaced)")
        try:
            lic = verify_licence(token, self.keys)
        except FormatError as e:
            raise StoreError("licence_invalid", str(e))
        machine = self._check_machine(lic, priv_raw, ids)
        self._heavy = (lic, st, store, machine)
        self._heavy_key, self._heavy_at = self._file_signature(), self.mono_fn()
        return self._heavy

    def evaluate(self) -> Evaluation:
        now = self.now_fn()
        if self.integrity_problem:
            return self._blocked(Evaluation("invalid", "code_integrity", self.integrity_problem), now)
        try:
            lic, st, store, machine = self._heavy_checks()
        except StoreError as e:
            state = "not_installed" if e.code in ("not_installed",) else "invalid"
            return self._blocked(Evaluation(state, e.code, str(e)), now)

        base = dict(customer=lic.customer_name, server=lic.server.name, machine=machine,
                    licence_id=lic.licence_id, seq=lic.seq, expires_at=lic.expires_at, grace_until=lic.expires_at + timedelta(days=lic.grace_days))
        hw = datetime.fromisoformat(st["high_water"])
        newest = store.newest_mtime()
        expected_now = self._wall0 + timedelta(seconds=self.mono_fn() - self._mono0)
        if now < lic.issued_at - self.tol or now < hw - self.tol or (newest and now < newest - self.tol) \
                or now < expected_now - self.tol:
            return self._blocked(Evaluation("invalid", "clock_back",
                                            "system clock is earlier than a time already seen", **base), now)
        if now >= base["grace_until"]:
            return self._blocked(Evaluation("invalid", "expired", "licence and grace period have ended", **base), now)

        if now - hw > HIGH_WATER_EVERY:
            self._advance_high_water(store, now)
        ev = Evaluation("grace" if now >= lic.expires_at else "active", **base,
                        products={p: frozenset(f) for p, f in lic.products.items()})
        if self._last_reason is not None:
            self._record(store, "licence.valid_again", {"state": ev.state}, now)
        self._last_reason = None
        if machine["changed"] and machine["changed"] != self._last_changed:
            self._record(store, "server.hardware_changed", {"changed": machine["changed"]}, now)
        self._last_changed = machine["changed"]
        return ev

    def _advance_high_water(self, store: StateStore, now: datetime) -> None:
        with locked(self.paths):
            try:
                state, backup = store.load()
                st = state or backup
                if st and now > datetime.fromisoformat(st["high_water"]):
                    store.save(dict(st, high_water=now.isoformat()))
            except StoreError:
                return                                # the next heavy check will report it
        self._heavy_key = None

    def _record(self, store: StateStore, event: str, detail: dict, now: datetime) -> None:
        """Best effort: an event is written only if the log and state still verify."""
        try:
            with locked(self.paths):
                state, backup = store.load()
                st = state or backup
                head, _, _ = store.audit_verify()
                if not st or st.get("audit_head") != head:
                    return
                new_head = store.audit_append(event, detail, now)
                store.save(dict(st, audit_head=new_head))
            self._heavy_key = None
        except (StoreError, OSError):
            pass

    def _blocked(self, ev: Evaluation, now: datetime) -> Evaluation:
        if ev.reason != self._last_reason:
            self._last_reason = ev.reason
            try:
                priv_raw = self._server_key()
                if priv_raw and ev.reason != "not_installed":
                    self._record(StateStore(self.paths, priv_raw), "licence.blocked", {"reason": ev.reason}, now)
            except StoreError:
                pass
        return ev
