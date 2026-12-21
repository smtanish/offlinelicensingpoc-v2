"""The licence decision, made fully offline.

A licence is valid on this server only if ALL of these hold (checked in this order):

  0. code integrity      the release's signed manifest matches the files on disk (release builds)
  1. customer installed  Innefu's signed customer card + the matching private key, generated on this server
  2. licence present     and identical to the one recorded at install (no silent file swap)
  3. state intact        both state copies verify (HMAC) and agree; the audit chain verifies and its head
                         matches the head recorded in the state (no truncated or replaced log)
  4. signature           Ed25519, by an issuer key pinned into this build
  5. customer binding    licence names this customer's id and this customer's key fingerprint
  6. clock               not earlier than the issue date, the latest time this server has seen, the
                         newest protected file, or the time implied by the running process's own
                         monotonic clock (each with a tolerance)
  7. expiry              before expires_at (active) or within the grace days after it (grace)

Installing a licence additionally requires a sequence number >= the installed one (no going back to an
older licence) and fails if the licence has already run out.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from licensing_common.crypto import (CryptoError, b64d, b64e, customer_key_fingerprint, load_x25519_private,
                                     new_install_code, sha256_hex, x25519_private_raw, x25519_public_raw)
from licensing_common.formats import FormatError, Licence, make_bundle, open_bundle, verify_card, verify_licence
from manager.config import Policy
from manager.store import (Paths, StateStore, StoreError, locked, read_customer, read_licence, read_pending,
                           write_customer, write_licence, write_pending)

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
        out = {"state": self.state, "customer": self.customer,
               "expires_at": self.expires_at.isoformat() if self.expires_at else None,
               "products": {k: sorted(v) for k, v in self.products.items()} if self.valid else {}}
        if self.expires_at and self.valid:
            out["days_left"] = max(0, (self.expires_at - now).days)
        if not self.valid:
            out["reason"] = "renewal_required" if self.reason in ("expired", "no_licence") else "licence_problem"
        return out


class Guard:
    def __init__(self, paths: Paths, policy: Policy, licence_keys: dict, now_fn=utcnow, mono_fn=time.monotonic):
        self.paths, self.policy, self.keys = paths, policy, licence_keys
        self.now_fn, self.mono_fn = now_fn, mono_fn
        self.tol = timedelta(minutes=policy.clock_tolerance_minutes)
        self.integrity_problem: str | None = None
        self._wall0, self._mono0 = now_fn(), mono_fn()
        self._heavy_key, self._heavy_at, self._heavy = None, 0.0, None
        self._last_reason: str | None = None

    # ---- customer ------------------------------------------------------------------------------
    def _customer(self):
        """Returns (card, private_raw) or None. Raises StoreError if present but not genuine."""
        data = read_customer(self.paths)
        if data is None:
            return None
        try:
            card = verify_card(data["card"], self.keys)
            priv_raw = b64d(data["private_key"])
            if b64e(x25519_public_raw(load_x25519_private(priv_raw))) != card.public_key:
                raise StoreError("customer_mismatch", "customer key does not match its card")
        except (FormatError, CryptoError):
            raise StoreError("customer_invalid", "customer file is not genuine")
        return card, priv_raw

    # ---- customer key: created here, never leaves this server ------------------------------------
    def create_customer_key(self, rotate: bool = False) -> tuple[str, str]:
        """Generates this customer's key on this server and keeps it as pending until Innefu's signed card
        for it is installed. Returns (public key to register at the portal, short fingerprint).
        Running it again returns the same pending key."""
        now = self.now_fn()
        with locked(self.paths):
            try:
                existing = self._customer()
            except StoreError as e:
                raise InstallError(f"existing customer file is not genuine ({e.code}); contact Innefu support")
            if existing and not rotate:
                raise InstallError("this server already has a customer key; use rotate-key to replace it")
            if rotate and not existing:
                raise InstallError("no customer key to rotate yet; use create-key")
            pending = read_pending(self.paths)
            if pending:
                priv = load_x25519_private(b64d(pending["private_key"]))
            else:
                priv = X25519PrivateKey.generate()
                write_pending(self.paths, b64e(x25519_private_raw(priv)), now.isoformat())
        pub = x25519_public_raw(priv)
        return b64e(pub), customer_key_fingerprint(pub)[:16]

    def install_card(self, card_token: str) -> str:
        """Installs Innefu's signed card for the pending key (first setup or rotation)."""
        now = self.now_fn()
        try:
            card = verify_card(card_token.strip(), self.keys)
        except FormatError as e:
            raise InstallError(f"customer card refused: {e}")
        with locked(self.paths):
            try:
                existing = self._customer()
                pending = read_pending(self.paths)
            except StoreError as e:
                raise InstallError(f"local key files are not genuine ({e.code}); contact Innefu support")
            if existing and card.public_key == existing[0].public_key:
                return f"customer {card.customer_name} already installed with this key"
            if not pending:
                raise InstallError("no key is waiting for a card on this server; run create-key first")
            priv_raw = b64d(pending["private_key"])
            if b64e(x25519_public_raw(load_x25519_private(priv_raw))) != card.public_key:
                raise InstallError("this card is for a different key than the one created on this server")
            self._adopt(card, card_token.strip(), priv_raw, existing, now)
            self.paths.pending.unlink(missing_ok=True)
        return f"customer {card.customer_name} installed (key version {card.key_version})"

    def export_key(self) -> tuple[str, str]:
        """For a second server of the SAME customer, on site: the key and card, encrypted with a fresh one-time
        code. Returns (bundle text, code). The code is shown on screen and never written to disk."""
        cust = self._customer()
        if not cust:
            raise InstallError("no customer key installed on this server")
        card, priv_raw = cust
        data = read_customer(self.paths)
        code = new_install_code()
        store = StateStore(self.paths, priv_raw)
        self._record(store, "customer.key_exported", {"key_version": card.key_version}, now=self.now_fn())
        return make_bundle(data["card"], priv_raw, code), code

    def import_key(self, bundle: str, code: str) -> str:
        """Installs a key exported from another server of the same customer."""
        now = self.now_fn()
        try:
            card, priv_raw, card_token = open_bundle(bundle, code, self.keys)
        except FormatError as e:
            raise InstallError(f"key import refused: {e}")
        with locked(self.paths):
            try:
                existing = self._customer()
            except StoreError as e:
                raise InstallError(f"existing customer file is not genuine ({e.code}); contact Innefu support")
            if existing and card.customer_id != existing[0].customer_id:
                raise InstallError("this server is already set up for a different customer")
            if existing and card.key_version == existing[0].key_version:
                if card.public_key != existing[0].public_key:
                    raise InstallError("conflicting key for the same key version")
                return f"customer {card.customer_name} already installed"
            self._adopt(card, card_token, priv_raw, existing, now)
        return f"customer {card.customer_name} key imported (key version {card.key_version})"

    def _adopt(self, card, card_token: str, priv_raw: bytes, existing, now: datetime) -> None:
        """Makes (card, key) this server's customer key. Caller holds the lock."""
        if existing:
            old_card, old_priv = existing
            if old_card.customer_id != card.customer_id:
                raise InstallError("this server is already set up for a different customer")
            if card.key_version < old_card.key_version:
                raise InstallError("this key is older than the installed customer key")
            self._rekey(StateStore(self.paths, old_priv), StateStore(self.paths, priv_raw))
        write_customer(self.paths, card_token, b64e(priv_raw))
        store = StateStore(self.paths, priv_raw)
        head = store.audit_append("customer.installed", {"customer_id": card.customer_id,
                                                          "key_version": card.key_version}, now)
        state, backup = store.load()
        if state or backup:
            store.save(dict(state or backup, audit_head=head))
        self._heavy_key = None

    def _rekey(self, old: StateStore, new: StateStore) -> None:
        """Customer key rotated: carry the verified state and audit history over to the new key."""
        try:
            state, backup = old.load()
            old.audit_verify()
            entries = old.audit_lines()
        except StoreError as e:
            raise InstallError(f"cannot rotate: local records fail verification ({e.code})")
        self.paths.audit.unlink(missing_ok=True)
        for e in entries:
            new.audit_append(e["event"], e["detail"], datetime.fromisoformat(e["ts"]))
        if state or backup:
            new.save(dict(state or backup, audit_head=new.audit_verify()[0]))

    # ---- licence install -------------------------------------------------------------------------
    def _check_binding(self, lic: Licence, card) -> None:
        if lic.customer_id != card.customer_id or lic.customer_key_fp != card.fingerprint:
            raise FormatError("licence belongs to a different customer or customer key")

    def install_licence(self, token: str) -> str:
        now = self.now_fn()
        try:
            cust = self._customer()
        except StoreError as e:
            raise InstallError(f"customer file is not genuine ({e.code})")
        if not cust:
            raise InstallError("set up the customer key first (create-key, then install-card)")
        card, priv_raw = cust
        try:
            lic = verify_licence(token, self.keys)
            self._check_binding(lic, card)
        except FormatError as e:
            raise InstallError(f"licence refused: {e}")
        sha = sha256_hex(token.strip().encode())
        store = StateStore(self.paths, priv_raw)
        with locked(self.paths):
            try:
                state, backup = store.load()
                store.audit_verify()
            except StoreError as e:
                raise InstallError(f"local records fail verification ({e.code}); contact Innefu support")
            prior = state or backup
            if prior:
                if lic.seq < prior["seq"]:
                    raise InstallError(f"licence #{lic.seq} is older than the installed licence #{prior['seq']}")
                if lic.seq == prior["seq"] and sha != prior["licence_sha256"]:
                    raise InstallError("a different licence with the same sequence number is installed")
            hw = datetime.fromisoformat(prior["high_water"]) if prior else None
            newest = store.newest_mtime()
            if now < lic.issued_at - self.tol:
                raise InstallError("system clock is earlier than the licence issue date")
            if (hw and now < hw - self.tol) or (newest and now < newest - self.tol):
                raise InstallError("system clock is earlier than a time this server has already seen")
            if now >= lic.expires_at + timedelta(days=lic.grace_days):
                raise InstallError("this licence has already expired")
            write_licence(self.paths, token)
            head = store.audit_append("licence.installed", {"licence_id": lic.licence_id, "seq": lic.seq,
                                                            "expires_at": lic.expires_at.isoformat()}, now)
            store.save({"licence_sha256": sha, "seq": lic.seq, "licence_id": lic.licence_id,
                        "customer_id": card.customer_id, "high_water": max(now, hw or now).isoformat(),
                        "installed_at": now.isoformat(), "audit_head": head})
        self._heavy_key = None
        return (f"licence #{lic.seq} installed for {lic.customer_name}: "
                f"{', '.join(f'{p}({len(f)} features)' for p, f in lic.products.items())}, "
                f"valid until {lic.expires_at:%Y-%m-%d}")

    # ---- evaluation (every request) -------------------------------------------------------------
    def _file_signature(self) -> tuple:
        sig = []
        for p in (self.paths.customer, self.paths.licence, self.paths.state, self.paths.backup, self.paths.audit):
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
        cust = self._customer()
        if not cust:
            raise StoreError("not_installed", "customer key and card not installed")
        card, priv_raw = cust
        token = read_licence(self.paths)
        if token is None:
            raise StoreError("no_licence", "no licence installed")
        store = StateStore(self.paths, priv_raw)
        with locked(self.paths):
            state, backup = store.load()
            head, _, _ = store.audit_verify()
            if state is None and backup is None:
                raise StoreError("state_missing", "licence present but its state records are gone")
            if state and backup and any(state[k] != backup[k] for k in ("licence_sha256", "seq", "customer_id")):
                raise StoreError("state_mismatch", "the two state copies disagree")
            if state is None or backup is None:          # one copy lost: repair it from the other
                store.save(state or backup)
            st = state or backup
            if state and backup and backup["high_water"] > state["high_water"]:
                st = backup
        if sha256_hex(token.encode()) != st["licence_sha256"]:
            raise StoreError("licence_file_changed", "the licence file is not the one that was installed")
        if st.get("audit_head") != head:
            raise StoreError("audit_mismatch", "audit log does not match the state (truncated or replaced)")
        try:
            lic = verify_licence(token, self.keys)
            self._check_binding(lic, card)
        except FormatError as e:
            raise StoreError("licence_invalid", str(e))
        self._heavy = (card, priv_raw, lic, st, store)
        self._heavy_key, self._heavy_at = self._file_signature(), self.mono_fn()
        return self._heavy

    def evaluate(self) -> Evaluation:
        now = self.now_fn()
        if self.integrity_problem:
            return self._blocked(Evaluation("invalid", "code_integrity", self.integrity_problem), now)
        try:
            card, priv_raw, lic, st, store = self._heavy_checks()
        except StoreError as e:
            state = "not_installed" if e.code in ("not_installed",) else "invalid"
            return self._blocked(Evaluation(state, e.code, str(e)), now)

        base = dict(customer=lic.customer_name, licence_id=lic.licence_id, seq=lic.seq,
                    expires_at=lic.expires_at, grace_until=lic.expires_at + timedelta(days=lic.grace_days))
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
                cust = self._customer()
                if cust and ev.reason not in ("not_installed",):
                    self._record(StateStore(self.paths, cust[1]), "licence.blocked", {"reason": ev.reason}, now)
            except StoreError:
                pass
        return ev
