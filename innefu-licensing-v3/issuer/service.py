"""Business rules of the issuer. The API layer only authenticates and calls these.

Rules enforced here (not in the UI):
  * A licence is signed only after a SECOND person approves the request (maker-checker).
  * One licence works on one server. A server is registered with the request its own licence manager made: a
    public key and hashes of its machine identifiers. The issuer never sees a private key or a raw identifier.
  * One machine can be registered only once, across all customers.
  * A server's machine is replaced only after a SECOND person approves it. The licence that is still running is
    then re-issued for the new machine with the same end date.
  * Requested products and features must exist in the catalogue.
  * Validity is capped (max_licence_days); grace is capped (max_grace_days).
  * Each server's licences carry a strictly rising sequence number, so a server can refuse an older one.
  * Every change writes an audit entry in the same transaction.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from issuer import audit
from issuer.db import (Customer, IssuedLicence, LicenceRequest, Product, Server, ServerChangeRequest, User,
                       utcnow)
from issuer.keystore import Keystore
from issuer.passwords import hash_password, password_problem
from issuer.settings import Settings
from licensing_common.crypto import b64d
from licensing_common.formats import (NAME_RE, FormatError, Licence, ServerBinding, ServerIdentity,
                                      read_server_request, sign_licence, threshold_for)

ROLES = {"admin", "rep", "approver"}
USERNAME_RE = r"^[a-z][a-z0-9._-]{2,63}$"


class RuleError(Exception):
    """A request breaks a business rule. `status` is the HTTP status the API should use."""
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _is_code(text: str) -> bool:
    return re.fullmatch(NAME_RE, text) is not None      # not re.match: "$" would let a trailing line break through


def _audit(db: Session, s: Settings, actor: User | str, action: str, target: str = "", **detail) -> None:
    name = actor.username if isinstance(actor, User) else actor
    audit.append(db, s.audit_key.encode(), name, action, target, detail)


# ---- users --------------------------------------------------------------------------------------
def create_user(db: Session, s: Settings, actor: User | str, username: str, password: str,
                roles: set[str]) -> User:
    username = username.strip().lower()
    if not re.fullmatch(USERNAME_RE, username):
        raise RuleError("username: 3-64 chars, lower case letters, digits, . _ -")
    if not roles or not roles <= ROLES:
        raise RuleError(f"roles must be a non-empty subset of {sorted(ROLES)}")
    if problem := password_problem(password, username, s.min_password_length):
        raise RuleError(problem)
    if db.execute(select(User).where(User.username == username)).scalar_one_or_none():
        raise RuleError("username already exists", 409)
    user = User(username=username, password_hash=hash_password(password), roles=",".join(sorted(roles)))
    db.add(user)
    db.flush()
    _audit(db, s, actor, "user.created", user.id, username=username, roles=sorted(roles))
    return user


def set_user_active(db: Session, s: Settings, actor: User, user_id: str, active: bool) -> User:
    user = db.get(User, user_id)
    if not user:
        raise RuleError("no such user", 404)
    if user.id == actor.id and not active:
        raise RuleError("you cannot disable yourself")
    user.active = active
    user.token_version += 1                      # existing tokens stop working at once
    _audit(db, s, actor, "user.enabled" if active else "user.disabled", user.id, username=user.username)
    return user


def change_password(db: Session, s: Settings, actor: User, user_id: str, new_password: str) -> None:
    user = db.get(User, user_id)
    if not user:
        raise RuleError("no such user", 404)
    if user.id != actor.id and "admin" not in actor.role_set:
        raise RuleError("only an admin can change another user's password", 403)
    if problem := password_problem(new_password, user.username, s.min_password_length):
        raise RuleError(problem)
    user.password_hash = hash_password(new_password)
    user.token_version += 1
    user.lock_reset_at = utcnow()               # also lifts any lockout
    _audit(db, s, actor, "user.password_changed", user.id, username=user.username)


def sign_out(db: Session, s: Settings, user: User) -> None:
    user.token_version += 1                      # ends every token the user holds
    _audit(db, s, user, "auth.logout", user.id)


def _active_requester(db: Session, user_id: str) -> User:
    """A request raised by someone who has since been disabled must not go through."""
    user = db.get(User, user_id)
    if not user.active:
        raise RuleError("the person who raised this has been disabled; someone else must raise it again", 409)
    return user


# ---- catalogue ----------------------------------------------------------------------------------
def upsert_product(db: Session, s: Settings, actor: User | str, code: str, name: str, features: list[str]) -> Product:
    name = " ".join(name.split())
    if not name:
        raise RuleError("product name must not be empty")
    if not _is_code(code):
        raise RuleError("product code: 2-40 chars, lower case, digits, _ -")
    if not features or len(set(features)) != len(features) or not all(map(_is_code, features)):
        raise RuleError("features: non-empty list of unique codes (lower case, digits, _ -)")
    p = db.get(Product, code)
    if p:
        p.name, p.features, p.active = name, list(features), True
    else:
        p = Product(code=code, name=name, features=list(features))
        db.add(p)
    db.flush()
    _audit(db, s, actor, "product.saved", code, features=list(features))
    return p


def _check_items(db: Session, items: dict[str, list[str]]) -> dict[str, list[str]]:
    if not items or len(items) > 32:
        raise RuleError("request between 1 and 32 products")
    clean = {}
    for code, feats in items.items():
        p = db.get(Product, code)
        if not p or not p.active:
            raise RuleError(f"unknown product {code!r}")
        if not feats:
            raise RuleError(f"pick at least one feature for {code!r}")
        unknown = set(feats) - set(p.features)
        if unknown:
            raise RuleError(f"{code!r} has no feature(s) {sorted(unknown)}")
        clean[code] = sorted(set(feats))
    return clean


# ---- customers and their servers ------------------------------------------------------------------
def create_customer(db: Session, s: Settings, actor: User, name: str) -> Customer:
    name = " ".join(name.split())
    if not 2 <= len(name) <= 120:
        raise RuleError("customer name: 2-120 characters")
    if db.execute(select(Customer).where(func.lower(Customer.name) == name.lower())).scalar_one_or_none():
        raise RuleError("a customer with that name exists", 409)
    c = Customer(name=name, created_by=actor.id)
    db.add(c)
    db.flush()
    _audit(db, s, actor, "customer.created", c.id, name=name)
    return c


def _read_identity(db: Session, request: str, replacing: str | None = None) -> ServerIdentity:
    """Reads a server request and refuses a key or a machine that is already registered.
    `replacing`: the server being replaced; its own machine may appear again (e.g. a new network card)."""
    try:
        ident = read_server_request(request)
        X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(b64d(ident.public_key)))
    except FormatError as e:
        raise RuleError(f"{e}. Copy the whole line that  licence-manager register-server  prints")
    except ValueError:                                 # all-zero and other low-order keys
        raise RuleError("the server request holds an unusable key")
    if db.execute(select(Server).where(Server.key_fp == ident.key_fp)).scalar_one_or_none():
        raise RuleError("this server request has already been used", 409)
    same = db.execute(select(Server).where(Server.anchor_hash == ident.components[ident.anchor],
                                           Server.active.is_(True))).scalar_one_or_none()
    if same and same.id != replacing:
        raise RuleError(f"this machine is already registered as server {same.name!r}", 409)
    return ident


def _server(db: Session, server_id: str, lock: bool = False) -> Server:
    srv = db.get(Server, server_id, with_for_update=True) if lock else db.get(Server, server_id)
    if not srv or not srv.active or not db.get(Customer, srv.customer_id).active:
        raise RuleError("no such active server", 404)
    return srv


def register_server(db: Session, s: Settings, actor: User, customer_id: str, name: str, request: str) -> Server:
    """Adds a server to a customer. It gives no rights yet: a licence for it needs a second person."""
    c = db.get(Customer, customer_id)
    if not c or not c.active:
        raise RuleError("no such customer", 404)
    name = " ".join(name.split())
    if not 2 <= len(name) <= 80:
        raise RuleError("server name: 2-80 characters")
    if db.execute(select(Server).where(Server.customer_id == c.id,
                                       func.lower(Server.name) == name.lower())).scalar_one_or_none():
        raise RuleError("this customer already has a server with that name", 409)
    ident = _read_identity(db, request)
    srv = Server(customer_id=c.id, name=name, public_key=ident.public_key, key_fp=ident.key_fp, anchor=ident.anchor,
                 anchor_hash=ident.components[ident.anchor], components=dict(ident.components), created_by=actor.id)
    db.add(srv)
    db.flush()
    _audit(db, s, actor, "server.registered", srv.id, customer=c.name, name=name, key_fp=srv.key_fp,
           identifiers=sorted(srv.components), check_code=ident.check_code)
    return srv


def retire_server(db: Session, s: Settings, actor: User, server_id: str) -> Server:
    """No more licences for this server. A licence already installed there runs until it ends: it is offline."""
    srv = _server(db, server_id, lock=True)
    srv.active = False
    _audit(db, s, actor, "server.retired", srv.id, name=srv.name)
    return srv


def request_server_change(db: Session, s: Settings, actor: User, server_id: str, request: str,
                          note: str = "") -> ServerChangeRequest:
    """Asks to move a server's registration to another machine or key (hardware replaced, server rebuilt, key
    leaked). Nothing changes until a SECOND person approves it, because later licences bind to the new one."""
    srv = _server(db, server_id)
    ident = _read_identity(db, request, replacing=srv.id)
    k = ServerChangeRequest(server_id=srv.id, public_key=ident.public_key, key_fp=ident.key_fp, anchor=ident.anchor,
                            components=dict(ident.components), note=note[:500], requested_by=actor.id)
    db.add(k)
    db.flush()
    _audit(db, s, actor, "server_change.requested", k.id, server=srv.id, name=srv.name,
           changed=changed_identifiers(srv, k), check_code=ident.check_code)
    return k


def changed_identifiers(srv: Server, k: ServerChangeRequest) -> list[str]:
    """What the approver needs to see: all of them changed means a different machine."""
    return sorted(n for n in set(srv.components) | set(k.components) if srv.components.get(n) != k.components.get(n))


def _pending_server_change(db: Session, s: Settings, change_id: str) -> ServerChangeRequest:
    k = db.get(ServerChangeRequest, change_id, with_for_update=True)
    if not k:
        raise RuleError("no such server change", 404)
    if k.status != "pending":
        raise RuleError(f"server change is already {k.status}", 409)
    if utcnow() - k.requested_at > timedelta(days=s.request_ttl_days):
        raise RuleError(f"server change is older than {s.request_ttl_days} days; raise a new one", 409)
    return k


def approve_server_change(db: Session, s: Settings, ks: Keystore, actor: User, change_id: str,
                          note: str = "") -> tuple[Server, IssuedLicence | None]:
    """Moves the registration, and re-issues the licence that is still running for the new machine. Same
    products, same end date: replacing a machine gives nobody extra time."""
    k = _pending_server_change(db, s, change_id)
    if k.requested_by == actor.id:
        raise RuleError("you cannot approve your own server change: a second person must approve", 403)
    requester = _active_requester(db, k.requested_by)
    srv = _server(db, k.server_id, lock=True)
    ident = ServerIdentity(public_key=k.public_key, anchor=k.anchor, components=k.components)
    if db.execute(select(Server).where(Server.key_fp == k.key_fp)).scalar_one_or_none():
        raise RuleError("this server request has already been used", 409)
    same = db.execute(select(Server).where(Server.anchor_hash == ident.components[ident.anchor],
                                           Server.active.is_(True), Server.id != srv.id)).scalar_one_or_none()
    if same:
        raise RuleError(f"this machine is already registered as server {same.name!r}", 409)
    changed = changed_identifiers(srv, k)
    now = utcnow()
    srv.public_key, srv.key_fp, srv.anchor = k.public_key, k.key_fp, k.anchor
    srv.anchor_hash, srv.components, srv.version = k.components[k.anchor], dict(k.components), srv.version + 1
    k.status, k.decided_by, k.decided_at, k.decision_note = "approved", actor.id, now, note[:500]
    _audit(db, s, actor, "server.replaced", srv.id, change=k.id, name=srv.name, changed=changed,
           version=srv.version, requested_by=requester.username)
    last = _last_licence(db, srv.id)
    if last is None or last.expires_at <= now:
        return srv, None
    old = db.get(LicenceRequest, last.request_id)
    r = LicenceRequest(server_id=srv.id, kind="replacement", items=last.products, valid_days=old.valid_days,
                       grace_days=old.grace_days, note=f"server change {k.id}", status="approved",
                       requested_by=k.requested_by, decided_by=actor.id, decided_at=now)
    db.add(r)
    db.flush()
    return srv, _issue(db, s, ks, actor, requester, srv, r, last.products, last.expires_at, last)


def reject_server_change(db: Session, s: Settings, actor: User, change_id: str, note: str = "") -> ServerChangeRequest:
    k = _pending_server_change(db, s, change_id)
    k.status, k.decided_by, k.decided_at, k.decision_note = "rejected", actor.id, utcnow(), note[:500]
    _audit(db, s, actor, "server_change.rejected", k.id, note=note[:200])
    return k


# ---- requests and approval ------------------------------------------------------------------------
def _last_licence(db: Session, server_id: str) -> IssuedLicence | None:
    return db.execute(select(IssuedLicence).where(IssuedLicence.server_id == server_id)
                      .order_by(IssuedLicence.seq.desc()).limit(1)).scalar_one_or_none()


def create_request(db: Session, s: Settings, actor: User, server_id: str, kind: str,
                   items: dict[str, list[str]], valid_days: int, grace_days: int | None, note: str) -> LicenceRequest:
    srv = _server(db, server_id)
    if kind not in ("new", "renewal"):
        raise RuleError("kind must be 'new' or 'renewal'")
    if not 1 <= valid_days <= s.max_licence_days:
        raise RuleError(f"valid_days must be between 1 and {s.max_licence_days}")
    grace = s.default_grace_days if grace_days is None else grace_days
    if not 0 <= grace <= s.max_grace_days:
        raise RuleError(f"grace_days must be between 0 and {s.max_grace_days}")
    r = LicenceRequest(server_id=srv.id, kind=kind, items=_check_items(db, items), valid_days=valid_days,
                       grace_days=grace, note=note[:500], requested_by=actor.id)
    db.add(r)
    db.flush()
    _audit(db, s, actor, "request.created", r.id, server=srv.id, name=srv.name, kind=kind,
           items=r.items, valid_days=valid_days, grace_days=grace)
    return r


def _pending(db: Session, s: Settings, request_id: str) -> LicenceRequest:
    r = db.get(LicenceRequest, request_id, with_for_update=True)
    if not r:
        raise RuleError("no such request", 404)
    if r.status != "pending":
        raise RuleError(f"request is already {r.status}", 409)
    if utcnow() - r.requested_at > timedelta(days=s.request_ttl_days):
        raise RuleError(f"request is older than {s.request_ttl_days} days; raise a new one", 409)
    return r


def reject_request(db: Session, s: Settings, actor: User, request_id: str, note: str) -> LicenceRequest:
    r = _pending(db, s, request_id)
    r.status, r.decided_by, r.decided_at, r.decision_note = "rejected", actor.id, utcnow(), note[:500]
    _audit(db, s, actor, "request.rejected", r.id, note=note[:200])
    return r


def approve_request(db: Session, s: Settings, ks: Keystore, actor: User, request_id: str, note: str) -> IssuedLicence:
    r = _pending(db, s, request_id)
    if r.requested_by == actor.id:
        raise RuleError("you cannot approve your own request: a second person must approve", 403)
    srv = _server(db, r.server_id, lock=True)                            # serialises seq allocation
    items = _check_items(db, r.items)                                    # catalogue may have changed
    requester = _active_requester(db, r.requested_by)
    now, last = utcnow(), _last_licence(db, srv.id)
    # A renewal paid before expiry continues from the old expiry date instead of cutting days off.
    start = max(now, last.expires_at) if (r.kind == "renewal" and last) else now
    r.status, r.decided_by, r.decided_at, r.decision_note = "approved", actor.id, now, note[:500]
    return _issue(db, s, ks, actor, requester, srv, r, items, start + timedelta(days=r.valid_days), last)


def _issue(db: Session, s: Settings, ks: Keystore, approver: User, requester: User, srv: Server, r: LicenceRequest,
           items: dict[str, list[str]], expires_at: datetime, last: IssuedLicence | None) -> IssuedLicence:
    """Signs and records a licence. The caller has checked the two people and holds the server's row lock."""
    customer, now = db.get(Customer, srv.customer_id), utcnow()
    seq = (last.seq + 1) if last else 1
    binding = ServerBinding(server_id=srv.id, name=srv.name, key_fp=srv.key_fp, anchor=srv.anchor,
                            components=srv.components, threshold=threshold_for(len(srv.components)))
    lic = Licence(licence_id=str(uuid.uuid4()), customer_id=customer.id, customer_name=customer.name,
                  server=binding, seq=seq, products=items, issued_at=now, not_before=now, expires_at=expires_at,
                  grace_days=r.grace_days, kid=ks.active_kid, request_id=r.id, issued_by=requester.username,
                  approved_by=approver.username)
    row = IssuedLicence(id=lic.licence_id, customer_id=customer.id, server_id=srv.id, request_id=r.id, seq=seq,
                        token=sign_licence(lic, ks.signing_key), kid=lic.kid, products=items, issued_at=now,
                        expires_at=lic.expires_at, requested_by=requester.id, approved_by=approver.id)
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        raise RuleError("another licence was issued for this server at the same moment; retry", 409)
    _audit(db, s, approver, "licence.issued", lic.licence_id, request=r.id, kind=r.kind, customer=customer.name,
           server=srv.id, server_name=srv.name, seq=seq, products=items, expires_at=lic.expires_at.isoformat(),
           requested_by=requester.username, key_fp=srv.key_fp)
    return row


def can_download(user: User, lic: IssuedLicence) -> bool:
    return "admin" in user.role_set or user.id in (lic.requested_by, lic.approved_by)
