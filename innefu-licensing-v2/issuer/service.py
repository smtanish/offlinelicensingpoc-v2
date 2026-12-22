"""Business rules of the issuer. The API layer only authenticates and calls these.

Rules enforced here (not in the UI):
  * A licence is signed only after a SECOND person approves the request (maker-checker).
  * A customer's key is replaced only after a SECOND person approves the change (later licences bind to it).
  * Requested products and features must exist in the catalogue.
  * Validity is capped (max_licence_days); grace is capped (max_grace_days).
  * Each customer's licences carry a strictly rising sequence number, so a client can refuse an older one.
  * Customer keys are generated on the client server. The issuer only ever receives the public half
    and signs a customer card for it; it never sees a private key.
  * Every change writes an audit entry in the same transaction.
"""
from __future__ import annotations

import re
import uuid
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from issuer import audit
from issuer.db import Customer, IssuedLicence, KeyChangeRequest, LicenceRequest, Product, User, utcnow
from issuer.keystore import Keystore
from issuer.passwords import hash_password, password_problem
from issuer.settings import Settings
from licensing_common.crypto import CryptoError, b64d, b64e, customer_key_fingerprint
from licensing_common.formats import NAME_RE, CustomerCard, Licence, sign_card, sign_licence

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


# ---- customers ----------------------------------------------------------------------------------
def _check_public_key(db: Session, public_key: str, exclude_customer: str | None = None) -> tuple[str, str]:
    """Accepts a customer's X25519 public key (base64url, 32 bytes). Returns (normalised key, fingerprint)."""
    try:
        raw = b64d((public_key or "").strip())
        if len(raw) != 32:
            raise CryptoError("wrong length")
        pub = X25519PublicKey.from_public_bytes(raw)
        X25519PrivateKey.generate().exchange(pub)      # refuses all-zero and other low-order points
    except (CryptoError, ValueError):
        raise RuleError("public_key must be the 43-character key shown by  licence-manager create-key")
    fp = customer_key_fingerprint(raw)
    q = select(Customer).where(Customer.key_fp == fp)
    other = db.execute(q).scalar_one_or_none()
    if other and other.id != exclude_customer:
        raise RuleError("this public key is already registered to a customer", 409)
    return b64e(raw), fp


def _sign_card(ks: Keystore, c: Customer) -> str:
    card = CustomerCard(customer_id=c.id, customer_name=c.name, public_key=c.public_key,
                        key_version=c.key_version, issued_at=utcnow(), kid=ks.active_kid)
    return sign_card(card, ks.signing_key)


def create_customer(db: Session, s: Settings, ks: Keystore, actor: User, name: str, public_key: str) -> Customer:
    name = " ".join(name.split())
    if not 2 <= len(name) <= 120:
        raise RuleError("customer name: 2-120 characters")
    if db.execute(select(Customer).where(func.lower(Customer.name) == name.lower())).scalar_one_or_none():
        raise RuleError("a customer with that name exists", 409)
    key, fp = _check_public_key(db, public_key)
    c = Customer(id=str(uuid.uuid4()), name=name, public_key=key, key_fp=fp, key_version=1, active=True,
                 created_by=actor.id)
    c.card = _sign_card(ks, c)
    db.add(c)
    db.flush()
    _audit(db, s, actor, "customer.created", c.id, name=name, key_fp=fp)
    return c


def request_key_change(db: Session, s: Settings, actor: User, customer_id: str, public_key: str,
                       note: str = "") -> KeyChangeRequest:
    """Asks to replace a customer's key (e.g. their server was rebuilt). Nothing changes until a SECOND person
    approves it, because every later licence binds to the new key."""
    c = db.get(Customer, customer_id)
    if not c or not c.active:
        raise RuleError("no such customer", 404)
    key, fp = _check_public_key(db, public_key, exclude_customer=c.id)
    if fp == c.key_fp:
        raise RuleError("that is already the customer's current key", 409)
    k = KeyChangeRequest(customer_id=c.id, public_key=key, key_fp=fp, note=note[:500], requested_by=actor.id)
    db.add(k)
    db.flush()
    _audit(db, s, actor, "key_change.requested", k.id, customer=c.name, old_fp=c.key_fp, new_fp=fp)
    return k


def _pending_key_change(db: Session, s: Settings, change_id: str) -> KeyChangeRequest:
    k = db.get(KeyChangeRequest, change_id, with_for_update=True)
    if not k:
        raise RuleError("no such key change", 404)
    if k.status != "pending":
        raise RuleError(f"key change is already {k.status}", 409)
    if utcnow() - k.requested_at > timedelta(days=s.request_ttl_days):
        raise RuleError(f"key change is older than {s.request_ttl_days} days; raise a new one", 409)
    return k


def approve_key_change(db: Session, s: Settings, ks: Keystore, actor: User, change_id: str,
                       note: str = "") -> Customer:
    k = _pending_key_change(db, s, change_id)
    if k.requested_by == actor.id:
        raise RuleError("you cannot approve your own key change: a second person must approve", 403)
    requester = _active_requester(db, k.requested_by)
    c = db.get(Customer, k.customer_id, with_for_update=True)
    if not c or not c.active:
        raise RuleError("customer is inactive", 409)
    key, fp = _check_public_key(db, k.public_key, exclude_customer=c.id)   # still unused by anyone else?
    old_fp = c.key_fp
    c.public_key, c.key_fp, c.key_version = key, fp, c.key_version + 1
    c.card = _sign_card(ks, c)
    k.status, k.decided_by, k.decided_at, k.decision_note = "approved", actor.id, utcnow(), note[:500]
    _audit(db, s, actor, "customer.key_rotated", c.id, change=k.id, old_fp=old_fp, new_fp=fp,
           version=c.key_version, requested_by=requester.username)
    return c


def reject_key_change(db: Session, s: Settings, actor: User, change_id: str, note: str = "") -> KeyChangeRequest:
    k = _pending_key_change(db, s, change_id)
    k.status, k.decided_by, k.decided_at, k.decision_note = "rejected", actor.id, utcnow(), note[:500]
    _audit(db, s, actor, "key_change.rejected", k.id, note=note[:200])
    return k


# ---- requests and approval ------------------------------------------------------------------------
def create_request(db: Session, s: Settings, actor: User, customer_id: str, kind: str,
                   items: dict[str, list[str]], valid_days: int, grace_days: int | None, note: str) -> LicenceRequest:
    c = db.get(Customer, customer_id)
    if not c or not c.active:
        raise RuleError("no such customer", 404)
    if kind not in ("new", "renewal"):
        raise RuleError("kind must be 'new' or 'renewal'")
    if not 1 <= valid_days <= s.max_licence_days:
        raise RuleError(f"valid_days must be between 1 and {s.max_licence_days}")
    grace = s.default_grace_days if grace_days is None else grace_days
    if not 0 <= grace <= s.max_grace_days:
        raise RuleError(f"grace_days must be between 0 and {s.max_grace_days}")
    r = LicenceRequest(customer_id=c.id, kind=kind, items=_check_items(db, items), valid_days=valid_days,
                       grace_days=grace, note=note[:500], requested_by=actor.id)
    db.add(r)
    db.flush()
    _audit(db, s, actor, "request.created", r.id, customer=c.name, kind=kind, items=r.items,
           valid_days=valid_days, grace_days=grace)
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
    customer = db.get(Customer, r.customer_id, with_for_update=True)      # serialises seq allocation
    if not customer or not customer.active:
        raise RuleError("customer is inactive", 409)
    items = _check_items(db, r.items)                                    # catalogue may have changed
    requester = _active_requester(db, r.requested_by)

    now = utcnow()
    last = db.execute(select(IssuedLicence).where(IssuedLicence.customer_id == customer.id)
                      .order_by(IssuedLicence.seq.desc()).limit(1)).scalar_one_or_none()
    seq = (last.seq + 1) if last else 1
    # A renewal paid before expiry continues from the old expiry date instead of cutting days off.
    start = max(now, last.expires_at) if (r.kind == "renewal" and last) else now
    lic = Licence(licence_id=str(uuid.uuid4()), customer_id=customer.id, customer_name=customer.name,
                  customer_key_fp=customer.key_fp, seq=seq, products=items, issued_at=now, not_before=now,
                  expires_at=start + timedelta(days=r.valid_days), grace_days=r.grace_days, kid=ks.active_kid,
                  request_id=r.id, issued_by=requester.username, approved_by=actor.username)
    token = sign_licence(lic, ks.signing_key)
    row = IssuedLicence(id=lic.licence_id, customer_id=customer.id, request_id=r.id, seq=seq, token=token,
                        kid=lic.kid, products=items, issued_at=now, expires_at=lic.expires_at,
                        requested_by=r.requested_by, approved_by=actor.id)
    r.status, r.decided_by, r.decided_at, r.decision_note = "approved", actor.id, now, note[:500]
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        raise RuleError("another licence was issued for this customer at the same moment; retry", 409)
    _audit(db, s, actor, "licence.issued", lic.licence_id, request=r.id, customer=customer.name, seq=seq,
           products=items, expires_at=lic.expires_at.isoformat(), requested_by=requester.username,
           key_fp=customer.key_fp)
    return row


def can_download(user: User, lic: IssuedLicence) -> bool:
    return "admin" in user.role_set or user.id in (lic.requested_by, lic.approved_by)
