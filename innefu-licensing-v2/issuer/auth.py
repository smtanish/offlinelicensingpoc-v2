"""Login, access tokens and role checks.

Access tokens are short-lived JWTs (HS256) carrying the user id and a token_version. Disabling a user,
changing their password or logging out bumps token_version, which kills every token they hold.
"""
from __future__ import annotations

import uuid
from datetime import timedelta

import jwt
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from issuer import audit
from issuer.db import LoginAttempt, User, utcnow
from issuer.passwords import DUMMY_HASH, verify_password
from issuer.settings import Settings

ISSUER, AUDIENCE = "innefu-issuer", "innefu-portal"


class AuthError(Exception):
    def __init__(self, message: str, status: int = 401):
        super().__init__(message)
        self.status = status


def _count(db: Session, *conds) -> int:
    return db.execute(select(func.count()).select_from(LoginAttempt).where(*conds)).scalar_one()


def check_credentials(db: Session, s: Settings, username: str, password: str, client: str) -> User:
    """Checks a username and password. Limits, all counted in the database:
      * more than login_rate_per_minute attempts from one address in a minute -> 429
      * lockout_threshold failures for a user FROM ONE ADDRESS within lockout_minutes -> that user is locked at
        that address only, so a stranger cannot lock a real rep out of the office
      * user_lock_threshold failures for a user from ALL addresses within an hour -> locked everywhere
    A locked user gets the same answer as a wrong password.

    The attempt is saved as a failure BEFORE the password is checked and corrected afterwards. Attempts sent at
    the same moment therefore see each other and cannot outrun the limits. Commits its own work."""
    username = (username or "").strip().lower()[:64]
    client = (client or "-")[:64]
    now = utcnow()
    db.execute(delete(LoginAttempt).where(LoginAttempt.ts < now - timedelta(days=1)))
    mine = LoginAttempt(ts=now, username=username, address=client, ok=False)
    db.add(mine)
    db.commit()
    others = LoginAttempt.id != mine.id

    if _count(db, others, LoginAttempt.address == client,
              LoginAttempt.ts >= now - timedelta(minutes=1)) >= s.login_rate_per_minute:
        db.delete(mine)                                  # turned away unchecked, so not a failed guess
        db.commit()
        raise AuthError("too many attempts, wait a minute", 429)

    def fail(user_id: str, why: str, **extra) -> None:
        audit.append(db, s.audit_key.encode(), username or "-", "auth.failed", user_id, {"client": client, "why": why, **extra})
        db.commit()
        raise AuthError("invalid username or password")

    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if user is None:
        verify_password(password, DUMMY_HASH)            # same cost as a real check
        fail("", "unknown")
    forgiven = [LoginAttempt.ts > user.lock_reset_at] if user.lock_reset_at else []
    last_ok = db.execute(select(func.max(LoginAttempt.ts)).where(
        LoginAttempt.username == username, LoginAttempt.address == client, LoginAttempt.ok.is_(True))).scalar_one()
    pair_since = max(t for t in (now - timedelta(minutes=s.lockout_minutes), last_ok) if t is not None)
    pair_fails = _count(db, others, LoginAttempt.username == username, LoginAttempt.address == client,
                        LoginAttempt.ok.is_(False), LoginAttempt.ts > pair_since, *forgiven)
    all_fails = _count(db, others, LoginAttempt.username == username, LoginAttempt.ok.is_(False),
                       LoginAttempt.ts > now - timedelta(hours=1), *forgiven)
    db.commit()                                          # hold no database lock during the slow password check
    if pair_fails >= s.lockout_threshold or all_fails >= s.user_lock_threshold:
        verify_password(password, DUMMY_HASH)
        fail(user.id, "locked", scope="address" if pair_fails >= s.lockout_threshold else "everywhere")
    if not verify_password(password, user.password_hash) or not user.active:
        fail(user.id, "password" if user.active else "disabled")
    db.delete(mine)
    db.add(LoginAttempt(ts=now, username=username, address=client, ok=True))
    db.commit()
    return user


def login(db: Session, s: Settings, username: str, password: str, client: str) -> tuple[User, str]:
    user = check_credentials(db, s, username, password, client)
    audit.append(db, s.audit_key.encode(), user.username, "auth.login", user.id, {"client": (client or "-")[:64]})
    return user, issue_token(s, user)


def issue_token(s: Settings, user: User) -> str:
    now = utcnow()
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": user.id, "tv": user.token_version,
              "roles": sorted(user.role_set), "iat": now, "nbf": now,
              "exp": now + timedelta(minutes=s.token_minutes), "jti": str(uuid.uuid4())}
    return jwt.encode(claims, s.jwt_secret, algorithm="HS256")


def user_from_token(db: Session, s: Settings, token: str) -> User:
    try:
        claims = jwt.decode(token, s.jwt_secret, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER,
                            options={"require": ["exp", "iat", "nbf", "sub", "tv", "aud", "iss"]})
    except jwt.PyJWTError:
        raise AuthError("invalid or expired token")
    user = db.get(User, claims["sub"])
    if not user or not user.active or user.token_version != claims["tv"]:
        raise AuthError("invalid or expired token")
    return user          # roles come from the database, not from the token
