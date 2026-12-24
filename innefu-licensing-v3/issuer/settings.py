"""Issuer settings. Secrets are read from FILES (Docker secrets), never from plain environment values."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _read_secret(path: str | None, name: str, min_len: int) -> str:
    if not path:
        raise RuntimeError(f"{name}: set {name}_FILE to a file that holds the secret")
    value = Path(path).read_text().strip()
    if len(value) < min_len:
        raise RuntimeError(f"{name} must be at least {min_len} characters")
    return value


def owner_database_url() -> tuple[str, str] | None:
    """Owner connection for  issuer-cli init-db  only. Returns (url, app role password) or None."""
    e = os.environ.get
    url = e("ISSUER_OWNER_DATABASE_URL")
    if not url:
        return None
    from urllib.parse import quote
    owner_pw = _read_secret(e("ISSUER_OWNER_DATABASE_PASSWORD_FILE"), "ISSUER_OWNER_DATABASE_PASSWORD", 12)
    app_pw = _read_secret(e("ISSUER_DATABASE_PASSWORD_FILE"), "ISSUER_DATABASE_PASSWORD", 12)
    return url.replace("{password}", quote(owner_pw, safe="")), app_pw


def _bool(v: str | None, default: bool) -> bool:
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    database_url: str = "sqlite:///./issuer.db"
    keystore_path: Path = Path("./issuer-keystore.json")
    key_passphrase: str = field(default="", repr=False)
    jwt_secret: str = field(default="", repr=False)
    audit_key: str = field(default="", repr=False)
    token_minutes: int = 15
    max_licence_days: int = 366
    default_grace_days: int = 15
    max_grace_days: int = 30
    request_ttl_days: int = 7
    lockout_threshold: int = 5               # failures from ONE address lock that user at that address
    lockout_minutes: int = 15
    user_lock_threshold: int = 50            # failures from ALL addresses in an hour lock the user everywhere
    login_rate_per_minute: int = 20          # attempts per client address
    enable_docs: bool = False                # Swagger UI; the test stack switches it on
    manage_schema: bool = True               # False when the issuer connects as the restricted database role
    audit_anchor_path: Path | None = None    # file (ideally copied off this server) that records the chain head
    audit_anchor_hours: float = 24
    min_password_length: int = 12

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        url = e("ISSUER_DATABASE_URL", cls.database_url)
        if e("ISSUER_DATABASE_PASSWORD_FILE"):
            from urllib.parse import quote
            url = url.replace("{password}", quote(_read_secret(e("ISSUER_DATABASE_PASSWORD_FILE"),
                                                               "ISSUER_DATABASE_PASSWORD", 12), safe=""))
        return cls(
            database_url=url,
            keystore_path=Path(e("ISSUER_KEYSTORE_PATH", str(cls.keystore_path))),
            key_passphrase=_read_secret(e("ISSUER_KEY_PASSPHRASE_FILE"), "ISSUER_KEY_PASSPHRASE", 12),
            jwt_secret=_read_secret(e("ISSUER_JWT_SECRET_FILE"), "ISSUER_JWT_SECRET", 32),
            audit_key=_read_secret(e("ISSUER_AUDIT_KEY_FILE"), "ISSUER_AUDIT_KEY", 32),
            token_minutes=int(e("ISSUER_TOKEN_MINUTES", cls.token_minutes)),
            max_licence_days=int(e("ISSUER_MAX_LICENCE_DAYS", cls.max_licence_days)),
            default_grace_days=int(e("ISSUER_DEFAULT_GRACE_DAYS", cls.default_grace_days)),
            request_ttl_days=int(e("ISSUER_REQUEST_TTL_DAYS", cls.request_ttl_days)),
            lockout_threshold=int(e("ISSUER_LOCKOUT_THRESHOLD", cls.lockout_threshold)),
            lockout_minutes=int(e("ISSUER_LOCKOUT_MINUTES", cls.lockout_minutes)),
            user_lock_threshold=int(e("ISSUER_USER_LOCK_THRESHOLD", cls.user_lock_threshold)),
            login_rate_per_minute=int(e("ISSUER_LOGIN_RATE_PER_MINUTE", cls.login_rate_per_minute)),
            enable_docs=_bool(e("ISSUER_ENABLE_DOCS"), cls.enable_docs),
            manage_schema=_bool(e("ISSUER_MANAGE_SCHEMA"), cls.manage_schema),
            audit_anchor_path=Path(e("ISSUER_AUDIT_ANCHOR_FILE")) if e("ISSUER_AUDIT_ANCHOR_FILE") else None,
            audit_anchor_hours=float(e("ISSUER_AUDIT_ANCHOR_HOURS", cls.audit_anchor_hours)),
        )
