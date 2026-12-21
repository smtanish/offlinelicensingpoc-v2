"""Password hashing with scrypt (memory-hard), stored as  scrypt$N$r$p$salt$hash."""
from __future__ import annotations

import hashlib
import hmac
import os

from licensing_common.crypto import b64d, b64e

N, R, P = 2 ** 15, 8, 1
_MAXMEM = 128 * 1024 * 1024


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=_MAXMEM, dklen=32)
    return f"scrypt${N}${R}${P}${b64e(salt)}${b64e(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=b64d(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=_MAXMEM, dklen=32)
        return hmac.compare_digest(calc, b64d(digest))
    except Exception:
        return False


# Checked against for unknown usernames, so "no such user" and "wrong password" take the same time.
DUMMY_HASH = hash_password("innefu-dummy-password-for-timing")


def password_problem(password: str, username: str, min_length: int) -> str | None:
    if len(password) < min_length:
        return f"password must be at least {min_length} characters"
    if len(password) > 256:
        return "password too long"
    if username.lower() in password.lower():
        return "password must not contain the username"
    classes = sum(any(f(c) for c in password) for f in (str.islower, str.isupper, str.isdigit))
    classes += any(not c.isalnum() for c in password)
    if classes < 3:
        return "password needs three of: lower case, upper case, digit, symbol"
    return None
