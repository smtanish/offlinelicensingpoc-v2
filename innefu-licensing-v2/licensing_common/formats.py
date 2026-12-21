"""Wire formats: licence keys and customer install bundles.

Licence key (one line of text, safe to copy on a pendrive):

    INNEFU-LIC3.<base64url(JSON payload)>.<base64url(Ed25519 signature over the payload bytes)>

Customer card (signed by the issuer, says "this public key belongs to this customer"):

    INNEFU-CUST1.<base64url(JSON payload)>.<base64url(signature)>

Install bundle (carries the customer's private key to the client server, once):

    INNEFU-BUNDLE1.<base64url(JSON {"salt", "n", "r", "p", "ct"})>

    ct = AES-256-GCM( key = scrypt(install code), plaintext = {"card": <customer card>, "private_key": <b64>} )

The install code is shown to the rep separately from the bundle, so a lost pendrive alone does not
give away the customer key.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from licensing_common.crypto import (CryptoError, b64d, b64e, canonical_json, customer_key_fingerprint,
                                     decrypt_with_passphrase, encrypt_with_passphrase,
                                     load_x25519_private, normalise_install_code, x25519_public_raw,
                                     x25519_private_raw)

LICENCE_PREFIX = "INNEFU-LIC3"
CARD_PREFIX = "INNEFU-CUST1"
BUNDLE_PREFIX = "INNEFU-BUNDLE1"
MAX_TOKEN_BYTES = 16 * 1024
NAME_RE = r"^[a-z][a-z0-9_-]{1,39}$"          # product and feature codes
KID_RE = r"^[A-Za-z0-9._-]{1,40}$"


class FormatError(Exception):
    """A licence, card or bundle is damaged, forged, or not ours."""


def _aware(v: datetime) -> datetime:
    if v.tzinfo is None:
        raise ValueError("timestamps must carry a timezone")
    return v.astimezone(timezone.utc)


class Licence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    format_version: Literal[3] = 3
    licence_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    customer_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    customer_name: str = Field(min_length=1, max_length=120)
    customer_key_fp: str = Field(pattern=r"^[0-9a-f]{64}$")
    seq: int = Field(ge=1)                                   # rises with every licence for a customer
    products: dict[str, list[str]]                           # product code -> licensed features
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    grace_days: int = Field(ge=0, le=30)
    kid: str = Field(pattern=KID_RE)                         # which issuer key signed it
    request_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    issued_by: str = Field(min_length=1, max_length=64)      # the rep who asked for it
    approved_by: str = Field(min_length=1, max_length=64)    # the second person who approved it

    _ts = field_validator("issued_at", "not_before", "expires_at")(_aware)

    @field_validator("products")
    @classmethod
    def _products(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        if not v or len(v) > 32:
            raise ValueError("a licence must grant between 1 and 32 products")
        for code, feats in v.items():
            if not re.match(NAME_RE, code):
                raise ValueError(f"bad product code {code!r}")
            if len(feats) > 64 or len(set(feats)) != len(feats):
                raise ValueError("feature list too long or has duplicates")
            for f in feats:
                if not re.match(NAME_RE, f):
                    raise ValueError(f"bad feature code {f!r}")
        return v

    @model_validator(mode="after")
    def _dates(self) -> "Licence":
        if not (self.issued_at <= self.not_before < self.expires_at):
            raise ValueError("dates must satisfy issued_at <= not_before < expires_at")
        if self.approved_by == self.issued_by:
            raise ValueError("a licence needs two different people: requester and approver")
        return self


class CustomerCard(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    format_version: Literal[1] = 1
    customer_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    customer_name: str = Field(min_length=1, max_length=120)
    public_key: str                                          # X25519, base64url raw
    key_version: int = Field(ge=1)
    issued_at: datetime
    kid: str = Field(pattern=KID_RE)

    _ts = field_validator("issued_at")(_aware)

    @property
    def fingerprint(self) -> str:
        return customer_key_fingerprint(b64d(self.public_key))


# ---- signing and verifying ---------------------------------------------------------------
def _sign(prefix: str, payload: bytes, key: Ed25519PrivateKey) -> str:
    return f"{prefix}.{b64e(payload)}.{b64e(key.sign(payload))}"


def _open(prefix: str, token: str, keys: dict[str, Ed25519PublicKey]) -> bytes:
    if not isinstance(token, str):
        raise FormatError("not text")
    token = token.strip()
    if len(token) > MAX_TOKEN_BYTES:
        raise FormatError("too large")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != prefix:
        raise FormatError(f"not an {prefix} token")
    try:
        payload, signature = b64d(parts[1]), b64d(parts[2])
        kid = json.loads(payload)["kid"]                 # untrusted until the signature checks out
    except (CryptoError, ValueError, KeyError, TypeError):
        raise FormatError("damaged token")
    if not isinstance(kid, str) or kid not in keys:
        raise FormatError("signed by a key this installation does not trust")
    try:
        keys[kid].verify(signature, payload)
    except InvalidSignature:
        raise FormatError("signature does not match: edited, or not issued by Innefu")
    return payload


def sign_licence(lic: Licence, key: Ed25519PrivateKey) -> str:
    return _sign(LICENCE_PREFIX, canonical_json(lic.model_dump(mode="json")), key)


def verify_licence(token: str, keys: dict[str, Ed25519PublicKey]) -> Licence:
    payload = _open(LICENCE_PREFIX, token, keys)
    try:
        return Licence.model_validate_json(payload)
    except ValidationError as e:
        raise FormatError(f"licence content invalid ({e.error_count()} problem(s))")


def sign_card(card: CustomerCard, key: Ed25519PrivateKey) -> str:
    return _sign(CARD_PREFIX, canonical_json(card.model_dump(mode="json")), key)


def verify_card(token: str, keys: dict[str, Ed25519PublicKey]) -> CustomerCard:
    payload = _open(CARD_PREFIX, token, keys)
    try:
        return CustomerCard.model_validate_json(payload)
    except ValidationError as e:
        raise FormatError(f"customer card invalid ({e.error_count()} problem(s))")


def peek(token: str) -> dict:
    """Read a token's payload WITHOUT checking it. For display only."""
    try:
        return json.loads(b64d(token.strip().split(".")[1]))
    except (CryptoError, ValueError, IndexError):
        raise FormatError("damaged token")


# ---- install bundles ---------------------------------------------------------------------
_BUNDLE_AAD = b"innefu-install-bundle-v1"


def make_bundle(card_token: str, private_key_raw: bytes, install_code: str) -> str:
    plain = canonical_json({"card": card_token, "private_key": b64e(private_key_raw)})
    box = encrypt_with_passphrase(normalise_install_code(install_code), plain, _BUNDLE_AAD)
    return f"{BUNDLE_PREFIX}.{b64e(canonical_json(box))}"


def open_bundle(bundle: str, install_code: str, keys: dict[str, Ed25519PublicKey]):
    """Returns (CustomerCard, private key raw bytes, card token). Raises FormatError."""
    bundle = bundle.strip()
    if len(bundle) > MAX_TOKEN_BYTES or not bundle.startswith(BUNDLE_PREFIX + "."):
        raise FormatError("not an install bundle")
    try:
        box = json.loads(b64d(bundle.split(".", 1)[1]))
        plain = json.loads(decrypt_with_passphrase(normalise_install_code(install_code), box, _BUNDLE_AAD))
        card_token, priv_raw = plain["card"], b64d(plain["private_key"])
    except CryptoError:
        raise FormatError("wrong install code, or the bundle was modified")
    except (ValueError, KeyError, TypeError):
        raise FormatError("damaged install bundle")
    card = verify_card(card_token, keys)
    try:
        priv = load_x25519_private(priv_raw)
    except CryptoError:
        raise FormatError("damaged customer key")
    if b64e(x25519_public_raw(priv)) != card.public_key:
        raise FormatError("customer key does not match its signed card")
    return card, x25519_private_raw(priv), card_token
