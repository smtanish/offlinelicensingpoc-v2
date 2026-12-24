"""Wire formats: server requests and licence keys.

Server request (made on the client server, typed or carried to the portal by the rep):

    INNEFU-SRV1.<base64url(JSON payload)>.<base64url(first 9 bytes of SHA-256 over the payload)>

    It says who the server is: its public key and the salted hashes of its machine identifiers. It holds no
    secret and is not signed; the last part only catches copying mistakes. What makes it trustworthy is that a
    second person approves the licence issued for it.

Licence key (one line of text, safe to copy on a pendrive):

    INNEFU-LIC4.<base64url(JSON payload)>.<base64url(Ed25519 signature over the payload bytes)>

    It names one customer AND one server: the fingerprint of that server's key, its identifier hashes, which
    identifier must match, and how many must match in total.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from licensing_common.crypto import (CryptoError, b64d, b64e, canonical_json, consteq, server_key_fingerprint,
                                     sha256_hex)

LICENCE_PREFIX = "INNEFU-LIC4"
SERVER_PREFIX = "INNEFU-SRV1"
MAX_TOKEN_BYTES = 16 * 1024
NAME_RE = r"^[a-z][a-z0-9_-]{1,39}$"          # product and feature codes
KID_RE = r"^[A-Za-z0-9._-]{1,40}$"
HEX64 = r"^[0-9a-f]{64}$"

ANCHORS = ("product_uuid", "machine_id")           # best first: the one identifier that must always match
COMPONENTS = ("product_uuid", "machine_id", "mac", "disk")
MIN_COMPONENTS = 2
_COMPONENT_SALT = "innefu-server-id-v1"            # not secret: stops ready-made lookup tables, nothing more


class FormatError(Exception):
    """A licence or server request is damaged, forged, or not ours."""


def _aware(v: datetime) -> datetime:
    if v.tzinfo is None:
        raise ValueError("timestamps must carry a timezone")
    return v.astimezone(timezone.utc)


# ---- machine identity ----------------------------------------------------------------------
def hash_component(name: str, value: str) -> str:
    return sha256_hex(f"{_COMPONENT_SALT}|{name}|{value}".encode())


def threshold_for(count: int) -> int:
    """How many identifiers must match. One may change (a replaced network card or disk), but only while at
    least two others still vouch for the server."""
    return count - 1 if count >= 3 else count


def _check_components(anchor: str, components: dict[str, str]) -> None:
    if not MIN_COMPONENTS <= len(components) <= len(COMPONENTS):
        raise ValueError(f"needs between {MIN_COMPONENTS} and {len(COMPONENTS)} machine identifiers")
    for name, digest in components.items():
        if name not in COMPONENTS or not re.fullmatch(HEX64, digest):
            raise ValueError("unknown or malformed machine identifier")
    if anchor not in ANCHORS or anchor not in components:
        raise ValueError("the anchor must be one of the identifiers")


class ServerIdentity(BaseModel):
    """What a client server says about itself when it is registered."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    format_version: Literal[1] = 1
    public_key: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")      # X25519, base64url raw
    anchor: str
    components: dict[str, str]                                 # identifier name -> salted hash

    @model_validator(mode="after")
    def _ids(self) -> "ServerIdentity":
        _check_components(self.anchor, self.components)
        return self

    @property
    def key_fp(self) -> str:
        return server_key_fingerprint(b64d(self.public_key))

    @property
    def check_code(self) -> str:
        """Short code shown on the server and at the portal, so the rep can see it is the same request."""
        h = sha256_hex(canonical_json(self.model_dump(mode="json")))[:12].upper()
        return "-".join(h[i:i + 4] for i in range(0, 12, 4))


class ServerBinding(BaseModel):
    """The part of a licence that ties it to one server."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    name: str = Field(min_length=1, max_length=80)
    key_fp: str = Field(pattern=HEX64)
    anchor: str
    components: dict[str, str]
    threshold: int = Field(ge=MIN_COMPONENTS)

    @model_validator(mode="after")
    def _ids(self) -> "ServerBinding":
        _check_components(self.anchor, self.components)
        if self.threshold > len(self.components):
            raise ValueError("threshold is higher than the number of identifiers")
        return self


def compare_machine(binding: ServerBinding, hashes: dict[str, str]) -> tuple[bool, list[str]]:
    """Checks a server's current identifier hashes against a licence. Returns (accepted, names that changed).
    A function, not a method: pydantic refuses plain methods once Cython has compiled them."""
    changed = sorted(n for n, h in binding.components.items() if not consteq(hashes.get(n, ""), h))
    enough = len(binding.components) - len(changed) >= binding.threshold
    return binding.anchor not in changed and enough, changed


# ---- the licence ---------------------------------------------------------------------------
class Licence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    format_version: Literal[4] = 4
    licence_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    customer_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    customer_name: str = Field(min_length=1, max_length=120)
    server: ServerBinding                                    # the one server this licence works on
    seq: int = Field(ge=1)                                   # rises with every licence for that server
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


def peek(token: str) -> dict:
    """Read a token's payload WITHOUT checking it. For display only."""
    try:
        return json.loads(b64d(token.strip().split(".")[1]))
    except (CryptoError, ValueError, IndexError):
        raise FormatError("damaged token")


# ---- server requests -----------------------------------------------------------------------
def _checksum(payload: bytes) -> str:
    return b64e(hashlib.sha256(payload).digest()[:9])


def make_server_request(identity: ServerIdentity) -> str:
    payload = canonical_json(identity.model_dump(mode="json"))
    return f"{SERVER_PREFIX}.{b64e(payload)}.{_checksum(payload)}"


def read_server_request(token: str) -> ServerIdentity:
    token = "".join((token or "").split())                       # line breaks from e-mail or a text file are fine
    parts = token.split(".")
    if len(token) > MAX_TOKEN_BYTES or len(parts) != 3 or parts[0] != SERVER_PREFIX:
        raise FormatError("not a server request")
    try:
        payload = b64d(parts[1])
        if not consteq(_checksum(payload), parts[2]):
            raise FormatError("server request is incomplete or was changed while copying")
        return ServerIdentity.model_validate_json(payload)
    except (CryptoError, ValidationError):
        raise FormatError("damaged server request")
