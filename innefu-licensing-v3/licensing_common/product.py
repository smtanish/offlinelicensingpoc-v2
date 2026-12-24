"""Product files: everything the middleware needs to know about one product, in one signed file.

Innefu writes a small text file per product (products/argus.toml). scripts/sign_product.py checks it and signs it
with the code-signing key:

    INNEFU-PRD1.<base64url(JSON payload)>.<base64url(Ed25519 signature over "INNEFU-PRD1." + payload)>

The licence manager image holds no product details. It reads the signed files from a folder, so a new product, or
a changed path, needs a new product file and not a new image. Nobody at the client can edit one: which path needs
which licensed feature is decided here, by Innefu.

The "usual_" values are only suggestions that the installer writes into the server's own site.toml, where they can
be corrected.
"""
from __future__ import annotations

import json
import re
import tomllib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from typing import Literal

from licensing_common.crypto import CryptoError, b64d, b64e, canonical_json
from licensing_common.formats import KID_RE, NAME_RE, FormatError

PRODUCT_PREFIX = "INNEFU-PRD1"
MAX_PRODUCT_BYTES = 64 * 1024
PATH_RE = r"^/([A-Za-z0-9][A-Za-z0-9_.-]{0,63}/){1,6}$"            # /v1/  or  /argus/v1/
PRODUCT_PATH_RE = r"^/([A-Za-z0-9][A-Za-z0-9_.-]{0,63}/){0,6}$"    # the same, or just /
ADDRESS_RE = r"^https?://[A-Za-z0-9][A-Za-z0-9._-]{0,127}(:\d{1,5})?$"
CONTAINER_RE = r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$"
RESERVED = "/__licence/"


class Api(BaseModel):
    """One address the product's app calls."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str = Field(pattern=PATH_RE)                          # its path at the gate
    product_path: str = Field(default="/", pattern=PRODUCT_PATH_RE)     # what that becomes at the product
    feature: str | None = Field(default=None, pattern=NAME_RE)  # licensed feature it needs; none = the product itself
    when_unlicensed: Literal["renew", "deny"] = "renew"
    usual_address: str | None = Field(default=None, pattern=ADDRESS_RE)
    usual_port: int | None = Field(default=None, ge=1, le=65535)        # the port the app calls today


class Stop(BaseModel):
    """Containers that must not run without a licence."""
    model_config = ConfigDict(extra="forbid", frozen=True)

    group: str = Field(pattern=NAME_RE)
    feature: str | None = Field(default=None, pattern=NAME_RE)
    usual_containers: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("usual_containers")
    @classmethod
    def _names(cls, v: list[str]) -> list[str]:
        if not all(re.match(CONTAINER_RE, c) for c in v):
            raise ValueError("invalid container name")
        return v


class Product(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    format_version: Literal[1] = 1
    kid: str = Field(default="unsigned", pattern=KID_RE)
    code: str = Field(pattern=NAME_RE)
    name: str = Field(min_length=1, max_length=80)
    revision: int = Field(ge=1)                                 # raise it with every change
    max_upload_mb: int = Field(default=50, ge=1, le=10240)
    timeout_seconds: int = Field(default=60, ge=1, le=3600)
    features: dict[str, str]                                    # feature code -> what it is, for the portal
    apis: list[Api] = Field(max_length=50)
    stops: list[Stop] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _consistent(self) -> "Product":
        if not self.features or not all(re.match(NAME_RE, f) for f in self.features):
            raise ValueError("features: at least one, with lower-case codes")
        used = [a.feature for a in self.apis] + [s.feature for s in self.stops]
        unknown = {f for f in used if f is not None} - set(self.features)
        if unknown:
            raise ValueError(f"features used but not listed: {sorted(unknown)}")
        paths = [a.path for a in self.apis]
        if len(set(paths)) != len(paths) or any(p.startswith(RESERVED) for p in paths):
            raise ValueError("api paths must be unique and not under /__licence/")
        ports = [a.usual_port for a in self.apis if a.usual_port]
        groups = [s.group for s in self.stops]
        if len(set(ports)) != len(ports) or len(set(groups)) != len(groups):
            raise ValueError("usual ports and stop groups must be unique")
        if not self.apis and not self.stops:
            raise ValueError("needs at least one [[api]] or [[stop]] block")
        return self


def _problems(e: ValidationError) -> str:
    return "; ".join(f"{'.'.join(map(str, p['loc'])) or 'file'}: {p['msg']}" for p in e.errors()[:5])


def parse_product(text: str) -> Product:
    """Reads the text file Innefu writes. Raises FormatError with a readable list of problems."""
    try:
        raw = tomllib.loads(text)
        unknown = set(raw) - {"product", "features", "api", "stop"}
        if unknown:
            raise FormatError(f"unknown section(s): {sorted(unknown)}")
        return Product(**raw.get("product", {}), features=raw.get("features", {}), apis=raw.get("api", []),
                       stops=raw.get("stop", []))
    except tomllib.TOMLDecodeError as e:
        raise FormatError(f"not valid TOML: {e}")
    except ValidationError as e:
        raise FormatError(_problems(e))
    except TypeError as e:
        raise FormatError(f"[product] section: {e}")


def sign_product(product: Product, kid: str, key: Ed25519PrivateKey) -> str:
    body = canonical_json(product.model_copy(update={"kid": kid}).model_dump(mode="json"))
    return f"{PRODUCT_PREFIX}.{b64e(body)}.{b64e(key.sign(PRODUCT_PREFIX.encode() + b'.' + body))}"


def verify_product(token: str, keys: dict[str, Ed25519PublicKey]) -> Product:
    token = token.strip()
    parts = token.split(".")
    if len(token) > MAX_PRODUCT_BYTES or len(parts) != 3 or parts[0] != PRODUCT_PREFIX:
        raise FormatError("not a signed product file")
    try:
        body, signature = b64d(parts[1]), b64d(parts[2])
        kid = json.loads(body)["kid"]                           # untrusted until the signature checks out
    except (CryptoError, ValueError, KeyError, TypeError):
        raise FormatError("damaged product file")
    if not isinstance(kid, str) or kid not in keys:
        raise FormatError("signed by a key this installation does not trust")
    try:
        keys[kid].verify(signature, PRODUCT_PREFIX.encode() + b"." + body)
    except InvalidSignature:
        raise FormatError("signature does not match: edited, or not made by Innefu")
    try:
        return Product.model_validate_json(body)
    except ValidationError as e:
        raise FormatError(f"content invalid: {_problems(e)}")
