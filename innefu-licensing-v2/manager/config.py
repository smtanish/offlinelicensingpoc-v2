"""Two configuration files with different owners.

policy.toml  — written by Innefu, shipped inside the release and covered by the signed code manifest.
               Says WHICH routes need WHICH product/feature, and what to do when the licence is not valid.
               Any path not listed here is refused (default deny).

site.toml    — written at install time for this server. Says WHERE things are: upstream addresses,
               data folders, the enforcer address. It cannot add routes or relax the policy.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from licensing_common.formats import NAME_RE

PREFIX_RE = r"^/[a-z0-9][a-z0-9_-]{0,30}/$"


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Route:
    prefix: str                  # e.g. "/v1/"
    product: str
    feature: str | None
    on_invalid: str              # "renew" (402 + renewal message) or "deny" (403)
    strip_prefix: bool


@dataclass(frozen=True)
class EnforceRule:
    product: str
    feature: str | None
    group: str                   # a container group named in the enforcer's own config


@dataclass(frozen=True)
class Policy:
    routes: tuple[Route, ...]
    enforce: tuple[EnforceRule, ...]
    check_interval_seconds: int = 30
    clock_tolerance_minutes: int = 10
    integrity_recheck_minutes: int = 10
    renew_status_code: int = 402


@dataclass(frozen=True)
class Site:
    data_dir: Path
    backup_dir: Path
    upstreams: dict[str, str] = field(default_factory=dict)
    enforcer_url: str | None = None
    enforcer_secret_file: Path | None = None
    max_body_mb: int = 50
    upstream_timeout_seconds: int = 60


def _name(v, what: str, optional: bool = False):
    if v is None and optional:
        return None
    if not isinstance(v, str) or not re.match(NAME_RE, v):
        raise ConfigError(f"{what}: invalid code {v!r}")
    return v


def load_policy(path: Path) -> Policy:
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"cannot read policy {path}: {e}")
    p = raw.get("policy", {})
    routes, seen = [], set()
    for r in raw.get("route", []):
        prefix = r.get("prefix", "")
        if not re.match(PREFIX_RE, prefix) or prefix in seen:
            raise ConfigError(f"route prefix {prefix!r} must look like /name/ and be unique")
        seen.add(prefix)
        if r.get("on_invalid", "renew") not in ("renew", "deny"):
            raise ConfigError("on_invalid must be 'renew' or 'deny'")
        routes.append(Route(prefix, _name(r.get("product"), "route product"),
                            _name(r.get("feature"), "route feature", True), r.get("on_invalid", "renew"),
                            bool(r.get("strip_prefix", True))))
    enforce = []
    for e in raw.get("enforce", []):
        enforce.append(EnforceRule(_name(e.get("product"), "enforce product"),
                                   _name(e.get("feature"), "enforce feature", True),
                                   _name(e.get("group"), "enforce group")))
    if not routes:
        raise ConfigError("policy has no routes")
    pol = Policy(tuple(routes), tuple(enforce),
                 check_interval_seconds=int(p.get("check_interval_seconds", 30)),
                 clock_tolerance_minutes=int(p.get("clock_tolerance_minutes", 10)),
                 integrity_recheck_minutes=int(p.get("integrity_recheck_minutes", 10)),
                 renew_status_code=int(p.get("renew_status_code", 402)))
    if not 5 <= pol.check_interval_seconds <= 300 or not 1 <= pol.clock_tolerance_minutes <= 60:
        raise ConfigError("policy timing values out of range")
    return pol


def load_site(path: Path, policy: Policy) -> Site:
    try:
        raw = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"cannot read site config {path}: {e}")
    s = raw.get("site", {})
    ups = {k: v for k, v in raw.get("upstreams", {}).items()}
    for r in policy.routes:
        url = ups.get(r.prefix)
        if not url or not re.match(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?/?$", url):
            raise ConfigError(f"site config needs an upstream URL for {r.prefix} (http://host:port)")
    unknown = set(ups) - {r.prefix for r in policy.routes}
    if unknown:
        raise ConfigError(f"site config names upstreams the policy does not allow: {sorted(unknown)}")
    return Site(data_dir=Path(s.get("data_dir", "/var/lib/innefu-licence")),
                backup_dir=Path(s.get("backup_dir", "/var/lib/innefu-licence-backup")),
                upstreams={k: v.rstrip("/") for k, v in ups.items()},
                enforcer_url=s.get("enforcer_url"),
                enforcer_secret_file=Path(s["enforcer_secret_file"]) if s.get("enforcer_secret_file") else None,
                max_body_mb=int(s.get("max_body_mb", 50)),
                upstream_timeout_seconds=int(s.get("upstream_timeout_seconds", 60)))
