"""What the middleware is told from outside, by two different owners.

products/*.product   written and signed by Innefu, one per product (licensing_common/product.py). They say WHICH
                     paths and containers need WHICH licensed feature. Any path not listed is refused. A file that
                     was edited, or signed by anyone else, stops the middleware from starting.

site.toml            belongs to this server. It says WHERE things are: the address behind each path, the ports to
                     listen on, the real container names. It cannot add a path or loosen a rule. The installer
                     writes it from the product files' usual values; the enforcer reads its [groups] section.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from licensing_common.formats import FormatError
from licensing_common.product import ADDRESS_RE, CONTAINER_RE, MAX_PRODUCT_BYTES, Product, verify_product

MAIN_PORT = 8080                         # inside the container; the installer decides the port outside


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Route:
    prefix: str                          # path at the gate, e.g. "/v1/"
    product: str
    feature: str | None
    on_invalid: str = "renew"            # "renew" (402 + renewal message) or "deny" (403)
    product_path: str = "/"              # what the prefix becomes at the product
    max_upload_mb: int = 50
    timeout_seconds: int = 60


@dataclass(frozen=True)
class EnforceRule:
    product: str
    feature: str | None
    group: str                           # a container group; site.toml says which containers it means


@dataclass(frozen=True)
class Policy:
    routes: tuple[Route, ...] = ()
    enforce: tuple[EnforceRule, ...] = ()
    revisions: dict[str, int] = field(default_factory=dict)      # product code -> revision of its file
    check_interval_seconds: int = 30     # how often the enforcer is told what should run
    clock_tolerance_minutes: int = 10    # how far back the clock may move before it counts as tampering
    integrity_recheck_minutes: int = 10
    renew_status_code: int = 402


@dataclass(frozen=True)
class Site:
    data_dir: Path
    backup_dir: Path
    upstreams: dict[str, str] = field(default_factory=dict)      # gate path -> product address
    ports: dict[int, str] = field(default_factory=dict)          # port taken over from the product -> gate path
    groups: dict[str, list[str]] = field(default_factory=dict)   # container group -> container names
    public_port: int = MAIN_PORT
    upstream_verify: bool = True                                 # check the certificate of an https:// product
    enforcer_url: str = "http://enforcer:9000"
    enforcer_secret_file: Path = Path("/run/secrets/enforcer_secret")


def load_products(folder: Path, keys: dict) -> list[Product]:
    """Every *.product file in the folder, verified. Raises ConfigError on the first bad one."""
    products: list[Product] = []
    try:
        files = sorted(p for p in Path(folder).iterdir() if p.suffix == ".product")
    except OSError as e:
        raise ConfigError(f"cannot read the products folder {folder} ({type(e).__name__})")
    for f in files:
        try:
            if f.stat().st_size > MAX_PRODUCT_BYTES:
                raise FormatError("too large")
            products.append(verify_product(f.read_text(), keys))
        except (FormatError, OSError, UnicodeDecodeError) as e:
            raise ConfigError(f"product file {f.name}: {e}")
    return products


def build_policy(products: list[Product]) -> Policy:
    routes: dict[str, Route] = {}
    groups: dict[str, EnforceRule] = {}
    revisions: dict[str, int] = {}
    for p in products:
        if p.code in revisions:
            raise ConfigError(f"two product files describe {p.code}; keep only the newer one")
        revisions[p.code] = p.revision
        for a in p.apis:
            if a.path in routes:
                raise ConfigError(f"{p.code} and {routes[a.path].product} both use the path {a.path}")
            routes[a.path] = Route(a.path, p.code, a.feature, a.when_unlicensed, a.product_path, p.max_upload_mb,
                                   p.timeout_seconds)
        for s in p.stops:
            if s.group in groups:
                raise ConfigError(f"{p.code} and {groups[s.group].product} both use the container group {s.group}")
            groups[s.group] = EnforceRule(p.code, s.feature, s.group)
    return Policy(tuple(routes.values()), tuple(groups.values()), revisions)


def _read_site(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read {path.name}: {e}")


def _port(v, what: str) -> int:
    if not re.fullmatch(r"\d{1,5}", str(v)) or not 1 <= int(v) <= 65535:
        raise ConfigError(f"site.toml: {what} {v!r} is not a port number")
    return int(v)


def inner_port(port: int) -> int:
    """The port to listen on inside the container, where the service is unprivileged and cannot use 1-1023."""
    return port if port >= 1024 else port + 10000


def load_site(path: Path, policy: Policy) -> Site:
    raw = _read_site(path)
    s = raw.get("site", {})
    prefixes = {r.prefix for r in policy.routes}
    ups = raw.get("upstreams", {})
    for prefix in sorted(prefixes):
        if not re.match(ADDRESS_RE, str(ups.get(prefix, ""))):
            raise ConfigError(f"site.toml: [upstreams] needs an address for \"{prefix}\", like http://name:80")
    if unknown := set(ups) - prefixes:
        raise ConfigError(f"site.toml: [upstreams] names paths no product file allows: {sorted(unknown)}")
    ports: dict[int, str] = {}
    public = _port(s.get("public_port", MAIN_PORT), "public_port")
    used = {MAIN_PORT}
    for key, prefix in raw.get("ports", {}).items():
        port = _port(key, "[ports] entry")
        if prefix not in prefixes:
            raise ConfigError(f"site.toml: [ports] {port} points to {prefix!r}, which no product file allows")
        if port == public or inner_port(port) in used:
            raise ConfigError(f"site.toml: port {port} is used twice")
        used.add(inner_port(port))
        ports[port] = prefix
    groups: dict[str, list[str]] = {}
    for rule in policy.enforce:
        names = raw.get("groups", {}).get(rule.group, {}).get("containers", [])
        if not names or not all(isinstance(n, str) and re.match(CONTAINER_RE, n) for n in names):
            raise ConfigError(f"site.toml: [groups.{rule.group}] needs containers = [\"name\"]")
        groups[rule.group] = list(names)
    default = Site(Path("/var/lib/innefu-licence"), Path("/var/lib/innefu-licence-backup"))
    return Site(data_dir=Path(s.get("data_dir", default.data_dir)), backup_dir=Path(s.get("backup_dir", default.backup_dir)),
                upstreams={k: str(v) for k, v in ups.items()}, ports=ports, groups=groups, public_port=public,
                upstream_verify=bool(s.get("upstream_verify", True)),
                enforcer_url=str(s.get("enforcer_url", default.enforcer_url)),
                enforcer_secret_file=Path(s.get("enforcer_secret_file", default.enforcer_secret_file)))


# ---- what the installer asks for ------------------------------------------------------------------------
def site_file(products: list[Product], existing: Path | None = None) -> str:
    """A complete site.toml: values already set on this server are kept, the rest come from the product files."""
    build_policy(products)                                      # refuses clashing products
    raw = _read_site(existing) if existing and existing.exists() else {}
    site, ups, old_ports, groups = (raw.get(k, {}) for k in ("site", "upstreams", "ports", "groups"))
    out = ["# Where things are on THIS server. Written by the installer from the product files; correct a value here",
           "# if this server differs, then run ./innefu.sh install again. What needs a licence is not decided here.", "",
           "[site]",
           f"public_port = {_port(site.get('public_port', MAIN_PORT), 'public_port')}"
           "        # the middleware's own port; the product paths below are reachable on it",
           f"upstream_verify = {'true' if site.get('upstream_verify', True) else 'false'}"
           "    # check certificates of https:// addresses below", "",
           "[upstreams]                # path at the middleware -> where that part of the product really is"]
    known = set(old_ports.values())
    ports = {str(k): v for k, v in old_ports.items()}
    for p in products:
        for a in p.apis:
            out.append(f'"{a.path}" = "{ups.get(a.path) or a.usual_address or "http://FILL-IN:80"}"'
                       f"    # {p.name}: {a.feature or 'any feature'}")
            if a.usual_port and a.path not in ups and a.path not in known:
                ports.setdefault(str(a.usual_port), a.path)
    paths = {a.path for p in products for a in p.apis}
    out += ["", "[ports]                    # ports the product's app already calls, taken over by the middleware,",
            "                           # so the app needs no change. Remove a line to leave a port alone."]
    out += [f'{port} = "{path}"' for port, path in sorted(ports.items(), key=lambda kv: int(kv[0])) if path in paths]
    for p in products:
        for s in p.stops:
            g = groups.get(s.group, {})
            names = g.get("containers") or s.usual_containers or ["FILL-IN"]
            out += ["", f"[groups.{s.group}]          # {p.name}: stopped while {s.feature or 'the product'} is not licensed",
                    "containers = [" + ", ".join(f'"{n}"' for n in names) + "]",
                    f"start_when_running = {'true' if g.get('start_when_running', True) else 'false'}"
                    "  # start them again once licensed"]
    return "\n".join(out) + "\n"


def plan_lines(policy: Policy, site: Site) -> list[str]:
    """The same settings as plain lines, for the installer script."""
    out = [f"public {site.public_port} {MAIN_PORT}"]
    out += [f"upstream {prefix} {url}" for prefix, url in site.upstreams.items()]
    out += [f"port {port} {inner_port(port)} {prefix}" for port, prefix in site.ports.items()]
    out += [f"container {name} {group}" for group, names in site.groups.items() for name in names]
    return out
