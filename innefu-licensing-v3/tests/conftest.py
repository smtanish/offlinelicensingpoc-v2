"""Shared test fixtures: a fake office (signs licences), fake machines, a controllable clock, temp folders."""
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from licensing_common.formats import (Licence, ServerBinding, read_server_request, sign_licence,  # noqa: E402
                                      threshold_for)
from licensing_common.product import parse_product, sign_product  # noqa: E402
from manager.config import build_policy, load_products, load_site  # noqa: E402
from manager.guard import Guard  # noqa: E402
from manager.store import Paths  # noqa: E402

# The test clock starts one hour after T0 = "now". It must track the real time: files written during a test
# carry real modification times, and the clock-rollback check compares against them.
T0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
CODE_KEY = Ed25519PrivateKey.generate()            # stands in for Innefu's code-signing key
CODE_KEYS = {"code-test": CODE_KEY.public_key()}


def signed(text: str, key=CODE_KEY, kid="code-test") -> str:
    return sign_product(parse_product(text), kid, key)


class Clock:
    """Wall clock and monotonic clock that tests move by hand."""
    def __init__(self, t: datetime):
        self.t, self.m = t, 10_000.0

    def now(self):
        return self.t

    def mono(self):
        return self.m

    def advance(self, **kw):
        d = timedelta(**kw)
        self.t += d
        self.m += d.total_seconds()

    def set_wall(self, t: datetime):
        """Only the wall clock moves: what `date -s` does."""
        self.t = t


class Machine:
    """The raw identifiers of a pretend server. Tests change them to swap hardware."""
    def __init__(self, tag="a", without=()):
        self.ids = {"product_uuid": f"{tag * 8}-0000-4000-8000-000000000001", "machine_id": tag * 32,
                    "mac": f"02:00:00:00:00:0{tag}", "disk": f"disk-serial-{tag}-0001"}
        for name in without:
            del self.ids[name]

    def raw(self):
        return dict(self.ids)


class Office:
    """Stands in for the issuer when testing the client side."""
    def __init__(self, kid="test-kid"):
        self.kid, self.key = kid, Ed25519PrivateKey.generate()
        self.keys = {kid: self.key.public_key()}

    def bind(self, request: str, server_id=None, name="Main server") -> ServerBinding:
        """What the issuer keeps after a rep registers a server request."""
        ident = read_server_request(request)
        return ServerBinding(server_id=server_id or str(uuid.uuid4()), name=name, key_fp=ident.key_fp,
                             anchor=ident.anchor, components=ident.components,
                             threshold=threshold_for(len(ident.components)))

    def licence(self, server: ServerBinding, seq=1, products=None, issued=T0, days=90, grace=15) -> str:
        lic = Licence(licence_id=str(uuid.uuid4()), customer_id=str(uuid.uuid4()), customer_name="Acme Police",
                      server=server, seq=seq, products=products or {"argus": ["analytics", "etl"]},
                      issued_at=issued, not_before=issued, expires_at=issued + timedelta(days=days),
                      grace_days=grace, kid=self.kid, request_id=str(uuid.uuid4()), issued_by="rep1",
                      approved_by="boss1")
        return sign_licence(lic, self.key)


@pytest.fixture
def office():
    return Office()


@pytest.fixture
def clock():
    return Clock(T0 + timedelta(hours=1))


@pytest.fixture
def machine():
    return Machine()


@pytest.fixture
def config_dir(tmp_path):
    """A server's config folder holding the signed product file for Argus."""
    d = tmp_path / "config"
    (d / "products").mkdir(parents=True)
    (d / "products" / "argus.product").write_text(signed((ROOT / "products" / "argus.toml").read_text(encoding="utf-8")))
    return d


@pytest.fixture
def policy(config_dir):
    return build_policy(load_products(config_dir / "products", CODE_KEYS))


@pytest.fixture
def site(tmp_path, config_dir, policy):
    p = config_dir / "site.toml"
    p.write_text(f"""[site]
data_dir = "{(tmp_path / 'data').as_posix()}"
backup_dir = "{(tmp_path / 'backup').as_posix()}"
[upstreams]
"/v1/" = "http://up-v1:80"
"/v2/" = "http://up-v2:80"
"/nlp/" = "http://up-nlp:80"
[ports]
8101 = "/v1/"
443 = "/v2/"
[groups.argus-etl]
containers = ["innefu-etl"]
""")
    return load_site(p, policy)


@pytest.fixture
def make_guard(site, policy, office, clock, machine):
    def make(on=None):
        return Guard(Paths(site.data_dir, site.backup_dir), policy, office.keys,
                     now_fn=clock.now, mono_fn=clock.mono, ids_fn=(on or machine).raw)
    return make


def set_up(guard, office, **kw) -> ServerBinding:
    """The on-site flow: the server prints its request, the rep registers it at the portal."""
    return office.bind(guard.register_server()[0], **kw)


@pytest.fixture
def installed(make_guard, office):
    """A registered server with a 90-day licence installed. Returns (guard, its registration)."""
    g = make_guard()
    server = set_up(g, office)
    g.install_licence(office.licence(server))
    return g, server


@pytest.fixture(autouse=True)
def _drop_immutable_flags(tmp_path):
    """Licence files are made immutable when tests run as root; undo that so pytest can clean up."""
    yield
    import shutil
    import subprocess
    if shutil.which("chattr"):
        subprocess.run(["chattr", "-R", "-i", str(tmp_path)], capture_output=True)
