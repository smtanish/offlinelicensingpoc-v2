"""Shared test fixtures: a fake office (signs licences and bundles), a controllable clock, temp folders."""
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from licensing_common.crypto import b64e, new_install_code, x25519_private_raw, x25519_public_raw  # noqa: E402
from licensing_common.formats import CustomerCard, Licence, make_bundle, sign_card, sign_licence  # noqa: E402
from manager.config import load_policy, load_site  # noqa: E402
from manager.guard import Guard  # noqa: E402
from manager.store import Paths  # noqa: E402

# The test clock starts one hour after T0 = "now". It must track the real time: files written during a test
# carry real modification times, and the clock-rollback check compares against them.
T0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
POLICY = ROOT / "deploy" / "client" / "policy.toml"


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


class Office:
    """Stands in for the issuer when testing the client side."""
    def __init__(self, kid="test-kid"):
        self.kid, self.key = kid, Ed25519PrivateKey.generate()
        self.keys = {kid: self.key.public_key()}

    def card(self, public_b64, name="Acme Police", customer_id=None, key_version=1):
        """What the issuer returns when a rep registers a server's public key."""
        card = CustomerCard(customer_id=customer_id or str(uuid.uuid4()), customer_name=name,
                            public_key=public_b64, key_version=key_version,
                            issued_at=T0 - timedelta(days=1), kid=self.kid)
        return card, sign_card(card, self.key)

    def customer(self, name="Acme Police", customer_id=None, key_version=1, private=None):
        """A card plus an exported key bundle, as another server of the customer would produce."""
        private = private or X25519PrivateKey.generate()
        card, token = self.card(b64e(x25519_public_raw(private)), name, customer_id, key_version)
        code = new_install_code()
        bundle = make_bundle(token, x25519_private_raw(private), code)
        return card, bundle, code

    def licence(self, card, seq=1, products=None, issued=T0, days=90, grace=15, **kw) -> str:
        lic = Licence(licence_id=str(uuid.uuid4()), customer_id=card.customer_id, customer_name=card.customer_name,
                      customer_key_fp=card.fingerprint, seq=seq,
                      products=products or {"argus": ["analytics", "etl"]}, issued_at=issued, not_before=issued,
                      expires_at=issued + timedelta(days=days), grace_days=grace, kid=self.kid,
                      request_id=str(uuid.uuid4()), issued_by="rep1", approved_by="boss1", **kw)
        return sign_licence(lic, self.key)


@pytest.fixture
def office():
    return Office()


@pytest.fixture
def clock():
    return Clock(T0 + timedelta(hours=1))


@pytest.fixture
def policy():
    return load_policy(POLICY)


@pytest.fixture
def site(tmp_path, policy):
    p = tmp_path / "site.toml"
    p.write_text(f"""[site]
data_dir = "{(tmp_path / 'data').as_posix()}"
backup_dir = "{(tmp_path / 'backup').as_posix()}"
[upstreams]
"/v1/" = "http://up-v1:80"
"/v2/" = "http://up-v2:80"
"/nlp/" = "http://up-nlp:80"
""")
    return load_site(p, policy)


@pytest.fixture
def make_guard(site, policy, office, clock):
    def make(keys=None):
        return Guard(Paths(site.data_dir, site.backup_dir), policy, keys or office.keys,
                     now_fn=clock.now, mono_fn=clock.mono)
    return make


def set_up(guard, office, **card_kw):
    """The on-site flow: key created on the server, public half registered, signed card installed."""
    public, _ = guard.create_customer_key()
    card, token = office.card(public, **card_kw)
    guard.install_card(token)
    return card


@pytest.fixture
def installed(make_guard, office):
    """A guard with a customer key, its card and a 90-day licence installed. Returns (guard, card)."""
    g = make_guard()
    card = set_up(g, office)
    g.install_licence(office.licence(card))
    return g, card


@pytest.fixture(autouse=True)
def _drop_immutable_flags(tmp_path):
    """Licence files are made immutable when tests run as root; undo that so pytest can clean up."""
    yield
    import shutil
    import subprocess
    if shutil.which("chattr"):
        subprocess.run(["chattr", "-R", "-i", str(tmp_path)], capture_output=True)
