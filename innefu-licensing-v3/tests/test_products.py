"""Signed product files, and the site.toml made from them: products are added without a new build."""
import tomllib

import pytest
from conftest import CODE_KEY, CODE_KEYS, ROOT, signed
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from licensing_common.crypto import b64d, b64e
from licensing_common.formats import FormatError
from licensing_common.product import parse_product, verify_product
from manager.config import ConfigError, build_policy, inner_port, load_products, load_site, plan_lines, site_file
from manager.guard import Guard, InstallError
from manager.store import Paths

ARGUS = (ROOT / "products" / "argus.toml").read_text(encoding="utf-8")
SAMPLE = (ROOT / "products" / "sample.toml").read_text(encoding="utf-8")


@pytest.mark.parametrize("path", sorted((ROOT / "products").glob("*.toml")), ids=lambda p: p.name)
def test_every_product_file_in_the_repository_is_valid(path):
    assert parse_product(path.read_text(encoding="utf-8")).code == path.stem


def test_signed_file_round_trip():
    p = verify_product(signed(ARGUS), CODE_KEYS)
    assert p.code == "argus" and p.kid == "code-test" and [a.path for a in p.apis] == ["/v1/", "/v2/", "/nlp/"]


def test_edited_file_refused():
    head, body, sig = signed(ARGUS).split(".")
    edited = b64e(b64d(body).replace(b'"feature":"nlp"', b'"feature":"etl"'))
    assert edited != body
    with pytest.raises(FormatError, match="edited"):
        verify_product(f"{head}.{edited}.{sig}", CODE_KEYS)


def test_file_signed_by_someone_else_refused():
    with pytest.raises(FormatError, match="edited"):
        verify_product(signed(ARGUS, key=Ed25519PrivateKey.generate()), CODE_KEYS)
    with pytest.raises(FormatError, match="does not trust"):
        verify_product(signed(ARGUS, kid="other"), CODE_KEYS)


def test_signature_does_not_carry_over_from_other_things_signed_with_the_same_key():
    """The code manifest is signed with this key too, over bare JSON. That must not pass as a product file."""
    _, body, _ = signed(ARGUS).split(".")
    bare = b64e(CODE_KEY.sign(b64d(body)))
    with pytest.raises(FormatError):
        verify_product(f"INNEFU-PRD1.{body}.{bare}", CODE_KEYS)


@pytest.mark.parametrize("token", ["", "x", "INNEFU-PRD1.a.b", "INNEFU-LIC4.e30.e30", "INNEFU-PRD1.e30.e30", "INNEFU-PRD1.W10.e30"])
def test_rubbish_refused(token):
    with pytest.raises(FormatError):
        verify_product(token, CODE_KEYS)


@pytest.mark.parametrize("old,new,says", [
    ('path = "/v1/"', 'path = "/v1"', "path"),
    ('path = "/v1/"', 'path = "/"', "path"),
    ('path = "/v1/"', 'path = "/a/../b/"', "path"),
    ('path = "/v1/"', 'path = "/v2/"', "unique"),
    ('path = "/v1/"', 'path = "/__licence/"', "path"),
    ('feature = "nlp"', 'feature = "translation"', "not listed"),
    ('revision = 1', 'revision = 0', "revision"),
    ('revision = 1', 'revison = 1', "revis"),
    ('usual_address = "http://nginx-v1:80"', 'usual_address = "nginx-v1"', "usual_address"),
    ('[features]', '[feature]', "unknown section"),
    ('code = "argus"', 'code = ', "TOML"),
])
def test_mistakes_in_the_text_file_are_named(old, new, says):
    assert old in ARGUS
    with pytest.raises(FormatError, match=says):
        parse_product(ARGUS.replace(old, new, 1))


# ---- a second product: one more file, nothing else ---------------------------------------------------------
def test_adding_a_product_is_adding_a_file(config_dir, policy):
    assert {r.product for r in policy.routes} == {"argus"}
    (config_dir / "products" / "sample.product").write_text(signed(SAMPLE))
    both = build_policy(load_products(config_dir / "products", CODE_KEYS))
    assert {r.prefix for r in both.routes} == {"/v1/", "/v2/", "/nlp/", "/sample/"}
    assert both.revisions == {"argus": 1, "sample": 1}


def test_clashing_products_refused(config_dir):
    (config_dir / "products" / "sample.product").write_text(signed(SAMPLE.replace("/sample/", "/v1/")))
    with pytest.raises(ConfigError, match="both use the path /v1/"):
        build_policy(load_products(config_dir / "products", CODE_KEYS))
    (config_dir / "products" / "sample.product").write_text(signed(ARGUS))
    with pytest.raises(ConfigError, match="two product files"):
        build_policy(load_products(config_dir / "products", CODE_KEYS))


def test_one_bad_file_stops_the_start(config_dir):
    (config_dir / "products" / "bad.product").write_text("nonsense")
    with pytest.raises(ConfigError, match="bad.product"):
        load_products(config_dir / "products", CODE_KEYS)


def test_no_products_yet_means_nothing_is_open(tmp_path):
    policy = build_policy(load_products(tmp_path, CODE_KEYS))
    assert policy.routes == () and policy.enforce == ()


def test_nested_paths_the_longest_wins():
    from manager.app import match_route
    p = parse_product(ARGUS.replace('path = "/nlp/"', 'path = "/v1/nlp/"\nproduct_path = "/nlp/"'))
    policy = build_policy([p])
    assert match_route(policy, "/v1/nlp/x").feature == "nlp" and match_route(policy, "/v1/x").feature == "analytics"
    assert match_route(policy, "/v1/nlp/x").product_path == "/nlp/"


# ---- site.toml -----------------------------------------------------------------------------------------------
def test_site_file_needs_no_editing_for_a_standard_install(config_dir):
    products = load_products(config_dir / "products", CODE_KEYS)
    (config_dir / "site.toml").write_text(site_file(products))
    site = load_site(config_dir / "site.toml", build_policy(products))
    assert site.upstreams["/v1/"] == "http://nginx-v1:80" and site.ports == {8101: "/v1/", 8102: "/v2/", 8103: "/nlp/"}
    assert site.groups == {"argus-etl": ["innefu-etl"]} and site.public_port == 8080 and site.upstream_verify


def test_site_file_keeps_what_was_corrected_here(config_dir):
    f = config_dir / "site.toml"
    f.write_text('[site]\npublic_port = 9443\nupstream_verify = false\n[upstreams]\n"/v1/" = "http://argus_nginx_1:8080"\n"/v2/" = "https://b:443"\n'
                 '"/nlp/" = "http://c:1"\n[ports]\n9101 = "/v1/"\n[groups.argus-etl]\ncontainers = ["etl_a", "etl_b"]\nstart_when_running = false\n')
    (config_dir / "products" / "sample.product").write_text(signed(SAMPLE))
    products = load_products(config_dir / "products", CODE_KEYS)
    text = site_file(products, f)
    f.write_text(text)
    site = load_site(f, build_policy(products))
    assert site.upstreams["/v1/"] == "http://argus_nginx_1:8080" and site.upstreams["/sample/"] == "http://sample-web:8000"
    assert site.ports == {9101: "/v1/", 8201: "/sample/"}                 # a removed port stays removed, a new product's is added
    assert site.public_port == 9443 and not site.upstream_verify and site.groups == {"argus-etl": ["etl_a", "etl_b"]}
    assert tomllib.loads(text)["groups"]["argus-etl"]["start_when_running"] is False
    assert site_file(products, f) == text                                # running it again changes nothing


@pytest.mark.parametrize("change,says", [
    (('"/v1/" = "http://up-v1:80"', ''), "needs an address"),
    (('"/v1/" = "http://up-v1:80"', '"/v1/" = "ftp://x"'), "needs an address"),
    (('"/v1/" = "http://up-v1:80"', '"/v1/" = "http://up-v1:80"\n"/extra/" = "http://x:80"'), "no product file allows"),
    (('8101 = "/v1/"', '8101 = "/other/"'), "no product file allows"),
    (('8101 = "/v1/"', '8080 = "/v1/"'), "used twice"),
    (('8101 = "/v1/"', '10443 = "/v1/"'), "used twice"),
    (('8101 = "/v1/"', '99999 = "/v1/"'), "not a port"),
    (('containers = ["innefu-etl"]', 'containers = []'), "groups.argus-etl"),
    (('containers = ["innefu-etl"]', 'containers = ["../x"]'), "groups.argus-etl"),
])
def test_site_mistakes_are_named(config_dir, site, policy, change, says):
    f = config_dir / "site.toml"
    assert change[0] in f.read_text()
    f.write_text(f.read_text().replace(*change))
    with pytest.raises(ConfigError, match=says):
        load_site(f, policy)


def test_plan_for_the_installer(policy, site):
    lines = plan_lines(policy, site)
    assert "public 8080 8080" in lines and "upstream /v1/ http://up-v1:80" in lines
    assert "port 443 10443 /v2/" in lines and "container innefu-etl argus-etl" in lines
    assert inner_port(8101) == 8101


# ---- no going back to an older product file --------------------------------------------------------------------
def test_older_product_file_refused_once_a_newer_was_used(installed, config_dir, site, office, clock, machine):
    def guard_with(revision):
        (config_dir / "products" / "argus.product").write_text(signed(ARGUS.replace("revision = 1", f"revision = {revision}")))
        policy = build_policy(load_products(config_dir / "products", CODE_KEYS))
        return Guard(Paths(site.data_dir, site.backup_dir), policy, office.keys, now_fn=clock.now, mono_fn=clock.mono,
                     ids_fn=machine.raw)
    assert guard_with(3).evaluate().valid
    ev = guard_with(2).evaluate()
    assert ev.state == "invalid" and ev.reason == "product_file_old"
    assert guard_with(3).evaluate().valid


def test_product_revisions_survive_a_new_licence(installed, config_dir, site, office, clock, machine):
    g, server = installed
    g.evaluate()
    g.install_licence(office.licence(server, seq=2))
    from manager.store import StateStore
    state, backup = StateStore(g.paths, g._server_key()).load()
    assert state["product_files"] == backup["product_files"] == {"argus": 1}


# ---- the commands the installer uses --------------------------------------------------------------------------
def test_installer_commands(config_dir, monkeypatch, capsys, office, tmp_path):
    import json

    from licensing_common.crypto import ed25519_public_b64
    from manager import cli
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"licence": {office.kid: ed25519_public_b64(office.key)}, "code": {"code-test": ed25519_public_b64(CODE_KEY)}}))
    monkeypatch.setenv("INNEFU_TRUSTED_KEYS_FILE", str(keys))
    monkeypatch.setenv("INNEFU_CONFIG", str(config_dir))
    assert cli.main(["products"]) == 0 and "argus revision 1: Argus" in capsys.readouterr().out
    assert cli.main(["site-file"]) == 0
    (config_dir / "site.toml").write_text(capsys.readouterr().out)
    assert cli.main(["plan"]) == 0 and "port 8101 8101 /v1/" in capsys.readouterr().out
    (config_dir / "products" / "argus.product").write_text("damaged")
    assert cli.main(["products"]) == 1 and "argus.product" in capsys.readouterr().err


def test_issuer_catalogue_comes_from_the_same_file(monkeypatch):
    """issuer-cli add-product --file: what can be sold is what the product file lists."""
    from types import SimpleNamespace

    from issuer import cli
    saved = []
    monkeypatch.setattr(cli.Settings, "from_env", classmethod(lambda c: None))
    monkeypatch.setattr(cli, "_session", lambda s: SimpleNamespace(commit=lambda: None))
    monkeypatch.setattr(cli.service, "upsert_product", lambda db, s, actor, code, name, features: saved.append((code, name, features)))
    assert cli.main(["add-product", "--file", str(ROOT / "products" / "argus.toml")]) == 0
    assert saved == [("argus", "Argus", ["analytics", "nlp", "etl", "ocr", "export"])]
    assert cli.main(["add-product", "argus"]) == 1
