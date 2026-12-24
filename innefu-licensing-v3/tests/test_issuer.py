"""The issuer: login, tokens, roles, maker-checker approval, catalogue rules, secrets handling, audit."""
import json
import sqlite3
import uuid
from datetime import timedelta

import jwt
import pytest
from fastapi.testclient import TestClient

from issuer import service
from issuer.api import create_app
from issuer.db import init_db, make_engine, make_sessionmaker, utcnow
from issuer.keystore import Keystore, KeystoreError, create_or_rotate
from issuer.settings import Settings
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from licensing_common.crypto import b64e, x25519_public_raw
from licensing_common.formats import (ServerIdentity, hash_component, make_server_request, read_server_request,
                                      verify_licence)

PW = "Str0ng-Passw0rd!"


@pytest.fixture
def issuer(tmp_path):
    s = Settings(database_url=f"sqlite:///{(tmp_path / 'issuer.db').as_posix()}", keystore_path=tmp_path / "ks.json",
                 key_passphrase="correct horse battery", jwt_secret="j" * 48, audit_key="a" * 48,
                 lockout_threshold=5, login_rate_per_minute=1000)
    create_or_rotate(s.keystore_path, s.key_passphrase, kid="lic-test")
    ks = Keystore(s.keystore_path, s.key_passphrase)
    engine = make_engine(s.database_url)
    init_db(engine)
    db = make_sessionmaker(engine)()
    for name, roles in (("admin1", {"admin"}), ("rep1", {"rep"}), ("rep2", {"rep"}), ("boss1", {"approver"}),
                        ("both1", {"rep", "approver"})):
        service.create_user(db, s, "cli", name, PW, roles)
    service.upsert_product(db, s, "cli", "argus", "Argus", ["analytics", "nlp", "etl"])
    db.commit()
    client = TestClient(create_app(s, ks), raise_server_exceptions=False)

    def login(user, password=PW):
        return client.post("/api/auth/login", json={"username": user, "password": password})

    def auth(user):
        return {"Authorization": "Bearer " + login(user).json()["access_token"]}

    return {"c": client, "s": s, "ks": ks, "login": login, "auth": auth, "db_path": tmp_path / "issuer.db"}


def server_request(tag=None, key=None, **changes) -> str:
    """What  licence-manager register-server  prints on a pretend machine. Same tag: the same machine."""
    tag = tag or uuid.uuid4().hex
    parts = {n: hash_component(n, f"{n}-{tag}") for n in ("product_uuid", "machine_id", "mac", "disk")}
    parts.update({n: hash_component(n, v) for n, v in changes.items()})
    key = key or b64e(x25519_public_raw(X25519PrivateKey.generate()))
    return make_server_request(ServerIdentity(public_key=key, anchor="product_uuid", components=parts))


def new_customer(i, name="Acme Police", by="rep1"):
    r = i["c"].post("/api/customers", json={"name": name}, headers=i["auth"](by))
    assert r.status_code == 201, r.text
    return r.json()


def add_server(i, customer_id, name="Main server", by="rep1", request=None):
    return i["c"].post(f"/api/customers/{customer_id}/servers", headers=i["auth"](by),
                       json={"name": name, "server_request": request or server_request()})


def new_server(i, customer="Acme Police", by="rep1", request=None, name="Main server"):
    r = add_server(i, new_customer(i, customer, by)["id"], name, by, request)
    assert r.status_code == 201, r.text
    return r.json()


def get_server(i, sid):
    return i["c"].get(f"/api/servers/{sid}", headers=i["auth"]("rep1")).json()


def new_request(i, server_id, by="rep1", **kw):
    body = {"server_id": server_id, "kind": "new", "items": {"argus": ["analytics", "etl"]}, "valid_days": 90}
    body.update(kw)
    return i["c"].post("/api/requests", json=body, headers=i["auth"](by))


def download(i, licence_id, by="rep1"):
    text = i["c"].get(f"/api/licences/{licence_id}/download", headers=i["auth"](by)).text
    return verify_licence(text, i["ks"].public_keys())


def issue(i, server_id, approver="boss1", **kw):
    r = new_request(i, server_id, **kw)
    assert r.status_code == 201, r.text
    a = i["c"].post(f"/api/requests/{r.json()['id']}/approve", json={"note": "paid"}, headers=i["auth"](approver))
    assert a.status_code == 200, a.text
    return a.json()


# ---- login and tokens ------------------------------------------------------------------------------------
def test_login_and_me(issuer):
    r = issuer["login"]("rep1")
    assert r.status_code == 200 and r.json()["roles"] == ["rep"]
    me = issuer["c"].get("/api/me", headers={"Authorization": "Bearer " + r.json()["access_token"]})
    assert me.json()["username"] == "rep1" and "password_hash" not in me.json()


def test_wrong_password_and_unknown_user_look_the_same(issuer):
    a, b = issuer["login"]("rep1", "nope"), issuer["login"]("nobody", "nope")
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_lockout_after_repeated_failures(issuer):
    for _ in range(5):
        issuer["login"]("rep2", "wrong-password")
    r = issuer["login"]("rep2")                         # right password, still locked
    assert r.status_code == 401


def _session(i):
    engine = make_engine(i["s"].database_url)
    return make_sessionmaker(engine)()


def _try(i, user, password, address):
    from issuer.auth import AuthError, login
    db = _session(i)
    try:
        login(db, i["s"], user, password, address)
        return "ok"
    except AuthError as e:
        return e.status
    finally:
        db.commit()
        db.close()


def test_lockout_is_per_address(issuer):
    for _ in range(5):
        _try(issuer, "rep2", "wrong-password", "10.0.0.66")       # a stranger guessing
    assert _try(issuer, "rep2", PW, "10.0.0.66") == 401            # locked at the stranger's address
    assert _try(issuer, "rep2", PW, "10.0.0.5") == "ok"             # the real rep elsewhere still gets in


def test_many_addresses_lock_the_user_everywhere(issuer):
    issuer["s"].user_lock_threshold = 12
    for n in range(12):
        _try(issuer, "rep2", "wrong-password", f"10.0.1.{n}")
    assert _try(issuer, "rep2", PW, "10.0.9.9") == 401


def test_admin_password_reset_lifts_a_lock(issuer):
    for _ in range(5):
        _try(issuer, "rep2", "wrong-password", "10.0.0.66")
    admin = issuer["auth"]("admin1")
    uid = next(u["id"] for u in issuer["c"].get("/api/users", headers=admin).json() if u["username"] == "rep2")
    assert issuer["c"].post(f"/api/users/{uid}/password", json={"new_password": "Res3t-Passw0rd!"}, headers=admin).status_code == 200
    assert _try(issuer, "rep2", "Res3t-Passw0rd!", "10.0.0.66") == "ok"


def test_login_rate_limit(issuer):
    issuer["s"].login_rate_per_minute = 3
    app = create_app(issuer["s"], issuer["ks"])
    c = TestClient(app)
    codes = [c.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code for _ in range(5)]
    assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]


def test_forged_and_alg_none_tokens_rejected(issuer):
    good = issuer["login"]("admin1").json()["access_token"]
    claims = jwt.decode(good, options={"verify_signature": False})
    claims["roles"] = ["admin", "approver"]
    forged = jwt.encode(claims, "wrong-secret-" * 4, algorithm="HS256")
    none_tok = jwt.encode(claims, key=None, algorithm="none")
    for t in (forged, none_tok, good[:-4] + "AAAA", "garbage"):
        assert issuer["c"].get("/api/me", headers={"Authorization": f"Bearer {t}"}).status_code == 401


def test_expired_token_rejected(issuer):
    tok = issuer["login"]("rep1").json()["access_token"]
    claims = jwt.decode(tok, options={"verify_signature": False})
    claims["exp"] = int((utcnow() - timedelta(minutes=1)).timestamp())
    old = jwt.encode(claims, issuer["s"].jwt_secret, algorithm="HS256")
    assert issuer["c"].get("/api/me", headers={"Authorization": f"Bearer {old}"}).status_code == 401


def test_disabling_a_user_kills_their_tokens(issuer):
    rep = issuer["auth"]("rep2")
    uid = issuer["c"].get("/api/me", headers=rep).json()["id"]
    issuer["c"].post(f"/api/users/{uid}/disable", headers=issuer["auth"]("admin1"))
    assert issuer["c"].get("/api/me", headers=rep).status_code == 401
    assert issuer["login"]("rep2").status_code == 401


def test_password_change_kills_old_tokens(issuer):
    rep = issuer["auth"]("rep2")
    assert issuer["c"].post("/api/me/password", json={"current_password": PW, "new_password": "An0ther-Passw0rd!"}, headers=rep).status_code == 200
    assert issuer["c"].get("/api/me", headers=rep).status_code == 401


def test_weak_passwords_refused(issuer):
    for pw in ("short1!", "alllowercaseletters", "newuser1-Password!"):
        r = issuer["c"].post("/api/users", json={"username": "newuser1", "password": pw, "roles": ["rep"]},
                             headers=issuer["auth"]("admin1"))
        assert r.status_code == 400


# ---- roles and maker-checker ---------------------------------------------------------------------------
def test_role_boundaries(issuer):
    c, auth = issuer["c"], issuer["auth"]
    assert c.post("/api/users", json={"username": "x1x", "password": PW, "roles": ["admin"]}, headers=auth("rep1")).status_code == 403
    assert c.get("/api/audit", headers=auth("boss1")).status_code == 403
    sid = new_server(issuer)["id"]
    assert new_request(issuer, sid, by="boss1").status_code == 403    # approvers do not request
    assert new_request(issuer, sid, by="admin1").status_code == 403   # nor do admins
    rid = new_request(issuer, sid).json()["id"]
    assert c.post(f"/api/requests/{rid}/approve", json={}, headers=auth("rep2")).status_code == 403


def test_nobody_approves_their_own_request(issuer):
    sid = new_server(issuer, by="both1")["id"]
    rid = new_request(issuer, sid, by="both1").json()["id"]
    r = issuer["c"].post(f"/api/requests/{rid}/approve", json={}, headers=issuer["auth"]("both1"))
    assert r.status_code == 403 and "second person" in r.json()["detail"]
    assert issuer["c"].post(f"/api/requests/{rid}/approve", json={}, headers=issuer["auth"]("boss1")).status_code == 200


def test_request_decided_only_once(issuer):
    sid = new_server(issuer)["id"]
    rid = new_request(issuer, sid).json()["id"]
    boss = issuer["auth"]("boss1")
    assert issuer["c"].post(f"/api/requests/{rid}/reject", json={"note": "unpaid"}, headers=boss).status_code == 200
    assert issuer["c"].post(f"/api/requests/{rid}/approve", json={}, headers=boss).status_code == 409


def test_old_pending_request_cannot_be_approved(issuer):
    sid = new_server(issuer)["id"]
    rid = new_request(issuer, sid).json()["id"]
    con = sqlite3.connect(issuer["db_path"])
    con.execute("UPDATE licence_requests SET requested_at = '2020-01-01 00:00:00' WHERE id = ?", (rid,))
    con.commit()
    r = issuer["c"].post(f"/api/requests/{rid}/approve", json={}, headers=issuer["auth"]("boss1"))
    assert r.status_code == 409


# ---- catalogue and limits ----------------------------------------------------------------------------------
@pytest.mark.parametrize("change", [
    {"items": {"argus": ["teleport"]}}, {"items": {"nosuch": ["x"]}}, {"items": {}},
    {"valid_days": 0}, {"valid_days": 367}, {"grace_days": 31}, {"kind": "free"}, {"surprise": 1}])
def test_bad_requests_refused(issuer, change):
    sid = new_server(issuer)["id"]
    assert new_request(issuer, sid, **change).status_code in (400, 422)


def test_oversized_body_refused(issuer):
    r = issuer["c"].post("/api/customers", content=b"x" * 70_000, headers={**issuer["auth"]("rep1"),
                                                                          "Content-Type": "application/json"})
    assert r.status_code == 413


# ---- what gets issued ------------------------------------------------------------------------------------
def test_licence_is_signed_bound_and_names_both_people(issuer):
    request = server_request()
    srv = new_server(issuer, request=request)
    lic = download(issuer, issue(issuer, srv["id"])["id"])
    ident = read_server_request(request)
    assert lic.issued_by == "rep1" and lic.approved_by == "boss1" and lic.customer_name == "Acme Police"
    assert lic.products == {"argus": ["analytics", "etl"]} and lic.server.server_id == srv["id"]
    assert lic.server.key_fp == ident.key_fp and lic.server.components == ident.components
    assert (lic.server.anchor, lic.server.threshold) == ("product_uuid", 3)


def test_sequence_rises_and_renewal_continues_from_old_expiry(issuer):
    sid = new_server(issuer)["id"]
    first = issue(issuer, sid, valid_days=90)
    second = issue(issuer, sid, kind="renewal", valid_days=90)
    assert (first["seq"], second["seq"]) == (1, 2)
    from datetime import datetime
    gap = datetime.fromisoformat(second["expires_at"]) - datetime.fromisoformat(first["expires_at"])
    assert timedelta(days=89) < gap <= timedelta(days=90)


def test_only_requester_approver_or_admin_may_download(issuer):
    sid = new_server(issuer)["id"]
    lid = issue(issuer, sid)["id"]
    c, auth = issuer["c"], issuer["auth"]
    for user, code in (("rep1", 200), ("boss1", 200), ("admin1", 200), ("rep2", 404), ("both1", 404)):
        assert c.get(f"/api/licences/{lid}/download", headers=auth(user)).status_code == code


# ---- servers: one licence, one machine -----------------------------------------------------------------------
def test_approver_sees_what_identifies_the_server(issuer):
    request = server_request()
    m = new_server(issuer, request=request)["machine"]
    assert m["check_code"] == read_server_request(request).check_code
    assert m["must_match"] == "product_uuid" and m["matches_needed"] == 3 and m["weak_identity"] is False
    weak = make_server_request(ServerIdentity(public_key=server_public_key(), anchor="machine_id", components={
        "machine_id": hash_component("machine_id", "x"), "mac": hash_component("mac", "y")}))
    m = new_server(issuer, "Weak Org", request=weak)["machine"]
    assert m["weak_identity"] is True and m["matches_needed"] == 2


def server_public_key() -> str:
    return b64e(x25519_public_raw(X25519PrivateKey.generate()))


def test_each_server_has_its_own_licences(issuer):
    cid = new_customer(issuer)["id"]
    a, b = (add_server(issuer, cid, n).json()["id"] for n in ("Delhi", "Jaipur"))
    assert add_server(issuer, cid, "delhi").status_code == 409              # same name, other case
    first, second = issue(issuer, a), issue(issuer, b)
    assert first["seq"] == second["seq"] == 1
    assert download(issuer, first["id"]).server != download(issuer, second["id"]).server
    listed = issuer["c"].get(f"/api/servers?customer_id={cid}", headers=issuer["auth"]("boss1")).json()
    assert {s["name"] for s in listed} == {"Delhi", "Jaipur"}


def test_one_machine_registers_only_once_across_customers(issuer):
    new_server(issuer, "First Org", request=server_request("box1"))
    other = new_customer(issuer, "Second Org")["id"]
    r = add_server(issuer, other, request=server_request("box1"))            # new key, same machine
    assert r.status_code == 409 and "already registered" in r.json()["detail"]
    used = server_request("box2")
    assert add_server(issuer, other, request=used).status_code == 201
    assert add_server(issuer, other, "Again", request=used).status_code == 409


def test_retired_server_gets_no_licence_and_frees_the_machine(issuer):
    sid = new_server(issuer, request=server_request("box1"))["id"]
    c, rep = issuer["c"], issuer["auth"]("rep1")
    pending = new_request(issuer, sid).json()["id"]
    assert c.post(f"/api/servers/{sid}/retire", headers=rep).json()["active"] is False
    assert new_request(issuer, sid).status_code == 404
    assert c.post(f"/api/requests/{pending}/approve", json={}, headers=issuer["auth"]("boss1")).status_code == 404
    assert new_server(issuer, "Next Org", request=server_request("box1"))["active"]


@pytest.mark.parametrize("bad", ["", "short", "INNEFU-SRV1.e30.x", "A" * 1500, "x" * 2500])
def test_bad_server_requests_refused(issuer, bad):
    cid = new_customer(issuer)["id"]
    assert issuer["c"].post(f"/api/customers/{cid}/servers", json={"name": "Main", "server_request": bad},
                            headers=issuer["auth"]("rep1")).status_code in (400, 422)


@pytest.mark.parametrize("key", [b64e(bytes(32)), b64e(b"\x01" + bytes(31))])
def test_unusable_keys_refused(issuer, key):
    cid = new_customer(issuer)["id"]
    assert add_server(issuer, cid, request=server_request(key=key)).status_code == 400


def test_issuer_never_shows_or_stores_a_private_key(issuer):
    sid = new_server(issuer)["id"]
    issue(issuer, sid)
    text = json.dumps(issuer["c"].get("/api/servers", headers=issuer["auth"]("rep1")).json())
    con = sqlite3.connect(issuer["db_path"])
    columns = [r[1] for r in con.execute("PRAGMA table_info(servers)")]
    assert "private" not in text and not any("private" in c for c in columns)


# ---- replacing a server's machine or key ------------------------------------------------------------------------
def request_change(i, sid, by="rep1", request=None):
    return i["c"].post(f"/api/servers/{sid}/replace", headers=i["auth"](by),
                       json={"server_request": request or server_request(), "note": "rebuilt"})


def decide(i, kid, what="approve", by="boss1"):
    return i["c"].post(f"/api/server-changes/{kid}/{what}", json={"note": "seen"}, headers=i["auth"](by))


def test_server_change_needs_a_second_person_and_reissues_the_licence(issuer):
    srv = new_server(issuer)
    sid, before = srv["id"], srv["machine"]["check_code"]
    first = issue(issuer, sid)
    new = server_request()
    r = request_change(issuer, sid, request=new)
    assert r.status_code == 201 and r.json()["status"] == "pending"
    assert r.json()["changed_identifiers"] == ["disk", "mac", "machine_id", "product_uuid"]
    kid = r.json()["id"]
    assert get_server(issuer, sid)["machine"]["check_code"] == before          # nothing changes before approval
    assert decide(issuer, kid, by="rep1").status_code == 403
    a = decide(issuer, kid)
    assert a.status_code == 200 and a.json()["server"]["version"] == 2
    lic = download(issuer, a.json()["licence"]["id"])
    assert lic.server.key_fp == read_server_request(new).key_fp and lic.seq == 2
    assert lic.expires_at.isoformat() == first["expires_at"]                   # no extra time
    assert lic.products == {"argus": ["analytics", "etl"]} and (lic.issued_by, lic.approved_by) == ("rep1", "boss1")
    assert decide(issuer, kid).status_code == 409


def test_server_change_without_a_running_licence_issues_none(issuer):
    sid = new_server(issuer)["id"]
    a = decide(issuer, request_change(issuer, sid).json()["id"])
    assert a.status_code == 200 and a.json()["licence"] is None


def test_same_machine_may_get_a_new_key(issuer):
    sid = new_server(issuer, request=server_request("box1"))["id"]
    r = request_change(issuer, sid, request=server_request("box1", mac="new-card"))
    assert r.json()["changed_identifiers"] == ["mac"]
    assert decide(issuer, r.json()["id"]).status_code == 200


def test_nobody_approves_their_own_server_change(issuer):
    sid = new_server(issuer, by="both1")["id"]
    kid = request_change(issuer, sid, by="both1").json()["id"]
    r = decide(issuer, kid, by="both1")
    assert r.status_code == 403 and "second person" in r.json()["detail"]


def test_rejected_server_change_changes_nothing(issuer):
    sid = new_server(issuer)["id"]
    kid = request_change(issuer, sid).json()["id"]
    assert decide(issuer, kid, "reject").status_code == 200
    assert get_server(issuer, sid)["version"] == 1 and decide(issuer, kid).status_code == 409


def test_server_change_cannot_take_another_servers_machine(issuer):
    new_server(issuer, "Holder Org", request=server_request("box1"))
    sid = new_server(issuer, "Other Org")["id"]
    assert request_change(issuer, sid, request=server_request("box1")).status_code == 409
    assert request_change(issuer, sid, by="boss1").status_code == 403         # approvers do not request
    kid = request_change(issuer, sid, request=server_request("box2")).json()["id"]
    new_server(issuer, "Quick Org", request=server_request("box2"))            # registered in the meantime
    assert decide(issuer, kid).status_code == 409


def test_old_server_change_cannot_be_approved(issuer):
    sid = new_server(issuer)["id"]
    kid = request_change(issuer, sid).json()["id"]
    con = sqlite3.connect(issuer["db_path"])
    con.execute("UPDATE server_change_requests SET requested_at = '2020-01-01 00:00:00' WHERE id = ?", (kid,))
    con.commit()
    assert decide(issuer, kid).status_code == 409


def test_a_version_2_database_is_refused(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE customers (id TEXT, public_key TEXT)")
    con.commit()
    with pytest.raises(RuntimeError, match="version 2"):
        init_db(make_engine(f"sqlite:///{path.as_posix()}"))


def test_public_keys_endpoint_has_only_public_keys(issuer):
    out = issuer["c"].get("/api/public-keys").json()
    assert set(out) == {"active", "keys"} and all(len(v) == 43 for v in out["keys"].values())


def test_keystore_is_encrypted_and_needs_the_passphrase(issuer):
    text = issuer["s"].keystore_path.read_text()
    assert "private" in text and issuer["ks"].public["lic-test"] in text
    from licensing_common.crypto import ed25519_private_raw, b64e
    assert b64e(ed25519_private_raw(issuer["ks"].signing_key)) not in text
    with pytest.raises(KeystoreError):
        Keystore(issuer["s"].keystore_path, "wrong passphrase!!")


# ---- audit ------------------------------------------------------------------------------------------------
def test_audit_chain_verifies_and_catches_edits_and_deletions(issuer):
    sid = new_server(issuer)["id"]
    issue(issuer, sid)
    admin = issuer["auth"]("admin1")
    v = issuer["c"].get("/api/audit/verify", headers=admin).json()
    assert v["ok"] and v["entries"] > 5
    actions = [e["action"] for e in issuer["c"].get("/api/audit", headers=admin).json()]
    assert "licence.issued" in actions and "customer.created" in actions

    con = sqlite3.connect(issuer["db_path"])
    con.execute("UPDATE audit_log SET actor = 'someone-else' WHERE action = 'licence.issued'")
    con.commit()
    assert issuer["c"].get("/api/audit/verify", headers=admin).json()["ok"] is False
    con.execute("UPDATE audit_log SET actor = 'boss1' WHERE action = 'licence.issued'")
    con.execute("DELETE FROM audit_log WHERE id = 3")
    con.commit()
    v = issuer["c"].get("/api/audit/verify", headers=admin).json()
    assert v["ok"] is False and "missing" in v["problem"]


def test_errors_reveal_no_internals(issuer):
    r = issuer["c"].get("/api/requests/00000000-0000-0000-0000-000000000000", headers=issuer["auth"]("rep1"))
    assert r.status_code == 404 and set(r.json()) == {"detail"}
    r = issuer["c"].post("/api/requests", content=b"{bad json", headers={**issuer["auth"]("rep1"),
                                                                           "Content-Type": "application/json"})
    assert r.status_code == 422 and "Traceback" not in r.text


def test_anchor_catches_the_newest_entries_being_cut_off(issuer, tmp_path):
    from issuer import audit
    sid = new_server(issuer)["id"]
    issue(issuer, sid)
    anchors = tmp_path / "anchors.log"
    db = _session(issuer)
    key = issuer["s"].audit_key.encode()
    a = audit.write_anchor(db, key, anchors)
    db.close()
    con = sqlite3.connect(issuer["db_path"])
    con.execute("DELETE FROM audit_log WHERE id = ?", (a["entries"],))     # remove the newest entry
    con.commit()
    db = _session(issuer)
    assert audit.verify(db, key)["ok"] is True                              # the chain alone cannot tell
    result = audit.verify(db, key, anchors)
    assert result["ok"] is False and "removed" in result["problem"]
    anchors.write_text(anchors.read_text().replace('"entries": ', '"entries": 1'))
    assert audit.verify(db, key, anchors)["problem"] == "an audit anchor was edited"
