"""The issuer: login, tokens, roles, maker-checker approval, catalogue rules, secrets handling, audit."""
import json
import sqlite3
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
from licensing_common.formats import verify_card, verify_licence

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


def server_key() -> str:
    """The public key a client server shows after  licence-manager create-key."""
    return b64e(x25519_public_raw(X25519PrivateKey.generate()))


def new_customer(i, name="Acme Police", by="rep1", public_key=None):
    r = i["c"].post("/api/customers", json={"name": name, "public_key": public_key or server_key()},
                    headers=i["auth"](by))
    assert r.status_code == 201, r.text
    return r.json()


def new_request(i, customer_id, by="rep1", **kw):
    body = {"customer_id": customer_id, "kind": "new", "items": {"argus": ["analytics", "etl"]}, "valid_days": 90}
    body.update(kw)
    return i["c"].post("/api/requests", json=body, headers=i["auth"](by))


def issue(i, customer_id, approver="boss1", **kw):
    r = new_request(i, customer_id, **kw)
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
    cust = new_customer(issuer)
    assert new_request(issuer, cust["customer"]["id"], by="boss1").status_code == 403    # approvers do not request
    assert new_request(issuer, cust["customer"]["id"], by="admin1").status_code == 403   # nor do admins
    rid = new_request(issuer, cust["customer"]["id"]).json()["id"]
    assert c.post(f"/api/requests/{rid}/approve", json={}, headers=auth("rep2")).status_code == 403


def test_nobody_approves_their_own_request(issuer):
    cust = new_customer(issuer, by="both1")
    rid = new_request(issuer, cust["customer"]["id"], by="both1").json()["id"]
    r = issuer["c"].post(f"/api/requests/{rid}/approve", json={}, headers=issuer["auth"]("both1"))
    assert r.status_code == 403 and "second person" in r.json()["detail"]
    assert issuer["c"].post(f"/api/requests/{rid}/approve", json={}, headers=issuer["auth"]("boss1")).status_code == 200


def test_request_decided_only_once(issuer):
    cust = new_customer(issuer)
    rid = new_request(issuer, cust["customer"]["id"]).json()["id"]
    boss = issuer["auth"]("boss1")
    assert issuer["c"].post(f"/api/requests/{rid}/reject", json={"note": "unpaid"}, headers=boss).status_code == 200
    assert issuer["c"].post(f"/api/requests/{rid}/approve", json={}, headers=boss).status_code == 409


def test_old_pending_request_cannot_be_approved(issuer):
    cust = new_customer(issuer)
    rid = new_request(issuer, cust["customer"]["id"]).json()["id"]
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
    cust = new_customer(issuer)
    assert new_request(issuer, cust["customer"]["id"], **change).status_code in (400, 422)


def test_oversized_body_refused(issuer):
    r = issuer["c"].post("/api/customers", content=b"x" * 70_000, headers={**issuer["auth"]("rep1"),
                                                                          "Content-Type": "application/json"})
    assert r.status_code == 413


# ---- what gets issued ------------------------------------------------------------------------------------
def test_licence_is_signed_bound_and_names_both_people(issuer):
    cust = new_customer(issuer)
    lic_meta = issue(issuer, cust["customer"]["id"])
    token = issuer["c"].get(f"/api/licences/{lic_meta['id']}/download", headers=issuer["auth"]("rep1")).text
    lic = verify_licence(token, issuer["ks"].public_keys())
    assert lic.issued_by == "rep1" and lic.approved_by == "boss1"
    assert lic.customer_key_fp == cust["customer"]["key_fp"] and lic.products == {"argus": ["analytics", "etl"]}
    card = verify_card(cust["card"], issuer["ks"].public_keys())
    assert card.fingerprint == lic.customer_key_fp and card.customer_id == cust["customer"]["id"]


def test_sequence_rises_and_renewal_continues_from_old_expiry(issuer):
    cid = new_customer(issuer)["customer"]["id"]
    first = issue(issuer, cid, valid_days=90)
    second = issue(issuer, cid, kind="renewal", valid_days=90)
    assert (first["seq"], second["seq"]) == (1, 2)
    from datetime import datetime
    gap = datetime.fromisoformat(second["expires_at"]) - datetime.fromisoformat(first["expires_at"])
    assert timedelta(days=89) < gap <= timedelta(days=90)


def test_only_requester_approver_or_admin_may_download(issuer):
    cid = new_customer(issuer)["customer"]["id"]
    lid = issue(issuer, cid)["id"]
    c, auth = issuer["c"], issuer["auth"]
    for user, code in (("rep1", 200), ("boss1", 200), ("admin1", 200), ("rep2", 404), ("both1", 404)):
        assert c.get(f"/api/licences/{lid}/download", headers=auth(user)).status_code == code


def test_issuer_only_ever_receives_a_public_key(issuer):
    cust = new_customer(issuer)
    assert set(cust) == {"customer", "card"}
    text = json.dumps(issuer["c"].get("/api/customers", headers=issuer["auth"]("rep1")).json())
    assert "private" not in text and "install_code" not in text and "bundle" not in text


@pytest.mark.parametrize("bad", ["", "short", "A" * 43, b64e(bytes(32)), b64e(bytes(31)), b64e(bytes(33))])
def test_bad_public_keys_refused(issuer, bad):
    r = issuer["c"].post("/api/customers", json={"name": "Bad Key Org", "public_key": bad}, headers=issuer["auth"]("rep1"))
    assert r.status_code in (400, 422)


def test_a_public_key_registers_only_once(issuer):
    key = server_key()
    new_customer(issuer, "First Org", public_key=key)
    r = issuer["c"].post("/api/customers", json={"name": "Second Org", "public_key": key}, headers=issuer["auth"]("rep1"))
    assert r.status_code == 409


def test_card_can_be_downloaded_again(issuer):
    cust = new_customer(issuer)
    r = issuer["c"].get(f"/api/customers/{cust['customer']['id']}/card", headers=issuer["auth"]("rep2"))
    assert r.status_code == 200 and r.text.strip() == cust["card"]


def request_rotation(i, cid, by="rep1", key=None):
    return i["c"].post(f"/api/customers/{cid}/rotate-key", json={"public_key": key or server_key(), "note": "rebuilt"},
                       headers=i["auth"](by))


def test_key_change_needs_a_second_person(issuer):
    cust = new_customer(issuer)
    cid, old_fp = cust["customer"]["id"], cust["customer"]["key_fp"]
    r = request_rotation(issuer, cid)
    assert r.status_code == 201 and r.json()["status"] == "pending"
    kid = r.json()["id"]
    c = issuer["c"].get(f"/api/customers/{cid}", headers=issuer["auth"]("rep1")).json()
    assert c["key_fp"] == old_fp and c["key_version"] == 1             # nothing changes before approval
    assert issuer["c"].post(f"/api/key-changes/{kid}/approve", json={}, headers=issuer["auth"]("rep1")).status_code == 403
    a = issuer["c"].post(f"/api/key-changes/{kid}/approve", json={"note": "server rebuilt"}, headers=issuer["auth"]("boss1"))
    assert a.status_code == 200 and a.json()["customer"]["key_version"] == 2
    new_fp = a.json()["customer"]["key_fp"]
    assert verify_card(a.json()["card"], issuer["ks"].public_keys()).fingerprint == new_fp
    lic = issue(issuer, cid)
    token = issuer["c"].get(f"/api/licences/{lic['id']}/download", headers=issuer["auth"]("rep1")).text
    assert verify_licence(token, issuer["ks"].public_keys()).customer_key_fp == new_fp
    assert issuer["c"].post(f"/api/key-changes/{kid}/approve", json={}, headers=issuer["auth"]("boss1")).status_code == 409


def test_nobody_approves_their_own_key_change(issuer):
    cid = new_customer(issuer, by="both1")["customer"]["id"]
    kid = request_rotation(issuer, cid, by="both1").json()["id"]
    r = issuer["c"].post(f"/api/key-changes/{kid}/approve", json={}, headers=issuer["auth"]("both1"))
    assert r.status_code == 403 and "second person" in r.json()["detail"]


def test_rejected_key_change_changes_nothing(issuer):
    cust = new_customer(issuer)
    cid = cust["customer"]["id"]
    kid = request_rotation(issuer, cid).json()["id"]
    assert issuer["c"].post(f"/api/key-changes/{kid}/reject", json={"note": "not verified"},
                            headers=issuer["auth"]("boss1")).status_code == 200
    assert issuer["c"].get(f"/api/customers/{cid}", headers=issuer["auth"]("rep1")).json()["key_version"] == 1
    assert issuer["c"].post(f"/api/key-changes/{kid}/approve", json={}, headers=issuer["auth"]("boss1")).status_code == 409


def test_key_change_cannot_take_another_customers_key(issuer):
    taken = server_key()
    new_customer(issuer, "Holder Org", public_key=taken)
    cid = new_customer(issuer, "Other Org")["customer"]["id"]
    assert request_rotation(issuer, cid, key=taken).status_code == 409
    assert request_rotation(issuer, cid, by="boss1").status_code == 403       # approvers do not request


def test_old_key_change_cannot_be_approved(issuer):
    cid = new_customer(issuer)["customer"]["id"]
    kid = request_rotation(issuer, cid).json()["id"]
    con = sqlite3.connect(issuer["db_path"])
    con.execute("UPDATE key_change_requests SET requested_at = '2020-01-01 00:00:00' WHERE id = ?", (kid,))
    con.commit()
    assert issuer["c"].post(f"/api/key-changes/{kid}/approve", json={}, headers=issuer["auth"]("boss1")).status_code == 409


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
    cid = new_customer(issuer)["customer"]["id"]
    issue(issuer, cid)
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
    cid = new_customer(issuer)["customer"]["id"]
    issue(issuer, cid)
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
