"""The issuer under bad input: odd values, oversized bodies, error answers, sessions, simultaneous logins."""
import asyncio
import logging

import pytest
from sqlalchemy.exc import DataError, IntegrityError

from issuer import auth as auth_module
from issuer import api, service
from issuer.auth import AuthError, login
from issuer.db import make_engine
from issuer.settings import Settings
from test_issuer import PW, _session, add_server, issuer, new_customer, new_request, new_server, request_change  # noqa: F401

NEW_PW = "An0ther-Passw0rd!"


def user_id(i, name):
    users = i["c"].get("/api/users", headers=i["auth"]("admin1")).json()
    return next(u["id"] for u in users if u["username"] == name)


# ---- input -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["Acme\x00Police", "Acme\x1b[31mPolice", "Acme\u202eeciloP", "Acme\u200bPolice"])
def test_hidden_characters_refused_in_names(issuer, bad):
    """Control and invisible characters could make a name look like another one to the approver, and PostgreSQL
    refuses NUL with an error."""
    r = issuer["c"].post("/api/customers", json={"name": bad}, headers=issuer["auth"]("rep1"))
    assert r.status_code == 422
    assert add_server(issuer, new_customer(issuer)["id"], bad).status_code == 422


@pytest.mark.parametrize("name", ["पुलिस मुख्यालय", "क्\u200dष Dept", "Zoë & Søn GmbH"])
def test_real_names_in_any_script_accepted(issuer, name):
    assert new_customer(issuer, name=name)["name"] == name


def test_hidden_characters_refused_at_login_and_in_notes(issuer):
    assert issuer["login"]("rep1\x00").status_code == 422
    sid = new_server(issuer)["id"]
    assert new_request(issuer, sid, note="paid\x00").status_code == 422
    assert new_request(issuer, sid, note="paid\nsecond line").status_code == 201


@pytest.mark.parametrize("path", ["/api/customers/%00", "/api/requests/not-an-id", "/api/server-changes/%00",
                                  "/api/servers/%00", "/api/licences/%00/download",
                                  "/api/requests?status=%00", "/api/server-changes?status=nonsense",
                                  "/api/licences?customer_id=%00", "/api/servers?customer_id=%00"])
def test_malformed_ids_and_filters_refused(issuer, path):
    assert issuer["c"].get(path, headers=issuer["auth"]("rep1")).status_code == 422


@pytest.mark.parametrize("after", ["-1", "99999999999999999999"])
def test_audit_paging_out_of_range_refused(issuer, after):
    assert issuer["c"].get(f"/api/audit?after={after}", headers=issuer["auth"]("admin1")).status_code == 422


@pytest.mark.parametrize("change", [{"valid_days": "90"}, {"valid_days": True}, {"valid_days": 90.0}, {"grace_days": "5"},
                                    {"items": {"argus": ["etl"] * 65}},
                                    {"items": {f"p{n}": ["etl"] for n in range(33)}}])
def test_wrong_types_and_long_lists_refused(issuer, change):
    sid = new_server(issuer)["id"]
    assert new_request(issuer, sid, **change).status_code == 422


def test_product_code_with_trailing_newline_refused(issuer):
    for body in ({"code": "other\n", "name": "Other", "features": ["x1"]},
                 {"code": "other", "name": "Other", "features": ["x1\n"]},
                 {"code": "other", "name": "  ", "features": ["x1"]}):
        assert issuer["c"].post("/api/products", json=body, headers=issuer["auth"]("admin1")).status_code == 400


def test_body_limit_holds_without_a_declared_length(issuer):
    def chunks():
        for _ in range(40):
            yield b"x" * 4096
    r = issuer["c"].post("/api/auth/login", content=chunks(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    r = issuer["c"].post("/api/auth/login", content=b"{}", headers={"Content-Length": "\u00b2".encode("latin-1")})
    assert r.status_code == 413


def test_a_body_that_never_finishes_is_dropped(issuer, monkeypatch):
    monkeypatch.setattr(api, "BODY_SECONDS", 0.05)
    sent, parts = [], [{"type": "http.request", "body": b"{", "more_body": True}]

    async def receive():
        return parts.pop() if parts else await asyncio.sleep(60)

    async def send(message):
        sent.append(message)
    scope = {"type": "http", "method": "POST", "path": "/api/auth/login", "headers": [], "query_string": b""}
    asyncio.run(api.Guard(None)(scope, receive, send))
    assert sent[0]["status"] == 408


@pytest.mark.parametrize("body", [b"[" * 60000, b'{"username":', b"\xff\xfe", b"9" * 60000, b"null", b'"text"',
                                  b'{"username": "\\ud800", "password": "\\ud800"}'])
def test_broken_json_is_a_client_error(issuer, body):
    r = issuer["c"].post("/api/auth/login", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code in (400, 422)


# ---- errors ------------------------------------------------------------------------------------------------
def _fail_with(monkeypatch, exc):
    def boom(*_a, **_k):
        raise exc
    monkeypatch.setattr(service, "create_customer", boom)


def _add_customer(i):
    return i["c"].post("/api/customers", json={"name": "Acme"}, headers=i["auth"]("rep1"))


def test_unexpected_error_is_generic_logged_and_keeps_security_headers(issuer, monkeypatch, caplog):
    _fail_with(monkeypatch, RuntimeError("secret detail /data/keystore.json"))
    with caplog.at_level(logging.ERROR):
        r = _add_customer(issuer)
    assert r.status_code == 500 and r.json() == {"detail": "internal error"}
    assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Cache-Control"] == "no-store"
    assert "secret detail" in caplog.text                 # the operator still sees why


@pytest.mark.parametrize("exc,status", [(IntegrityError, 409), (DataError, 400)])
def test_database_conflicts_are_clean_answers(issuer, monkeypatch, exc, status):
    _fail_with(monkeypatch, exc("INSERT INTO customers", {"name": "Acme"}, Exception("customers_name_key")))
    r = _add_customer(issuer)
    assert r.status_code == status and "customers" not in r.text and "INSERT" not in r.text


def test_database_errors_do_not_carry_values_into_the_log():
    engine = make_engine("sqlite://")
    assert engine.hide_parameters is True                 # otherwise password hashes land in the log


def test_api_docs_are_off_unless_switched_on(issuer):
    assert Settings().enable_docs is False
    assert issuer["c"].get("/docs").status_code == issuer["c"].get("/openapi.json").status_code == 404


# ---- sessions ----------------------------------------------------------------------------------------------
def test_own_password_change_needs_the_current_password(issuer):
    rep = issuer["auth"]("rep1")
    post = lambda body: issuer["c"].post("/api/me/password", json=body, headers=rep).status_code
    assert post({"new_password": NEW_PW}) == 422
    assert post({"current_password": "wrong", "new_password": NEW_PW}) == 403
    assert issuer["login"]("rep1").status_code == 200      # unchanged
    assert post({"current_password": PW, "new_password": NEW_PW}) == 200
    assert issuer["login"]("rep1").status_code == 401 and issuer["login"]("rep1", NEW_PW).status_code == 200


def test_guessing_the_current_password_is_limited_like_login(issuer):
    rep = issuer["auth"]("rep1")
    for _ in range(5):
        issuer["c"].post("/api/me/password", json={"current_password": "wrong", "new_password": NEW_PW}, headers=rep)
    r = issuer["c"].post("/api/me/password", json={"current_password": PW, "new_password": NEW_PW}, headers=rep)
    assert r.status_code == 403                             # locked, even with the right one


def test_admin_cannot_skip_that_check_for_their_own_account(issuer):
    uid = user_id(issuer, "admin1")
    r = issuer["c"].post(f"/api/users/{uid}/password", json={"new_password": NEW_PW}, headers=issuer["auth"]("admin1"))
    assert r.status_code == 400


def test_logout_ends_the_token(issuer):
    rep = issuer["auth"]("rep1")
    assert issuer["c"].post("/api/auth/logout", headers=rep).status_code == 200
    assert issuer["c"].get("/api/me", headers=rep).status_code == 401
    assert issuer["login"]("rep1").status_code == 200


def test_simultaneous_guesses_cannot_outrun_the_lockout(issuer, monkeypatch):
    """Each attempt is counted before its password is checked, so attempts in flight at once see each other."""
    checked = []

    def overlapping(password, stored):
        checked.append(stored != auth_module.DUMMY_HASH)
        if len(checked) < 12:                               # another guess arrives while this one is being checked
            db = _session(issuer)
            try:
                login(db, issuer["s"], "rep2", "guess", "10.0.0.66")
            except AuthError:
                pass
            finally:
                db.close()
        return False
    monkeypatch.setattr(auth_module, "verify_password", overlapping)
    db = _session(issuer)
    with pytest.raises(AuthError):
        login(db, issuer["s"], "rep2", "guess", "10.0.0.66")
    db.close()
    assert len(checked) == 12 and sum(checked) == issuer["s"].lockout_threshold


# ---- approvals ---------------------------------------------------------------------------------------------
def test_requests_of_a_disabled_user_cannot_be_approved(issuer):
    sid = new_server(issuer)["id"]
    rid = new_request(issuer, sid).json()["id"]
    kid = request_change(issuer, sid).json()["id"]
    issuer["c"].post(f"/api/users/{user_id(issuer, 'rep1')}/disable", headers=issuer["auth"]("admin1"))
    boss = issuer["auth"]("boss1")
    for path in (f"/api/requests/{rid}", f"/api/server-changes/{kid}"):
        assert issuer["c"].post(path + "/approve", json={}, headers=boss).status_code == 409
        assert issuer["c"].post(path + "/reject", json={}, headers=boss).status_code == 200
