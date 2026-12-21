"""The licence gate in front of the APIs: forwarding, renew answers, default deny, path tricks."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from manager.app import create_app, desired_groups, path_problem


def upstream_echo(request: httpx.Request) -> httpx.Response:
    body = json.dumps({"host": request.url.host, "path": request.url.path,
                       "query": request.url.query.decode(), "body": request.read().decode(),
                       "headers": {k.lower(): v for k, v in request.headers.items()}}).encode()
    return httpx.Response(200, stream=httpx.ByteStream(body),          # streamed, like a real upstream
                          headers=[("Content-Type", "application/json"), ("Set-Cookie", "a=1"),
                                   ("Set-Cookie", "b=2")])


@pytest.fixture
def client_for(site, policy):
    def make(guard):
        app = create_app(guard, policy, site, link=None, integrity_fn=lambda: None, background=False,
                         transport=httpx.MockTransport(upstream_echo))
        return TestClient(app)
    return make


def test_licensed_request_is_forwarded(installed, client_for):
    g, _ = installed
    with client_for(g) as c:
        r = c.post("/v1/api/cases?q=1", content=b"hello", headers={"X-Innefu-Licence": "forged"})
    assert r.status_code == 200 and r.headers["x-innefu-licence"] == "active"
    body = r.json()
    assert body["host"] == "up-v1" and body["path"] == "/api/cases" and body["query"] == "q=1"
    assert body["body"] == "hello" and "x-innefu-licence" not in body["headers"]
    assert r.headers.get_list("set-cookie") == ["a=1", "b=2"]


def test_unlicensed_feature_gets_renew_answer(installed, client_for):
    g, _ = installed                              # licence has analytics + etl, not nlp
    with client_for(g) as c:
        assert c.get("/v2/x").status_code == 200
        r = c.get("/nlp/analyse")
    assert r.status_code == 402 and r.json()["error"] == "licence_renewal_required"
    assert r.json()["feature"] == "nlp"


def test_expired_licence_gets_renew_answer(installed, client_for, clock):
    g, _ = installed
    clock.advance(days=200)
    with client_for(g) as c:
        r = c.get("/v1/anything")
    assert r.status_code == 402 and r.json()["reason"] == "renewal_required"


def test_tampering_gets_generic_reason(installed, client_for):
    g, _ = installed
    g.paths.backup.unlink()
    g.paths.state.unlink()
    with client_for(g) as c:
        r = c.get("/v1/anything")
    assert r.status_code == 402 and r.json()["reason"] == "licence_problem"   # details stay local


def test_unknown_path_is_denied(installed, client_for):
    g, _ = installed
    with client_for(g) as c:
        assert c.get("/admin/").status_code == 404
        assert c.get("/").status_code == 404
        assert c.get("/v1").status_code == 200       # the bare prefix is fine


@pytest.mark.parametrize("path", ["/v1/%2e%2e/nlp/x", "/v1/a%2fb", "/v1//x", "/v1/a%5cb", "/v1/a%00b"])
def test_path_tricks_refused(installed, client_for, path):
    g, _ = installed
    with client_for(g) as c:
        assert c.get(path).status_code == 400


@pytest.mark.parametrize("raw", ["/v1/../nlp/x", "/v1/./x", "/v1/x/..", "/v1\\x"])
def test_dot_segments_refused(raw):
    # HTTP client libraries clean these up before sending, so test the check directly
    # (curl --path-as-is does send them).
    assert path_problem(raw.encode(), raw)


def test_body_limit(installed, client_for):
    g, _ = installed
    with client_for(g) as c:
        r = c.post("/v1/upload", content=b"x", headers={"Content-Length": str(10 ** 12)})
    assert r.status_code == 413


def test_status_endpoint_shows_no_secrets(installed, client_for):
    g, card = installed
    with client_for(g) as c:
        s = c.get("/__licence/status").json()
    assert s == {"state": "active", "days_left": 89}            # nothing about the customer or products


def test_not_installed_server_answers_renew(make_guard, client_for):
    with client_for(make_guard()) as c:
        assert c.get("/v1/x").status_code == 402


def test_enforcer_groups_follow_the_licence(installed, policy, clock):
    g, _ = installed
    assert desired_groups(policy, g.evaluate()) == {"etl": "running"}
    clock.advance(days=200)
    assert desired_groups(policy, g.evaluate()) == {"etl": "stopped"}
