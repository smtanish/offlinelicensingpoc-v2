"""The licence gate in front of the APIs: forwarding, renew answers, default deny, path tricks."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from manager.app import create_app, desired_groups, path_problem


def upstream_echo(request: httpx.Request) -> httpx.Response:
    body = json.dumps({"host": request.url.host, "raw_path": request.url.raw_path.decode(), "path": request.url.path,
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


@pytest.fixture
def client_on(site, policy):
    """A client that calls one particular port."""
    def make(guard, port):
        return TestClient(create_app(guard, policy, site, link=None, integrity_fn=lambda: None, background=False,
                                     transport=httpx.MockTransport(upstream_echo)), base_url=f"http://testserver:{port}")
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
    g, _ = installed
    with client_for(g) as c:
        s = c.get("/__licence/status").json()
    assert s == {"state": "active", "days_left": 89}            # nothing about the customer or products


def test_not_installed_server_answers_renew(make_guard, client_for):
    with client_for(make_guard()) as c:
        assert c.get("/v1/x").status_code == 402


def test_enforcer_groups_follow_the_licence(installed, policy, clock):
    g, _ = installed
    assert desired_groups(policy, g.evaluate()) == {"argus-etl": "running"}
    clock.advance(days=200)
    assert desired_groups(policy, g.evaluate()) == {"argus-etl": "stopped"}


# ---- the middleware leaves the product's traffic as it was ------------------------------------------------
def test_port_taken_over_needs_no_prefix(installed, client_on):
    """The app keeps calling port 8101 with its own paths; the licence is checked all the same."""
    g, _ = installed
    with client_on(g, 8101) as c:
        r = c.get("/api/cases?q=1")
        assert r.status_code == 200 and r.json()["host"] == "up-v1" and r.json()["path"] == "/api/cases"
        assert r.json()["headers"]["host"] == "testserver:8101"          # the product sees the address the app used
        assert c.get("/").json()["path"] == "/"
        assert c.get("/nlp/analyse").json()["host"] == "up-v1"           # another product's path is just a path here
        assert c.get("/a%2f..%2fb").status_code == 400


def test_port_taken_over_is_licensed_like_its_path(installed, client_on, clock):
    g, _ = installed
    clock.advance(days=200)
    with client_on(g, 8101) as c:
        assert c.get("/api/cases").status_code == 402


def test_low_port_is_taken_over_through_a_high_one(installed, client_on):
    g, _ = installed
    with client_on(g, 10443) as c:                                       # 443 outside
        assert c.get("/x").json()["host"] == "up-v2"


@pytest.mark.parametrize("raw", ["/v1/caf%C3%A9.pdf", "/v1/a%20b", "/v1/100%25", "/v1/what%3Fnow", "/v1/part%23two?x=%2F&y=a+b"])
def test_paths_reach_the_product_byte_for_byte(installed, client_for, raw):
    g, _ = installed
    with client_for(g) as c:
        assert c.get(raw).json()["raw_path"] == raw[3:]


def test_encoded_prefix_refused(installed, client_for):
    g, _ = installed
    with client_for(g) as c:
        assert c.get("/%76%31/x").status_code == 400


def test_headers_for_the_product(installed, client_for):
    g, _ = installed
    with client_for(g) as c:
        h = c.get("/v1/x", headers={"Host": "argus.police.local", "X-Forwarded-For": "10.0.0.9", "X-Forwarded-Proto": "gopher",
                                    "Authorization": "Bearer t"}).json()["headers"]
    assert h["host"] == h["x-forwarded-host"] == "argus.police.local"
    assert h["x-forwarded-for"] == "10.0.0.9, testclient" and h["x-forwarded-proto"] == "http"
    assert h["authorization"] == "Bearer t" and "transfer-encoding" not in h


def test_upload_limit_comes_from_the_product_file(installed, client_for, policy):
    assert {r.max_upload_mb for r in policy.routes} == {50}
    g, _ = installed
    with client_for(g) as c:
        assert c.post("/v1/u", content=b"x", headers={"Content-Length": str(51 * 2 ** 20)}).status_code == 413
