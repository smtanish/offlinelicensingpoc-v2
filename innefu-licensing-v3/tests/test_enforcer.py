"""The enforcer: signed instructions only, replay protection, fail-closed when the manager goes quiet."""
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from enforcer.enforcer import Enforcer, make_handler
from licensing_common.crypto import hmac_hex

SECRET = b"s" * 40
CONFIG = {"enforcer": {"deadman_seconds": 180, "startup_grace_seconds": 90},
          "groups": {"etl": {"containers": ["innefu-etl"], "start_when_running": True}}}


class FakeDocker:
    def __init__(self):
        self.state = {"innefu-etl": True}
        self.calls = []

    def running(self, name):
        return self.state.get(name)

    def stop(self, name):
        self.calls.append(("stop", name)); self.state[name] = False; return 204

    def start(self, name):
        self.calls.append(("start", name)); self.state[name] = True; return 204


class Clocks:
    def __init__(self):
        self.wall, self.mono = 1_800_000_000.0, 500.0

    def tick(self, s):
        self.wall += s; self.mono += s


@pytest.fixture
def env():
    clk, docker = Clocks(), FakeDocker()
    enf = Enforcer(CONFIG, SECRET, docker, clock=lambda: clk.wall, mono=lambda: clk.mono)
    return enf, docker, clk


def msg(clk, desired, nonce="n" * 32, ts=None, secret=SECRET):
    body = json.dumps({"desired": desired, "ts": int(ts if ts is not None else clk.wall), "nonce": nonce},
                      sort_keys=True, separators=(",", ":")).encode()
    return body, hmac_hex(secret, body)


def test_stop_and_start_follow_reports(env):
    enf, docker, clk = env
    enf.accept(*msg(clk, {"etl": "stopped"}, nonce="a" * 32))
    enf.reconcile()
    assert docker.state["innefu-etl"] is False
    clk.tick(5)
    enf.accept(*msg(clk, {"etl": "running"}, nonce="b" * 32))
    enf.reconcile()
    assert docker.state["innefu-etl"] is True


def test_bad_signature_refused(env):
    enf, docker, clk = env
    body, _ = msg(clk, {"etl": "running"})
    with pytest.raises(PermissionError):
        enf.accept(body, hmac_hex(b"x" * 40, body))


def test_replay_refused(env):
    enf, docker, clk = env
    body, sig = msg(clk, {"etl": "running"})
    enf.accept(body, sig)
    with pytest.raises(PermissionError, match="replayed"):
        enf.accept(body, sig)


def test_stale_message_refused(env):
    enf, docker, clk = env
    with pytest.raises(PermissionError, match="stale"):
        enf.accept(*msg(clk, {"etl": "running"}, ts=clk.wall - 120))


def test_unknown_groups_are_ignored(env):
    enf, docker, clk = env
    enf.accept(*msg(clk, {"etl": "running", "postgres": "stopped"}))
    enf.reconcile()
    assert docker.calls == [] and "postgres" not in enf.desired


def test_a_group_no_longer_mentioned_is_stopped(env):
    """Taking a product file away must not leave its containers running."""
    enf, docker, clk = env
    enf.accept(*msg(clk, {"etl": "running"}, nonce="a" * 32))
    enf.accept(*msg(clk, {"other": "running"}, nonce="b" * 32))
    enf.reconcile()
    assert docker.state["innefu-etl"] is False


def test_waits_for_first_report_then_fails_closed(env):
    enf, docker, clk = env
    enf.reconcile()
    assert docker.state["innefu-etl"] is True          # start-up grace: leave things alone
    clk.tick(91 + 180)
    enf.reconcile()
    assert docker.state["innefu-etl"] is False         # nobody reported: stop


def test_manager_going_quiet_stops_etl(env):
    enf, docker, clk = env
    enf.accept(*msg(clk, {"etl": "running"}))
    clk.tick(179)
    enf.reconcile()
    assert docker.state["innefu-etl"] is True
    clk.tick(2)
    enf.reconcile()
    assert docker.state["innefu-etl"] is False


def test_manual_restart_is_undone(env):
    enf, docker, clk = env
    enf.accept(*msg(clk, {"etl": "stopped"}))
    enf.reconcile()
    docker.state["innefu-etl"] = True                  # someone ran `docker start innefu-etl`
    enf.reconcile()
    assert docker.state["innefu-etl"] is False


def test_bad_container_names_rejected_in_config():
    bad = {"groups": {"x": {"containers": ["../../etc"]}}}
    with pytest.raises(ValueError):
        Enforcer(bad, SECRET, FakeDocker())


def test_http_endpoint(env):
    enf, docker, clk = env
    enf.clock = time.time                             # real time for a real HTTP round trip
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(enf))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/enforce"
    try:
        body, sig = msg(clk, {"etl": "stopped"}, ts=time.time())
        req = urllib.request.Request(url, data=body, headers={"X-Innefu-Sig": sig, "Content-Type": "application/json"})
        assert json.loads(urllib.request.urlopen(req).read())["accepted"] == {"etl": "stopped"}
        for _ in range(50):                            # applied in the background, after the answer
            if docker.state["innefu-etl"] is False:
                break
            time.sleep(0.05)
        assert docker.state["innefu-etl"] is False
        req = urllib.request.Request(url, data=body, headers={"X-Innefu-Sig": "0" * 64})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 403
    finally:
        server.shutdown()
