"""The middleware over real sockets: WebSockets, HTTPS, and ports taken over, in front of a small real product."""
import asyncio
import json
import socket
import ssl
import subprocess
import sys
import threading
import time

import httpx
import pytest
import uvicorn
import websockets
from fastapi import FastAPI, Request, WebSocket

from conftest import ROOT
from manager import app as gate_module
from manager.config import Policy, Site


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def product_app() -> FastAPI:
    app = FastAPI()

    @app.websocket("/no")
    async def no(ws: WebSocket):
        await ws.close(1008)                          # before accepting: the product refuses, HTTP 403

    @app.websocket("/{path:path}")
    async def live(ws: WebSocket, path: str):
        wanted = ws.scope["subprotocols"]
        await ws.accept(subprotocol=wanted[-1] if wanted else None)
        await ws.send_json({"path": ws.url.path, "query": ws.url.query, "host": ws.headers["host"],
                            "origin": ws.headers.get("origin"), "auth": ws.headers.get("authorization"),
                            "from": ws.headers.get("x-forwarded-for")})
        while True:
            m = await ws.receive()
            if m["type"] == "websocket.disconnect":
                return
            if m.get("text") == "bye":
                return await ws.close(4001, "done")
            await (ws.send_text("echo " + m["text"]) if m.get("text") is not None else ws.send_bytes(m["bytes"][::-1]))

    @app.post("/size")
    async def size(request: Request):
        return {"bytes": len(await request.body()), "length_header": request.headers.get("content-length")}

    return app


class Running:
    def __init__(self, app, socks, **options):
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="error", timeout_graceful_shutdown=1, **options))
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": socks}, daemon=True)
        self.thread.start()
        for _ in range(200):
            if self.server.started:
                return
            time.sleep(0.05)
        raise RuntimeError("did not start")

    def stop(self):
        self.server.should_exit = True
        self.thread.join(10)


def listen(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    return s


@pytest.fixture
def stack(installed, policy, site, tmp_path):
    """Starts a product and the middleware in front of it. Returns (main port, port taken over for /v1/, guard)."""
    import dataclasses
    running = []

    def start(tls=False, interval=30):
        product, main, taken = free_port(), free_port(), free_port()
        g, _ = installed
        pol = dataclasses.replace(policy, check_interval_seconds=interval)
        s = dataclasses.replace(site, upstreams={r.prefix: f"http://127.0.0.1:{product}" for r in policy.routes},
                                ports={taken: "/v1/"})
        app = gate_module.create_app(g, pol, s, link=None, integrity_fn=lambda: None, background=False)
        options = {}
        if tls:
            subprocess.run([sys.executable, str(ROOT / "scripts" / "make_tls_cert.py"), str(tmp_path / "k.pem"),
                            str(tmp_path / "c.pem")], check=True, capture_output=True)
            options = {"ssl_keyfile": str(tmp_path / "k.pem"), "ssl_certfile": str(tmp_path / "c.pem")}
        running.append(Running(product_app(), [listen(product)]))
        running.append(Running(app, [listen(main), listen(taken)], **options))
        return main, taken, g
    yield start
    for r in reversed(running):
        r.stop()


def test_websocket_both_ways(stack):
    main, taken, _ = stack()

    async def go():
        async with websockets.connect(f"ws://127.0.0.1:{main}/v1/live/a%20b?room=7", origin="http://app.local",
                                      additional_headers={"Authorization": "Bearer t"}, proxy=None) as ws:
            first = json.loads(await ws.recv())
            assert first["path"].endswith("/live/a b") and first["query"] == "room=7" and first["auth"] == "Bearer t"
            assert first["origin"] == "http://app.local" and first["host"] == f"127.0.0.1:{main}"
            assert first["from"] == "127.0.0.1" and ws.response.headers["x-innefu-licence"] == "active"
            await ws.send("hello")
            assert await ws.recv() == "echo hello"
            await ws.send(b"\x01\x02\x03")
            assert await ws.recv() == b"\x03\x02\x01"
            await ws.send("bye")
            with pytest.raises(websockets.ConnectionClosed):
                await ws.recv()
            assert ws.close_code == 4001 and ws.close_reason == "done"
        async with websockets.connect(f"ws://127.0.0.1:{taken}/live", subprotocols=["a", "b"], proxy=None) as ws:
            assert json.loads(await ws.recv())["path"] == "/live" and ws.subprotocol == "b"
    asyncio.run(go())


def test_websocket_needs_a_licence(stack):
    main, _, _ = stack()

    async def refused(path):
        with pytest.raises(websockets.InvalidStatus) as e:
            await websockets.connect(f"ws://127.0.0.1:{main}{path}", proxy=None)
        return e.value.response.status_code
    assert asyncio.run(refused("/nlp/live")) == 402                # feature not bought
    assert asyncio.run(refused("/other/live")) == 404
    assert asyncio.run(refused("/v1/no")) == 403                   # the product's own refusal is passed on


def test_open_websocket_closes_when_the_licence_ends(stack, clock):
    main, _, _ = stack(interval=1)

    async def go():
        async with websockets.connect(f"ws://127.0.0.1:{main}/v1/live", proxy=None) as ws:
            await ws.recv()
            clock.advance(days=200)
            with pytest.raises(websockets.ConnectionClosed):
                await asyncio.wait_for(ws.recv(), 10)
            assert ws.close_code == 1008 and "renewal" in ws.close_reason
    asyncio.run(go())


def test_https_and_secure_websocket(stack, tmp_path):
    main, taken, _ = stack(tls=True)
    ctx = ssl.create_default_context(cafile=str(tmp_path / "c.pem"))
    assert httpx.get(f"https://localhost:{main}/__licence/health", verify=ctx, trust_env=False).json() == {"ok": True}
    r = httpx.post(f"https://localhost:{taken}/size", content=b"z" * 300_000, verify=ctx, trust_env=False)
    assert r.json() == {"bytes": 300_000, "length_header": "300000"}

    async def go():
        async with websockets.connect(f"wss://localhost:{taken}/live", ssl=ctx, proxy=None) as ws:
            assert json.loads(await ws.recv())["path"] == "/live"
    asyncio.run(go())


def test_product_not_answering(installed, policy, site):
    import dataclasses

    from fastapi.testclient import TestClient
    dead = dataclasses.replace(site, upstreams={r.prefix: f"http://127.0.0.1:{free_port()}" for r in policy.routes})
    with TestClient(gate_module.create_app(installed[0], policy, dead, integrity_fn=lambda: None, background=False)) as c:
        assert c.get("/v1/x").status_code == 502


def test_https_product_certificate_is_checked_unless_switched_off(installed, policy, site, tmp_path):
    import dataclasses

    from fastapi.testclient import TestClient
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_tls_cert.py"), str(tmp_path / "k.pem"), str(tmp_path / "c.pem")],
                   check=True, capture_output=True)
    port = free_port()
    product = Running(product_app(), [listen(port)], ssl_keyfile=str(tmp_path / "k.pem"), ssl_certfile=str(tmp_path / "c.pem"))
    try:
        for verify, status in ((True, 502), (False, 200)):
            s = dataclasses.replace(site, upstreams={r.prefix: f"https://127.0.0.1:{port}" for r in policy.routes}, upstream_verify=verify)
            with TestClient(gate_module.create_app(installed[0], policy, s, integrity_fn=lambda: None, background=False)) as c:
                assert c.post("/v1/size", content=b"abc").status_code == status
    finally:
        product.stop()
