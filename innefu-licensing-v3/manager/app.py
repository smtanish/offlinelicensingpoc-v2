"""The licence gate: a generic reverse proxy in front of the products' APIs.

It knows nothing about any product by itself. Paths and features come from signed product files, addresses and
ports from this server's site.toml (manager/config.py).

Two ways in, both checked the same way:
  - the middleware's own port, with the path from the product file:      http://server:8080/v1/api/cases
  - a port taken over from the product, so its app needs no change:      http://server:8101/api/cases
    (site.toml: 8101 = "/v1/", so this is the same request as the one above)

For every request:
  1. The path is checked for tricks (encoded dots or slashes, '..', '//', backslashes) and refused if found.
  2. The longest matching path picks the route. No match: 404 (default deny).
  3. The licence is evaluated (guard.py). If the route's product/feature is not covered:
       "renew" -> 402 with a renewal message,   "deny" -> 403.
  4. Otherwise the request goes to the product unchanged, apart from the path prefix and X-Forwarded-* headers,
     and the answer is streamed back with an X-Innefu-Licence header saying "active" or "grace".
WebSocket connections are treated the same way, and an open one is closed when the licence ends.

In the background, every check_interval_seconds, the manager tells the enforcer which container groups
should be running (e.g. the ETL container stops when the licence is not valid), and re-checks code
integrity every integrity_recheck_minutes.
"""
from __future__ import annotations

import asyncio
import logging
import re
import ssl
import threading
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

import httpx
import websockets
from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.websockets import WebSocketDisconnect

from manager import integrity
from manager.config import MAIN_PORT, Policy, Route, Site, inner_port
from manager.enforcer_link import EnforcerLink
from manager.guard import Guard, utcnow

log = logging.getLogger("innefu.manager")

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "trailers", "transfer-encoding", "upgrade"}
REPLACED = {"expect", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"}
BAD_RAW = re.compile(rb"%(2e|2f|5c|00)", re.IGNORECASE)
HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}(:\d{1,5})?$|^\[[0-9a-fA-F:.]{2,45}\](:\d{1,5})?$")
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
WS_MAX_MESSAGE = 16 * 1024 * 1024

RENEW_MESSAGE = ("This Innefu service is not licensed on this server, or its licence has expired. "
                 "Please contact your Innefu account manager to renew.")


def desired_groups(policy: Policy, ev) -> dict[str, str]:
    return {rule.group: "running" if ev.allows(rule.product, rule.feature) else "stopped" for rule in policy.enforce}


def path_problem(raw_path: bytes, path: str) -> bool:
    if BAD_RAW.search(raw_path) or "\\" in path or "\x00" in path:
        return True
    segments = path.split("/")[1:]
    if any(s in (".", "..") for s in segments):
        return True
    return "//" in path


def match_route(policy: Policy, path: str) -> Route | None:
    best = None
    for r in policy.routes:
        if path.startswith(r.prefix) or path == r.prefix[:-1]:
            if best is None or len(r.prefix) > len(best.prefix):
                best = r
    return best


def resolve(policy: Policy, taken_over: dict[int, str], scope) -> tuple[Route | None, bytes, int]:
    """Which route a request belongs to, and the exact path to ask the product for.
    Returns (route, product path as raw bytes, 0) or (None, b"", status code to answer)."""
    path = scope["path"]
    raw = scope.get("raw_path", path.encode()).split(b"?")[0]
    if path_problem(raw, path):
        return None, b"", 400
    prefix = taken_over.get((scope.get("server") or ("", 0))[1])
    if prefix:
        path, raw = prefix[:-1] + path, prefix[:-1].encode() + raw
    route = match_route(policy, path)
    if route is None:
        return None, b"", 404
    start = route.prefix.encode()
    if raw.startswith(start):
        rest = raw[len(start):]
    elif raw == start[:-1]:
        rest = b""
    else:                                    # the prefix itself was percent-encoded: no honest client does that
        return None, b"", 400
    return route, route.product_path.encode() + rest, 0


def forward_headers(headers, client, scheme: str, drop=frozenset()) -> list[tuple[str, str]]:
    out = [(k, v) for k, v in headers.items()
           if k.lower() not in HOP_BY_HOP | REPLACED | drop and not k.lower().startswith("x-innefu-")]
    came_from = [v for k, v in headers.items() if k.lower() == "x-forwarded-for"] + [client.host if client else ""]
    return out + [("X-Forwarded-For", ", ".join(v for v in came_from if v)), ("X-Forwarded-Proto", scheme),
                  ("X-Forwarded-Host", headers.get("host", ""))]


def refusal(route: Route, ev, policy: Policy) -> JSONResponse:
    if route.on_invalid == "deny":
        return JSONResponse({"error": "not_licensed"}, status_code=403)
    return JSONResponse({"error": "licence_renewal_required", "message": RENEW_MESSAGE,
                         "product": route.product, **({"feature": route.feature} if route.feature else {}),
                         "reason": ev.public(utcnow()).get("reason", "not_licensed")},
                        status_code=policy.renew_status_code)


ERRORS = {400: "bad_path", 404: "not_found"}


def create_app(guard: Guard, policy: Policy, site: Site, link: EnforcerLink | None = None,
               integrity_fn=integrity.check, background: bool = True,
               transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    eval_lock = threading.Lock()
    taken_over = {inner_port(port): prefix for port, prefix in site.ports.items()}
    upstream_tls = ssl.create_default_context()
    if not site.upstream_verify:
        upstream_tls.check_hostname, upstream_tls.verify_mode = False, ssl.CERT_NONE

    def evaluate():
        with eval_lock:
            return guard.evaluate()

    def run_integrity():
        problem = integrity_fn()
        if problem != guard.integrity_problem:
            log.warning("code integrity: %s", problem or "ok")
        guard.integrity_problem = problem

    async def integrity_loop():
        while True:
            await asyncio.sleep(policy.integrity_recheck_minutes * 60)
            try:
                await run_in_threadpool(run_integrity)
            except Exception:
                log.exception("integrity check crashed")
                guard.integrity_problem = "integrity check could not run"

    async def enforce_loop():
        while True:
            try:
                ev = await run_in_threadpool(evaluate)
                if link:
                    await link.report(desired_groups(policy, ev))
            except Exception as e:                       # keep going; the enforcer fails closed on silence
                log.warning("enforcer report failed: %s", type(e).__name__)
            await asyncio.sleep(policy.check_interval_seconds)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await run_in_threadpool(run_integrity)
        app.state.http = httpx.AsyncClient(follow_redirects=False, trust_env=False, transport=transport,
                                           verify=upstream_tls,
                                           limits=httpx.Limits(max_connections=1000, max_keepalive_connections=50))
        tasks = [asyncio.create_task(enforce_loop()), asyncio.create_task(integrity_loop())] if background else []
        yield
        for t in tasks:
            t.cancel()
        await app.state.http.aclose()
        if link:
            await link.close()

    app = FastAPI(title="Innefu licence manager", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)

    @app.get("/__licence/health")
    async def health():
        return {"ok": True}

    @app.get("/__licence/status")
    async def status():
        ev = await run_in_threadpool(evaluate)
        return ev.minimal(utcnow())

    @app.api_route("/{full_path:path}", methods=METHODS)
    async def gate(request: Request, full_path: str):
        route, product_path, problem = resolve(policy, taken_over, request.scope)
        if route is None:
            return JSONResponse({"error": ERRORS[problem]}, status_code=problem)
        ev = await run_in_threadpool(evaluate)
        if not ev.allows(route.product, route.feature):
            return refusal(route, ev, policy)

        max_body = route.max_upload_mb * 1024 * 1024
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > max_body):
            return JSONResponse({"error": "body_too_large"}, status_code=413)

        async def body():
            seen = 0
            async for chunk in request.stream():
                seen += len(chunk)
                if seen > max_body:
                    raise ValueError("body too large")
                yield chunk

        query = request.scope.get("query_string", b"")
        url = httpx.URL(site.upstreams[route.prefix]).copy_with(raw_path=product_path + (b"?" + query if query else b""))
        has_body = length is not None or "transfer-encoding" in request.headers
        http: httpx.AsyncClient = request.app.state.http
        try:
            upstream = await http.send(
                http.build_request(request.method, url, content=body() if has_body else None,
                                   headers=forward_headers(request.headers, request.client, request.url.scheme),
                                   timeout=httpx.Timeout(route.timeout_seconds, connect=5.0)), stream=True)
        except ValueError:
            return JSONResponse({"error": "body_too_large"}, status_code=413)
        except httpx.TimeoutException:
            return JSONResponse({"error": "upstream_timeout"}, status_code=504)
        except httpx.HTTPError:
            return JSONResponse({"error": "upstream_unavailable"}, status_code=502)
        response = StreamingResponse(upstream.aiter_raw(), status_code=upstream.status_code,
                                     background=BackgroundTask(upstream.aclose))
        response.raw_headers = [(k.encode("latin-1"), v.encode("latin-1"))     # keeps repeated headers
                                for k, v in upstream.headers.multi_items() if k.lower() not in HOP_BY_HOP]
        response.raw_headers.append((b"x-innefu-licence", ev.state.encode()))
        return response

    @app.websocket("/{full_path:path}")
    async def ws_gate(ws: WebSocket, full_path: str):
        route, product_path, problem = resolve(policy, taken_over, ws.scope)
        if route is None:
            return await ws.send_denial_response(JSONResponse({"error": ERRORS[problem]}, status_code=problem))
        ev = await run_in_threadpool(evaluate)
        if not ev.allows(route.product, route.feature):
            return await ws.send_denial_response(refusal(route, ev, policy))

        target = urlsplit(site.upstreams[route.prefix])
        secure = target.scheme == "https"
        host = ws.headers.get("host", "")
        if not HOST_RE.match(host):
            return await ws.send_denial_response(JSONResponse({"error": "bad_host"}, status_code=400))
        query = ws.scope.get("query_string", b"")
        uri = f"{'wss' if secure else 'ws'}://{host}{product_path.decode('latin-1')}{'?' + query.decode('latin-1') if query else ''}"
        headers = forward_headers(ws.headers, ws.client, "https" if ws.url.scheme == "wss" else "http",
                                  drop={"host", "origin", "user-agent", "content-length"} |
                                       {k.lower() for k in ws.headers if k.lower().startswith("sec-websocket-")})
        tls = {"ssl": upstream_tls, "server_hostname": target.hostname} if secure else {}
        try:
            upstream = await websockets.connect(
                uri, host=target.hostname, port=target.port or (443 if secure else 80), proxy=None,
                additional_headers=headers, origin=ws.headers.get("origin"),
                user_agent_header=ws.headers.get("user-agent"),
                subprotocols=ws.scope.get("subprotocols") or None, open_timeout=10, max_size=WS_MAX_MESSAGE, **tls)
        except websockets.InvalidStatus as e:            # the product itself said no: pass its answer on
            code = e.response.status_code
            return await ws.send_denial_response(JSONResponse({"error": "refused_by_product"},
                                                              status_code=code if code >= 400 else 502))
        except (OSError, TimeoutError, websockets.WebSocketException):
            return await ws.send_denial_response(JSONResponse({"error": "upstream_unavailable"}, status_code=502))

        async def to_product():
            try:
                while True:
                    m = await ws.receive()
                    if m["type"] == "websocket.disconnect":
                        return 1000, ""
                    await upstream.send(m["text"] if m.get("text") is not None else m["bytes"])
            except websockets.ConnectionClosed:
                return upstream.close_code or 1000, upstream.close_reason or ""

        async def to_app():
            try:
                async for m in upstream:
                    await (ws.send_text(m) if isinstance(m, str) else ws.send_bytes(m))
            except websockets.ConnectionClosed:          # closed with something other than "normal"
                pass
            return upstream.close_code or 1000, upstream.close_reason or ""

        async def licence_watch():
            while True:
                await asyncio.sleep(policy.check_interval_seconds)
                now = await run_in_threadpool(evaluate)
                if not now.allows(route.product, route.feature):
                    return 1008, "licence renewal required"

        code, reason, tasks = 1011, "", []
        try:
            await ws.accept(subprotocol=upstream.subprotocol, headers=[(b"x-innefu-licence", ev.state.encode())])
            tasks = [asyncio.create_task(t()) for t in (to_product, to_app, licence_watch)]
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            first = next(iter(done))
            if first.exception() is None:
                code, reason = first.result()
            if code in (1005, 1006, 1015) or not 1000 <= code <= 4999:     # codes that may not be sent
                code = 1000 if code == 1005 else 1011
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await upstream.close()
        try:
            await ws.close(code, reason)
        except (RuntimeError, WebSocketDisconnect):      # the app is already gone
            pass

    return app


def serve(app: FastAPI, site: Site, host: str, tls_dir) -> None:
    """Listens on the main port and on every port taken over. HTTPS when tls/cert.pem and tls/key.pem exist."""
    import socket

    import uvicorn
    cert, key = tls_dir / "cert.pem", tls_dir / "key.pem"
    options = {"ssl_certfile": str(cert), "ssl_keyfile": str(key)} if cert.exists() or key.exists() else {}
    socks = []
    for port in [MAIN_PORT, *(inner_port(p) for p in site.ports)]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        socks.append(s)
    config = uvicorn.Config(app, server_header=False, proxy_headers=False, log_level="info",
                            ws_max_size=WS_MAX_MESSAGE, timeout_graceful_shutdown=5, **options)
    uvicorn.Server(config).run(sockets=socks)
