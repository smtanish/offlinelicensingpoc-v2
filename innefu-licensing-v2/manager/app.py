"""The licence gate: a reverse proxy in front of the product APIs.

Request flow:
  client app -> licence manager (this) -> nginx -> Django / NLP

  1. The path is checked for tricks (encoded dots or slashes, '..', '//', backslashes) and refused if found.
  2. The longest policy prefix that matches picks the route. No match: 404 (default deny).
  3. The licence is evaluated (guard.py). If the route's product/feature is not covered:
       on_invalid = "renew" -> 402 with a renewal message,   "deny" -> 403.
  4. Otherwise the request is streamed to the route's upstream and the answer streamed back,
     with an X-Innefu-Licence header saying "active" or "grace".

In the background, every check_interval_seconds, the manager tells the enforcer which container groups
should be running (e.g. the ETL container stops when the licence is not valid), and re-checks code
integrity every integrity_recheck_minutes.
"""
from __future__ import annotations

import asyncio
import logging
import re
import threading
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from manager import integrity
from manager.config import Policy, Route, Site
from manager.enforcer_link import EnforcerLink
from manager.guard import Guard, utcnow

log = logging.getLogger("innefu.manager")

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "trailers", "transfer-encoding", "upgrade", "host", "content-length"}
BAD_RAW = re.compile(rb"%(2e|2f|5c|00)", re.IGNORECASE)
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

RENEW_MESSAGE = ("This Innefu service is not licensed on this server, or its licence has expired. "
                 "Please contact your Innefu account manager to renew.")


def desired_groups(policy: Policy, ev) -> dict[str, str]:
    groups: dict[str, str] = {}
    for rule in policy.enforce:
        ok = ev.allows(rule.product, rule.feature)
        groups[rule.group] = "running" if ok and groups.get(rule.group, "running") == "running" else "stopped"
    return groups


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


def create_app(guard: Guard, policy: Policy, site: Site, link: EnforcerLink | None = None,
               integrity_fn=integrity.check, background: bool = True,
               transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    eval_lock = threading.Lock()
    max_body = site.max_body_mb * 1024 * 1024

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
                if link and policy.enforce:
                    await link.report(desired_groups(policy, ev))
            except Exception as e:                       # keep going; the enforcer fails closed on silence
                log.warning("enforcer report failed: %s", type(e).__name__)
            await asyncio.sleep(policy.check_interval_seconds)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await run_in_threadpool(run_integrity)
        app.state.http = httpx.AsyncClient(timeout=httpx.Timeout(site.upstream_timeout_seconds, connect=5.0),
                                           follow_redirects=False, trust_env=False, transport=transport)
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
        path = request.url.path
        if path_problem(request.scope.get("raw_path", path.encode()), path):
            return JSONResponse({"error": "bad_path"}, status_code=400)
        route = match_route(policy, path)
        if route is None:
            return JSONResponse({"error": "not_found"}, status_code=404)
        ev = await run_in_threadpool(evaluate)
        if not ev.allows(route.product, route.feature):
            if route.on_invalid == "deny":
                return JSONResponse({"error": "not_licensed"}, status_code=403)
            return JSONResponse({"error": "licence_renewal_required", "message": RENEW_MESSAGE,
                                 "product": route.product, **({"feature": route.feature} if route.feature else {}),
                                 "reason": ev.public(utcnow()).get("reason", "not_licensed")},
                                status_code=policy.renew_status_code)

        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > max_body):
            return JSONResponse({"error": "body_too_large"}, status_code=413)
        rest = path[len(route.prefix):] if route.strip_prefix and path.startswith(route.prefix) else \
            ("" if route.strip_prefix else path.lstrip("/"))
        url = f"{site.upstreams[route.prefix]}/{rest}"
        if request.url.query:
            url += "?" + request.url.query
        headers = [(k, v) for k, v in request.headers.items()
                   if k.lower() not in HOP_BY_HOP and not k.lower().startswith("x-innefu-")]
        client_ip = request.client.host if request.client else ""
        headers += [("X-Forwarded-For", client_ip), ("X-Forwarded-Proto", request.url.scheme),
                    ("X-Forwarded-Host", request.headers.get("host", ""))]

        async def body():
            seen = 0
            async for chunk in request.stream():
                seen += len(chunk)
                if seen > max_body:
                    raise ValueError("body too large")
                yield chunk

        http: httpx.AsyncClient = request.app.state.http
        try:
            upstream = await http.send(http.build_request(request.method, url, headers=headers, content=body()),
                                       stream=True)
        except ValueError:
            return JSONResponse({"error": "body_too_large"}, status_code=413)
        except httpx.HTTPError:
            return JSONResponse({"error": "upstream_unavailable"}, status_code=502)
        response = StreamingResponse(upstream.aiter_raw(), status_code=upstream.status_code,
                                     background=BackgroundTask(upstream.aclose))
        response.raw_headers = [(k.encode("latin-1"), v.encode("latin-1"))     # keeps repeated headers
                                for k, v in upstream.headers.multi_items() if k.lower() not in HOP_BY_HOP]
        response.raw_headers.append((b"x-innefu-licence", ev.state.encode()))
        return response

    return app
