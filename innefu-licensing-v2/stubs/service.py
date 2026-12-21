"""Stand-in for the product APIs (Django v1, Django v2 with JWT, NLP). For the test stack only.

Each answers any path with a small JSON body naming itself, so a tester can see which service answered.
With REQUIRE_BEARER=1 it insists on an Authorization: Bearer header, like the v2 API.
"""
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

NAME = os.environ.get("SERVICE_NAME", "stub")
REQUIRE_BEARER = os.environ.get("REQUIRE_BEARER") == "1"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def anything(path: str, request: Request):
    if REQUIRE_BEARER and not request.headers.get("authorization", "").startswith("Bearer "):
        return JSONResponse({"service": NAME, "error": "missing bearer token"}, status_code=401)
    body = await request.body()
    return {"service": NAME, "path": "/" + path, "method": request.method, "query": str(request.url.query),
            "received_bytes": len(body), "data": [{"id": 1, "value": "sample record"}]}
