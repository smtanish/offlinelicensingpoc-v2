"""HTTP API of the issuer. The portal team's login page and screens call these endpoints.

Every endpoint except /healthz, /api/auth/login and /api/public-keys needs a Bearer token.
Roles: admin (users, catalogue, audit), rep (customers, requests), approver (approve / reject licence requests
and customer key changes).
"""

import asyncio
import logging
import unicodedata
from contextlib import asynccontextmanager, contextmanager
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.exc import DataError, IntegrityError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders

from issuer import audit, service
from issuer.auth import AuthError, check_credentials, login, user_from_token
from issuer.db import (Customer, IssuedLicence, KeyChangeRequest, LicenceRequest, Product, User, init_db,
                       make_engine, make_sessionmaker)
from issuer.keystore import Keystore
from issuer.service import RuleError
from issuer.settings import Settings

MAX_BODY = 64 * 1024
BODY_SECONDS = 15                    # a client gets this long to send its request body
log = logging.getLogger("innefu.issuer")


# ---- request bodies: unknown fields are refused, lengths are capped --------------------------------
def _hidden(ch: str) -> bool:
    """Control, invisible and text-direction characters. They could make a name look like another one to the
    approver, and PostgreSQL refuses NUL. Line breaks and tabs are fine (the service normalises names), and so
    are the two joiners that Indian scripts need."""
    return ch not in "\n\t\r\u200c\u200d" and unicodedata.category(ch) in ("Cc", "Cf", "Cs")


def _check_text(v) -> None:
    if isinstance(v, str):
        if any(map(_hidden, v)):
            raise ValueError("control or invisible characters are not allowed")
    elif isinstance(v, dict):
        for k, x in v.items():
            _check_text(k)
            _check_text(x)
    elif isinstance(v, list):
        for x in v:
            _check_text(x)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=500)

    @model_validator(mode="after")
    def _text(self):
        for v in self.__dict__.values():
            _check_text(v)
        return self


UUID_RE = r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$"
Id = Annotated[str, Path(pattern=UUID_RE)]
Status = Literal["pending", "approved", "rejected"]


class LoginIn(Strict):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class UserIn(Strict):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    roles: list[str] = Field(max_length=3)


class PasswordIn(Strict):
    new_password: str = Field(max_length=256)


class OwnPasswordIn(PasswordIn):
    current_password: str = Field(max_length=256)


class ProductIn(Strict):
    code: str = Field(max_length=40)
    name: str = Field(max_length=120)
    features: list[str] = Field(max_length=64)


class CustomerIn(Strict):
    name: str = Field(max_length=120)
    public_key: str = Field(max_length=64)


class KeyIn(Strict):
    public_key: str = Field(max_length=64)
    note: str = ""


class RequestIn(Strict):
    customer_id: str = Field(max_length=36)
    kind: str = Field(max_length=10)
    items: dict[str, Annotated[list[str], Field(max_length=64)]] = Field(max_length=32)
    valid_days: int = Field(strict=True)
    grace_days: int | None = Field(default=None, strict=True)
    note: str = ""


class DecisionIn(Strict):
    note: str = ""


# ---- views: what may leave the service -----------------------------------------------------------
def user_view(u: User) -> dict:
    return {"id": u.id, "username": u.username, "roles": sorted(u.role_set), "active": u.active,
            "created_at": u.created_at.isoformat()}


def customer_view(c: Customer) -> dict:
    return {"id": c.id, "name": c.name, "public_key": c.public_key, "key_fp": c.key_fp,
            "key_version": c.key_version, "active": c.active,
            "created_at": c.created_at.isoformat()}


def key_change_view(k: KeyChangeRequest) -> dict:
    return {"id": k.id, "customer_id": k.customer_id, "new_public_key": k.public_key, "new_key_fp": k.key_fp,
            "note": k.note, "status": k.status, "requested_by": k.requested_by,
            "requested_at": k.requested_at.isoformat(), "decided_by": k.decided_by,
            "decided_at": k.decided_at.isoformat() if k.decided_at else None, "decision_note": k.decision_note}


def request_view(r: LicenceRequest) -> dict:
    return {"id": r.id, "customer_id": r.customer_id, "kind": r.kind, "items": r.items,
            "valid_days": r.valid_days, "grace_days": r.grace_days, "note": r.note, "status": r.status,
            "requested_by": r.requested_by, "requested_at": r.requested_at.isoformat(),
            "decided_by": r.decided_by, "decided_at": r.decided_at.isoformat() if r.decided_at else None,
            "decision_note": r.decision_note}


def licence_view(l: IssuedLicence) -> dict:
    return {"id": l.id, "customer_id": l.customer_id, "request_id": l.request_id, "seq": l.seq, "kid": l.kid,
            "products": l.products, "issued_at": l.issued_at.isoformat(), "expires_at": l.expires_at.isoformat(),
            "requested_by": l.requested_by, "approved_by": l.approved_by}


class Guard:
    """Outermost layer: caps the body size and the time to send it, sets security headers on every answer, and
    turns any unexpected error into a plain 500 (the details go to the log only)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False

        async def send_guarded(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                h = MutableHeaders(scope=message)
                h["X-Content-Type-Options"] = "nosniff"
                h["X-Frame-Options"] = "DENY"
                h["Referrer-Policy"] = "no-referrer"
                h["Strict-Transport-Security"] = "max-age=31536000"
                if scope["path"].startswith("/api/"):
                    h["Cache-Control"] = "no-store"
                    h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
            await send(message)

        async def refuse(status: int, detail: str):
            await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send_guarded)

        length = dict(scope["headers"]).get(b"content-length")
        if length is not None and (not length.isdigit() or len(length) > 9 or int(length) > MAX_BODY):
            return await refuse(413, "request body too large")
        # The declared length is only a claim (a chunked request has none), so the real bytes are counted too.
        body, more = bytearray(), True
        try:
            async with asyncio.timeout(BODY_SECONDS):
                while more:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    body += message.get("body", b"")
                    more = message.get("more_body", False)
                    if len(body) > MAX_BODY:
                        return await refuse(413, "request body too large")
        except TimeoutError:
            return await refuse(408, "request took too long")

        replayed = False

        async def replay():
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        try:
            await self.app(scope, replay, send_guarded)
        except Exception:
            log.exception("unexpected error in %s %s", scope["method"], scope["path"])
            if started:
                raise
            await refuse(500, "internal error")


def create_app(settings: Settings | None = None, keystore: Keystore | None = None) -> FastAPI:
    s = settings or Settings.from_env()
    ks = keystore or Keystore(s.keystore_path, s.key_passphrase)
    engine = make_engine(s.database_url)
    if s.manage_schema:
        init_db(engine)
    Session = make_sessionmaker(engine)

    def anchor_now() -> None:
        db = Session()
        try:
            a = audit.write_anchor(db, s.audit_key.encode(), s.audit_anchor_path)
            log.info("audit anchor: %s entries, head %s", a["entries"], a["head"])   # also lands in the logs
        except Exception as e:
            log.error("audit anchor NOT written: %s", e)
        finally:
            db.close()

    @asynccontextmanager
    async def lifespan(_app):
        task = None
        if s.audit_anchor_path and s.audit_anchor_hours > 0:
            async def loop():
                while True:
                    await run_in_threadpool(anchor_now)
                    await asyncio.sleep(s.audit_anchor_hours * 3600)
            task = asyncio.create_task(loop())
        yield
        if task:
            task.cancel()

    app = FastAPI(title="Innefu licence issuer", version="2.2", lifespan=lifespan,
                  docs_url="/docs" if s.enable_docs else None, redoc_url=None,
                  openapi_url="/openapi.json" if s.enable_docs else None)
    app.add_middleware(Guard)
    app.state.settings, app.state.keystore, app.state.sessionmaker = s, ks, Session

    @contextmanager
    def tx():
        db = Session()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def client_of(request: Request) -> str:
        return request.client.host if request.client else "-"

    # -- errors: no stack traces, no internals ------------------------------------------------------
    @app.exception_handler(RuleError)
    async def _rule(_, e: RuleError):
        return JSONResponse({"detail": str(e)}, status_code=e.status)

    @app.exception_handler(AuthError)
    async def _auth(_, e: AuthError):
        return JSONResponse({"detail": str(e)}, status_code=e.status,
                            headers={"WWW-Authenticate": "Bearer"} if e.status == 401 else None)

    @app.exception_handler(RequestValidationError)
    async def _invalid(_, e: RequestValidationError):
        return JSONResponse({"detail": "invalid request", "problems": len(e.errors())}, status_code=422)

    @app.exception_handler(IntegrityError)
    async def _conflict(_, e: IntegrityError):          # e.g. two people register the same name at once
        return JSONResponse({"detail": "this conflicts with an existing record"}, status_code=409)

    @app.exception_handler(DataError)
    async def _bad_value(_, e: DataError):
        return JSONResponse({"detail": "invalid value"}, status_code=400)
    # Anything else: the Guard middleware logs it and answers a plain 500.

    # -- auth dependencies ---------------------------------------------------------------------------
    def current_user(authorization: Annotated[str | None, Header()] = None) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise AuthError("missing bearer token")
        with tx() as db:
            return user_from_token(db, s, authorization[7:].strip()).id

    def need(*roles: str):
        def dep(uid: Annotated[str, Depends(current_user)]) -> str:
            with tx() as db:
                u = db.get(User, uid)
                if not (u.role_set & set(roles)):
                    raise AuthError("your role does not allow this", 403)
            return uid
        return dep

    Admin = Annotated[str, Depends(need("admin"))]
    Rep = Annotated[str, Depends(need("rep"))]
    RepOrAdmin = Annotated[str, Depends(need("rep", "admin"))]
    Approver = Annotated[str, Depends(need("approver"))]
    Anyone = Annotated[str, Depends(current_user)]

    # -- endpoints ------------------------------------------------------------------------------------
    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/api/public-keys")
    def public_keys():
        """Public halves only. These are what client builds pin."""
        return {"active": ks.active_kid, "keys": ks.public}

    @app.post("/api/auth/login")
    def do_login(body: LoginIn, request: Request):
        client = client_of(request)
        db = Session()
        try:
            user, token = login(db, s, body.username, body.password, client)
            db.commit()
        except AuthError:
            db.commit()                 # keep the failed-attempt counter and the audit entry
            raise
        finally:
            db.close()
        return {"access_token": token, "token_type": "bearer", "expires_in": s.token_minutes * 60,
                "roles": sorted(user.role_set)}

    @app.post("/api/auth/logout")
    def logout(uid: Anyone):
        """Ends every token this user holds, on all their devices."""
        with tx() as db:
            service.sign_out(db, s, db.get(User, uid))
        return {"ok": True}

    @app.get("/api/me")
    def me(uid: Anyone):
        with tx() as db:
            return user_view(db.get(User, uid))

    @app.post("/api/me/password")
    def my_password(body: OwnPasswordIn, uid: Anyone, request: Request):
        """Needs the current password too, so a stolen 15-minute token cannot take the account over for good."""
        db = Session()
        try:
            check_credentials(db, s, db.get(User, uid).username, body.current_password, client_of(request))
        except AuthError as e:
            raise e if e.status == 429 else AuthError("current password is wrong", 403)
        finally:
            db.close()
        with tx() as db:
            service.change_password(db, s, db.get(User, uid), uid, body.new_password)
        return {"ok": True}

    @app.get("/api/users")
    def list_users(_: Admin):
        with tx() as db:
            return [user_view(u) for u in db.execute(select(User).order_by(User.username)).scalars()]

    @app.post("/api/users", status_code=201)
    def add_user(body: UserIn, uid: Admin):
        with tx() as db:
            return user_view(service.create_user(db, s, db.get(User, uid), body.username, body.password,
                                                 set(body.roles)))

    @app.post("/api/users/{user_id}/disable")
    def disable_user(user_id: Id, uid: Admin):
        with tx() as db:
            return user_view(service.set_user_active(db, s, db.get(User, uid), user_id, False))

    @app.post("/api/users/{user_id}/enable")
    def enable_user(user_id: Id, uid: Admin):
        with tx() as db:
            return user_view(service.set_user_active(db, s, db.get(User, uid), user_id, True))

    @app.post("/api/users/{user_id}/password")
    def set_password(user_id: Id, body: PasswordIn, uid: Admin):
        if user_id == uid:
            raise RuleError("for your own account use /api/me/password, which asks for the current password")
        with tx() as db:
            service.change_password(db, s, db.get(User, uid), user_id, body.new_password)
        return {"ok": True}

    @app.get("/api/products")
    def list_products(_: Anyone):
        with tx() as db:
            return [{"code": p.code, "name": p.name, "features": p.features, "active": p.active}
                    for p in db.execute(select(Product).order_by(Product.code)).scalars()]

    @app.post("/api/products", status_code=201)
    def save_product(body: ProductIn, uid: Admin):
        with tx() as db:
            p = service.upsert_product(db, s, db.get(User, uid), body.code, body.name, body.features)
            return {"code": p.code, "name": p.name, "features": p.features}

    @app.get("/api/customers")
    def list_customers(_: Anyone):
        with tx() as db:
            return [customer_view(c) for c in db.execute(select(Customer).order_by(Customer.name)).scalars()]

    @app.get("/api/customers/{customer_id}")
    def get_customer(customer_id: Id, _: Anyone):
        with tx() as db:
            c = db.get(Customer, customer_id)
            if not c:
                raise RuleError("no such customer", 404)
            return customer_view(c)

    @app.post("/api/customers", status_code=201)
    def add_customer(body: CustomerIn, uid: RepOrAdmin):
        """Registers a customer with the public key its server generated. Returns the signed customer card."""
        with tx() as db:
            c = service.create_customer(db, s, ks, db.get(User, uid), body.name, body.public_key)
            return {"customer": customer_view(c), "card": c.card}

    @app.get("/api/customers/{customer_id}/card", response_class=PlainTextResponse)
    def get_card(customer_id: Id, _: Anyone):
        """The signed customer card (public data) to install on the customer's server."""
        with tx() as db:
            c = db.get(Customer, customer_id)
            if not c:
                raise RuleError("no such customer", 404)
            return PlainTextResponse(c.card + "\n", headers={
                "Content-Disposition": f'attachment; filename="customer-{customer_id[:8]}.card"'})

    @app.post("/api/customers/{customer_id}/rotate-key", status_code=201)
    def rotate_key(customer_id: Id, body: KeyIn, uid: RepOrAdmin):
        """Raises a key change. A different approver must approve it before the customer's key changes."""
        with tx() as db:
            return key_change_view(service.request_key_change(db, s, db.get(User, uid), customer_id,
                                                              body.public_key, body.note))

    @app.get("/api/key-changes")
    def list_key_changes(_: Anyone, status: Status | None = None):
        with tx() as db:
            q = select(KeyChangeRequest).order_by(KeyChangeRequest.requested_at.desc())
            if status:
                q = q.where(KeyChangeRequest.status == status)
            return [key_change_view(k) for k in db.execute(q.limit(500)).scalars()]

    @app.get("/api/key-changes/{change_id}")
    def get_key_change(change_id: Id, _: Anyone):
        with tx() as db:
            k = db.get(KeyChangeRequest, change_id)
            if not k:
                raise RuleError("no such key change", 404)
            return key_change_view(k)

    @app.post("/api/key-changes/{change_id}/approve")
    def approve_key_change(change_id: Id, body: DecisionIn, uid: Approver):
        with tx() as db:
            c = service.approve_key_change(db, s, ks, db.get(User, uid), change_id, body.note)
            return {"customer": customer_view(c), "card": c.card}

    @app.post("/api/key-changes/{change_id}/reject")
    def reject_key_change(change_id: Id, body: DecisionIn, uid: Approver):
        with tx() as db:
            return key_change_view(service.reject_key_change(db, s, db.get(User, uid), change_id, body.note))

    @app.get("/api/requests")
    def list_requests(_: Anyone, status: Status | None = None):
        with tx() as db:
            q = select(LicenceRequest).order_by(LicenceRequest.requested_at.desc())
            if status:
                q = q.where(LicenceRequest.status == status)
            return [request_view(r) for r in db.execute(q.limit(500)).scalars()]

    @app.get("/api/requests/{request_id}")
    def get_request(request_id: Id, _: Anyone):
        with tx() as db:
            r = db.get(LicenceRequest, request_id)
            if not r:
                raise RuleError("no such request", 404)
            return request_view(r)

    @app.post("/api/requests", status_code=201)
    def add_request(body: RequestIn, uid: Rep):
        with tx() as db:
            return request_view(service.create_request(db, s, db.get(User, uid), body.customer_id, body.kind,
                                                       body.items, body.valid_days, body.grace_days, body.note))

    @app.post("/api/requests/{request_id}/approve")
    def approve(request_id: Id, body: DecisionIn, uid: Approver):
        with tx() as db:
            return licence_view(service.approve_request(db, s, ks, db.get(User, uid), request_id, body.note))

    @app.post("/api/requests/{request_id}/reject")
    def reject(request_id: Id, body: DecisionIn, uid: Approver):
        with tx() as db:
            return request_view(service.reject_request(db, s, db.get(User, uid), request_id, body.note))

    @app.get("/api/licences")
    def list_licences(_: Anyone, customer_id: Annotated[str | None, Query(pattern=UUID_RE)] = None):
        with tx() as db:
            q = select(IssuedLicence).order_by(IssuedLicence.issued_at.desc())
            if customer_id:
                q = q.where(IssuedLicence.customer_id == customer_id)
            return [licence_view(l) for l in db.execute(q.limit(500)).scalars()]

    @app.get("/api/licences/{licence_id}/download")
    def download(licence_id: Id, uid: Anyone):
        """Only the requester, the approver or an admin may download a licence key."""
        with tx() as db:
            lic = db.get(IssuedLicence, licence_id)
            user = db.get(User, uid)
            if not lic or not service.can_download(user, lic):
                raise RuleError("no such licence", 404)     # same answer: do not confirm it exists
            audit.append(db, s.audit_key.encode(), user.username, "licence.downloaded", lic.id, {})
            token = lic.token
        return PlainTextResponse(token + "\n", headers={
            "Content-Disposition": f'attachment; filename="innefu-{licence_id[:8]}.lic"'})

    @app.get("/api/audit")
    def audit_list(_: Admin, after: Annotated[int, Query(ge=0, le=2**31 - 1)] = 0, limit: int = 200):
        from issuer.db import AuditEntry
        with tx() as db:
            rows = db.execute(select(AuditEntry).where(AuditEntry.id > after).order_by(AuditEntry.id)
                              .limit(min(max(limit, 1), 1000))).scalars()
            return [{"id": e.id, "ts": e.ts.isoformat(), "actor": e.actor, "action": e.action,
                     "target": e.target, "detail": e.detail} for e in rows]

    @app.get("/api/audit/verify")
    def audit_verify(_: Admin):
        with tx() as db:
            return audit.verify(db, s.audit_key.encode(), s.audit_anchor_path)

    return app
