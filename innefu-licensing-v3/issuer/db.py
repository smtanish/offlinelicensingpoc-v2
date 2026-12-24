"""Database models (SQLAlchemy 2). PostgreSQL in deployment, SQLite for tests and quick runs."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, TypeDecorator,
                        UniqueConstraint, create_engine, event, inspect, text)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class UTCDateTime(TypeDecorator):
    """Stores UTC; always hands back timezone-aware datetimes (SQLite drops the zone otherwise)."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime")
        return value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    roles: Mapped[str] = mapped_column(String(100))            # comma list: admin,rep,approver
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    lock_reset_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)  # failures before this are forgiven
    token_version: Mapped[int] = mapped_column(Integer, default=1)   # bump = all its tokens die
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    @property
    def role_set(self) -> set[str]:
        return {r for r in self.roles.split(",") if r}


class LoginAttempt(Base):
    """Every login attempt, kept for a day. Rate limits and lockouts are counted from here, so they hold across
    processes and restarts."""
    __tablename__ = "login_attempts"
    __table_args__ = (Index("ix_login_attempts_address_ts", "address", "ts"),
                      Index("ix_login_attempts_username_ts", "username", "ts"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    username: Mapped[str] = mapped_column(String(64))
    address: Mapped[str] = mapped_column(String(64))
    ok: Mapped[bool] = mapped_column(Boolean)


class Product(Base):
    __tablename__ = "products"
    code: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    features: Mapped[list] = mapped_column(JSON)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Customer(Base):
    __tablename__ = "customers"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Server(Base):
    """One client server. Holds only public data: its public key and the hashes of its machine identifiers."""
    __tablename__ = "servers"
    __table_args__ = (UniqueConstraint("customer_id", "name", name="uq_server_customer_name"),
                      # one machine is registered once, across all customers, unless its old entry is retired
                      Index("uq_server_active_machine", "anchor_hash", unique=True,
                            postgresql_where=text("active"), sqlite_where=text("active")))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"))
    name: Mapped[str] = mapped_column(String(80))
    public_key: Mapped[str] = mapped_column(String(64))       # X25519 public half; the issuer never has the private
    key_fp: Mapped[str] = mapped_column(String(64), unique=True)
    anchor: Mapped[str] = mapped_column(String(20))            # the identifier that must always match
    anchor_hash: Mapped[str] = mapped_column(String(64))
    components: Mapped[dict] = mapped_column(JSON)             # identifier name -> salted hash
    version: Mapped[int] = mapped_column(Integer, default=1)   # rises each time the machine is replaced
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class ServerChangeRequest(Base):
    """A replacement machine or key for a server, waiting for a second person. Until approved, nothing changes."""
    __tablename__ = "server_change_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id"))
    public_key: Mapped[str] = mapped_column(String(64))
    key_fp: Mapped[str] = mapped_column(String(64))
    anchor: Mapped[str] = mapped_column(String(20))
    components: Mapped[dict] = mapped_column(JSON)
    note: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(10), default="pending")  # pending|approved|rejected
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    decision_note: Mapped[str] = mapped_column(String(500), default="")


class LicenceRequest(Base):
    __tablename__ = "licence_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id"))
    kind: Mapped[str] = mapped_column(String(12))              # new | renewal | replacement
    items: Mapped[dict] = mapped_column(JSON)                  # product -> [features]
    valid_days: Mapped[int] = mapped_column(Integer)
    grace_days: Mapped[int] = mapped_column(Integer)
    note: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(10), default="pending")  # pending|approved|rejected
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    decision_note: Mapped[str] = mapped_column(String(500), default="")


class IssuedLicence(Base):
    __tablename__ = "licences"
    __table_args__ = (UniqueConstraint("server_id", "seq", name="uq_licence_server_seq"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"))
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id"))
    request_id: Mapped[str] = mapped_column(ForeignKey("licence_requests.id"), unique=True)
    seq: Mapped[int] = mapped_column(Integer)
    token: Mapped[str] = mapped_column(Text)
    kid: Mapped[str] = mapped_column(String(40))
    products: Mapped[dict] = mapped_column(JSON)
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[str] = mapped_column(ForeignKey("users.id"))


class AuditEntry(Base):
    """Append-only, HMAC-chained. On PostgreSQL a trigger also refuses UPDATE and DELETE."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_mac: Mapped[str] = mapped_column(String(64))
    mac: Mapped[str] = mapped_column(String(64))


_PG_AUDIT_GUARD = """
CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
"""


def make_engine(url: str):
    # hide_parameters: an error message must not carry values (password hashes, names) into the log
    kwargs = {"future": True, "pool_pre_ping": True, "hide_parameters": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _):
            dbapi_conn.execute("PRAGMA foreign_keys=ON")
    return engine


APP_TABLE_RIGHTS = {                 # what the running issuer may do; it may never DELETE or change the schema
    "users": "SELECT, INSERT, UPDATE",
    "products": "SELECT, INSERT, UPDATE",
    "customers": "SELECT, INSERT, UPDATE",
    "licence_requests": "SELECT, INSERT, UPDATE",
    "servers": "SELECT, INSERT, UPDATE",
    "server_change_requests": "SELECT, INSERT, UPDATE",
    "licences": "SELECT, INSERT",
    "audit_log": "SELECT, INSERT",
    "login_attempts": "SELECT, INSERT, DELETE",
}


def init_db(engine, app_role: str | None = None, app_password: str | None = None) -> None:
    """Creates the schema. On PostgreSQL, run it as the database OWNER: it also installs the audit-log trigger
    and (with app_role) creates the restricted role the running issuer connects as."""
    found = inspect(engine)
    if found.has_table("customers") and not found.has_table("servers"):
        raise RuntimeError("this database is from version 2 (one key per customer); version 3 needs a new database")
    Base.metadata.create_all(engine)
    if engine.dialect.name != "postgresql":
        return
    with engine.begin() as conn:
        conn.execute(text(_PG_AUDIT_GUARD))
        if app_role:
            if not re.match(r"^[a-z_][a-z0-9_]{0,40}$", app_role) or not app_password:
                raise ValueError("bad application role name or empty password")
            pw = app_password.replace("'", "''")
            conn.execute(text(f"""DO $$ BEGIN
                IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{app_role}') THEN
                    CREATE ROLE {app_role} LOGIN PASSWORD '{pw}' NOSUPERUSER NOCREATEDB NOCREATEROLE;
                ELSE
                    ALTER ROLE {app_role} LOGIN PASSWORD '{pw}' NOSUPERUSER NOCREATEDB NOCREATEROLE;
                END IF; END $$;"""))
            conn.execute(text("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
            conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {app_role}"))
            conn.execute(text(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {app_role}"))
            for table, rights in APP_TABLE_RIGHTS.items():
                conn.execute(text(f"GRANT {rights} ON {table} TO {app_role}"))
            conn.execute(text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {app_role}"))


def make_sessionmaker(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)
