"""Issuer administration commands (run on the issuer server, e.g. `docker compose run --rm issuer issuer-cli ...`).

  init-db                         create the schema, audit trigger and restricted app role (owner connection)
  init-keys                       create the encrypted signing keystore (first time)
  rotate-key                      add a new signing key and make it active
  export-public-keys [FILE]       public keys as JSON, for building the client licence manager
  create-user USER --roles r,r    create a user; password from the terminal, --password-file or --password-stdin
  add-product CODE --name N --features a,b,c
  add-product --file FILE         the same from a product file (products/*.toml); "-" reads standard input
  verify-audit                    check the audit chain and its anchors
  anchor-audit                    append the current chain head to the anchor file now
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from issuer import audit, service
from issuer.db import init_db, make_engine, make_sessionmaker
from issuer.keystore import Keystore, KeystoreError, create_or_rotate
from issuer.service import RuleError
from issuer.settings import Settings, owner_database_url
from licensing_common.formats import FormatError
from licensing_common.product import parse_product


def _session(s: Settings):
    engine = make_engine(s.database_url)
    if s.manage_schema:
        init_db(engine)
    return make_sessionmaker(engine)()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="issuer-cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    sub.add_parser("init-keys")
    sub.add_parser("rotate-key")
    p = sub.add_parser("export-public-keys"); p.add_argument("file", nargs="?")
    p = sub.add_parser("create-user"); p.add_argument("username"); p.add_argument("--roles", required=True)
    p.add_argument("--password-file", help="read the password from this file instead of the terminal")
    p.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    p = sub.add_parser("add-product"); p.add_argument("code", nargs="?"); p.add_argument("--name")
    p.add_argument("--features"); p.add_argument("--file")
    sub.add_parser("verify-audit")
    sub.add_parser("anchor-audit")
    a = ap.parse_args(argv)
    if a.cmd == "init-db":
        owner = owner_database_url()
        if owner is None:
            print("set ISSUER_OWNER_DATABASE_URL and ISSUER_OWNER_DATABASE_PASSWORD_FILE", file=sys.stderr)
            return 1
        url, app_password = owner
        init_db(make_engine(url), app_role=os.environ.get("ISSUER_APP_ROLE", "issuer_app"), app_password=app_password)
        print("schema, audit trigger and restricted application role ready")
        return 0
    s = Settings.from_env()

    try:
        if a.cmd == "init-keys":
            if s.keystore_path.exists():
                print(f"keystore already exists at {s.keystore_path}; use rotate-key", file=sys.stderr)
                return 1
            kid = create_or_rotate(s.keystore_path, s.key_passphrase)
            print(f"created signing key {kid} at {s.keystore_path}")
        elif a.cmd == "rotate-key":
            Keystore(s.keystore_path, s.key_passphrase)          # prove the passphrase first
            kid = create_or_rotate(s.keystore_path, s.key_passphrase)
            print(f"new active signing key {kid}; rebuild client images with the new public key")
        elif a.cmd == "export-public-keys":
            ks = Keystore(s.keystore_path, s.key_passphrase)
            out = json.dumps({"active": ks.active_kid, "keys": ks.public}, indent=1)
            Path(a.file).write_text(out + "\n") if a.file else print(out)
        elif a.cmd == "create-user":
            if a.password_file:
                pw = Path(a.password_file).read_text().strip()
            elif a.password_stdin:
                pw = sys.stdin.readline().strip()
            else:
                pw = getpass.getpass("Password: ")
                if pw != getpass.getpass("Repeat password: "):
                    print("passwords do not match", file=sys.stderr)
                    return 1
            db = _session(s)
            u = service.create_user(db, s, "cli", a.username, pw, set(a.roles.split(",")))
            db.commit()
            print(f"created user {u.username} with roles {a.roles}")
        elif a.cmd == "add-product":
            if a.file:
                text = sys.stdin.read() if a.file == "-" else Path(a.file).read_text()
                p = parse_product(text)
                code, name, features = p.code, p.name, list(p.features)
            elif a.code and a.name and a.features:
                code, name, features = a.code, a.name, [f.strip() for f in a.features.split(",") if f.strip()]
            else:
                print("give --file, or a code with --name and --features", file=sys.stderr)
                return 1
            db = _session(s)
            service.upsert_product(db, s, "cli", code, name, features)
            db.commit()
            print(f"saved product {code}")
        elif a.cmd == "anchor-audit":
            if not s.audit_anchor_path:
                print("set ISSUER_AUDIT_ANCHOR_FILE", file=sys.stderr)
                return 1
            print(json.dumps(audit.write_anchor(_session(s), s.audit_key.encode(), s.audit_anchor_path)))
        elif a.cmd == "verify-audit":
            db = _session(s)
            result = audit.verify(db, s.audit_key.encode(), s.audit_anchor_path)
            print(json.dumps(result, indent=1))
            return 0 if result["ok"] else 2
    except (KeystoreError, RuleError, FormatError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
