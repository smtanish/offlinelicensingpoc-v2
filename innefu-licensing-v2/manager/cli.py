"""licence-manager commands (inside the client container: `docker compose exec licence-manager licence-manager ...`).

  serve                     run the licence gate (the container's default command)

  First-time setup, on site (the customer's secret key is created here and never leaves this server):
  create-key                create the customer key; prints the PUBLIC key the rep registers at the portal
  install-card FILE         install the signed customer card the portal returned for that public key
  rotate-key                create a replacement key (then register it and install its new card)

  A second server of the same customer, on site:
  export-key                print the key, encrypted, to standard output; the one-time code goes to the screen
  import-key FILE [--code]  install a key exported from another server of this customer

  install FILE              install a licence key file (new or renewal)
  status                              detailed local status, including the reason when blocked
  audit [--tail N]                    show and verify the local audit log
  verify-code                         check the release's signed code manifest
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from manager import integrity, trusted
from manager.config import ConfigError, load_policy, load_site
from manager.guard import Guard, InstallError, utcnow
from manager.store import Paths, StateStore, StoreError

RELEASE_DIR = Path(__file__).resolve().parent.parent


def _paths():
    policy_path = Path(os.environ.get("INNEFU_POLICY", RELEASE_DIR / "policy.toml"))
    if trusted.RELEASE:
        policy_path = RELEASE_DIR / "policy.toml"          # a release only ever uses its signed policy
    site_path = Path(os.environ.get("INNEFU_SITE", "/etc/innefu-licence/site.toml"))
    return policy_path, site_path


def _setup():
    policy_path, site_path = _paths()
    policy = load_policy(policy_path)
    site = load_site(site_path, policy)
    keys = trusted.licence_keys()
    if not keys:
        raise ConfigError("this build trusts no licence keys (development: set INNEFU_TRUSTED_KEYS_FILE)")
    return policy, site, Guard(Paths(site.data_dir, site.backup_dir), policy, keys)


def _read_file(path: str) -> str:
    p = Path(path)
    if not p.is_file() or p.stat().st_size > 64 * 1024:
        raise InstallError(f"{path}: not a file, or too large to be a licence")
    return p.read_text()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="licence-manager")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve"); p.add_argument("--host", default="0.0.0.0"); p.add_argument("--port", type=int, default=8080)
    sub.add_parser("create-key")
    sub.add_parser("rotate-key")
    p = sub.add_parser("install-card"); p.add_argument("file")
    sub.add_parser("export-key")
    p = sub.add_parser("import-key"); p.add_argument("file"); p.add_argument("--code")
    p = sub.add_parser("install"); p.add_argument("file")
    sub.add_parser("status")
    p = sub.add_parser("audit"); p.add_argument("--tail", type=int, default=20)
    sub.add_parser("verify-code")
    a = ap.parse_args(argv)

    if a.cmd == "verify-code":
        if not trusted.RELEASE:
            print("development build: no signed manifest to check")
            return 0
        problem = integrity.check(RELEASE_DIR)
        print("code integrity OK" if not problem else f"CODE INTEGRITY FAILED: {problem}")
        return 0 if not problem else 2

    try:
        policy, site, guard = _setup()
    except ConfigError as e:
        print(f"configuration error: {e}", file=sys.stderr)
        return 1

    if a.cmd == "serve":
        import uvicorn
        from manager.app import create_app
        from manager.enforcer_link import EnforcerLink
        link = EnforcerLink(site.enforcer_url, site.enforcer_secret_file) \
            if site.enforcer_url and site.enforcer_secret_file and policy.enforce else None
        uvicorn.run(create_app(guard, policy, site, link), host=a.host, port=a.port,
                    server_header=False, proxy_headers=False, log_level="info")
        return 0

    try:
        if a.cmd in ("create-key", "rotate-key"):
            public, fp = guard.create_customer_key(rotate=a.cmd == "rotate-key")
            print("Register this public key for the customer at the Innefu portal:\n")
            print(f"    {public}\n")
            print(f"Key fingerprint (check it matches the portal): {fp}")
            print("Then copy the customer card the portal gives you here and run:  install-card <file>")
        elif a.cmd == "install-card":
            print(guard.install_card(_read_file(a.file)))
        elif a.cmd == "export-key":
            bundle, code = guard.export_key()
            print(bundle)
            print(f"One-time code for import-key on the other server: {code}", file=sys.stderr)
        elif a.cmd == "import-key":
            code = a.code or getpass.getpass("One-time code: ")
            print(guard.import_key(_read_file(a.file), code))
        elif a.cmd == "install":
            if problem := integrity.check(RELEASE_DIR):
                print(f"refusing: code integrity failed ({problem})", file=sys.stderr)
                return 2
            print(guard.install_licence(_read_file(a.file)))
        elif a.cmd == "status":
            guard.integrity_problem = integrity.check(RELEASE_DIR)
            ev = guard.evaluate()
            out = ev.public(utcnow())
            out["detail"] = {"reason_code": ev.reason or None, "message": ev.message or None,
                             "licence_id": ev.licence_id, "seq": ev.seq,
                             "grace_until": ev.grace_until.isoformat() if ev.grace_until else None,
                             "build": "release" if trusted.RELEASE else "development"}
            print(json.dumps(out, indent=1))
            return 0 if ev.valid else 3
        elif a.cmd == "audit":
            cust = guard._customer()
            if not cust:
                print("no customer installed")
                return 1
            store = StateStore(guard.paths, cust[1])
            lines = store.audit_lines()
            for e in lines[-a.tail:]:
                print(f"{e['ts']}  {e['event']:<22} {json.dumps(e['detail'], sort_keys=True)}")
            head, _, n = store.audit_verify()
            print(f"-- {n} entries, chain intact")
    except InstallError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    except StoreError as e:
        print(f"local records problem ({e.code}): {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
