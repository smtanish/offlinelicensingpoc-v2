"""licence-manager commands (inside the client container: `docker compose exec licence-manager licence-manager ...`).

  serve                     run the licence gate (the container's default command)

  register-server           first setup, on site: create this server's key, locked to this machine, and print
                            the server request the rep enters at the portal
  register-server --replace the same for a server whose hardware changed too much, or was rebuilt or moved
  install FILE              install a licence key file (new, renewal or replacement)
  fingerprint               which machine identifiers can be read here (names and short hashes, no raw values)
  status                              detailed local status, including the reason when blocked
  audit [--tail N]                    show and verify the local audit log
  verify-code                         check the release's signed code manifest

For the installer (innefu.sh); they need no licence and change nothing:
  products                            check the signed product files and list them
  site-file                           print a complete site.toml, keeping values already set on this server
  plan                                check site.toml and print it as plain lines
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from licensing_common.formats import COMPONENTS
from manager import hostid, integrity, trusted
from manager.config import ConfigError, build_policy, load_products, load_site, plan_lines, site_file
from manager.guard import Guard, InstallError, utcnow
from manager.store import Paths, StateStore, StoreError

RELEASE_DIR = Path(__file__).resolve().parent.parent


CONFIG_DIR = Path("/etc/innefu-licence")


def _config_dir() -> Path:
    return Path(os.environ.get("INNEFU_CONFIG", CONFIG_DIR))


def _products() -> list:
    keys = trusted.code_keys()
    if not keys:
        raise ConfigError("this build trusts no product keys (development: set INNEFU_TRUSTED_KEYS_FILE)")
    return load_products(_config_dir() / "products", keys)


def _setup():
    policy = build_policy(_products())
    site = load_site(_config_dir() / "site.toml", policy)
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
    p = sub.add_parser("serve"); p.add_argument("--host", default="0.0.0.0")
    p = sub.add_parser("register-server"); p.add_argument("--replace", action="store_true")
    sub.add_parser("fingerprint")
    p = sub.add_parser("install"); p.add_argument("file")
    sub.add_parser("status")
    p = sub.add_parser("audit"); p.add_argument("--tail", type=int, default=20)
    for name in ("verify-code", "products", "site-file", "plan"):
        sub.add_parser(name)
    a = ap.parse_args(argv)
    hostid.read_root_only_then_drop()

    if a.cmd == "verify-code":
        if not trusted.RELEASE:
            print("development build: no signed manifest to check")
            return 0
        problem = integrity.check(RELEASE_DIR)
        print("code integrity OK" if not problem else f"CODE INTEGRITY FAILED: {problem}")
        return 0 if not problem else 2

    try:
        if a.cmd == "products":
            for p in _products():
                print(f"{p.code} revision {p.revision}: {p.name} ({', '.join(p.features)})")
            return 0
        if a.cmd == "site-file":
            print(site_file(_products(), _config_dir() / "site.toml"), end="")
            return 0
        if a.cmd == "plan":
            policy = build_policy(_products())
            print("\n".join(plan_lines(policy, load_site(_config_dir() / "site.toml", policy))))
            return 0
        policy, site, guard = _setup()
    except ConfigError as e:
        print(f"configuration error: {e}", file=sys.stderr)
        return 1

    if a.cmd == "serve":
        from manager.app import create_app, serve
        from manager.enforcer_link import EnforcerLink
        link = EnforcerLink(site.enforcer_url, site.enforcer_secret_file) if policy.enforce else None
        if not policy.routes:
            print("no product files installed yet: every request is refused", file=sys.stderr)
        serve(create_app(guard, policy, site, link), site, a.host, _config_dir() / "tls")
        return 0

    try:
        if a.cmd == "register-server":
            request, ident = guard.register_server(replace=a.replace)
            print(request)                                  # alone on standard output, so it can go to a file
            print(f"\nServer request for the Innefu portal (one line, above).\n"
                  f"Check code (must match the portal): {ident.check_code}\n"
                  f"Identifiers used: {', '.join(sorted(ident.components))}; must always match: {ident.anchor}",
                  file=sys.stderr)
        elif a.cmd == "fingerprint":
            ids = guard.ids_fn()
            hashes = hostid.component_hashes(ids)
            for name in COMPONENTS:
                print(f"{name:<13} {hashes[name][:16] if name in hashes else 'not available'}")
            print(f"must always match: {hostid.choose_anchor(ids) or 'none found'}")
        elif a.cmd == "install":
            if problem := integrity.check(RELEASE_DIR):
                print(f"refusing: code integrity failed ({problem})", file=sys.stderr)
                return 2
            print(guard.install_licence(_read_file(a.file)))
        elif a.cmd == "status":
            guard.integrity_problem = integrity.check(RELEASE_DIR)
            ev = guard.evaluate()
            out = ev.public(utcnow())
            out["product_files"] = policy.revisions
            out["detail"] = {"reason_code": ev.reason or None, "message": ev.message or None,
                             "licence_id": ev.licence_id, "seq": ev.seq, "machine": ev.machine,
                             "grace_until": ev.grace_until.isoformat() if ev.grace_until else None,
                             "build": "release" if trusted.RELEASE else "development"}
            print(json.dumps(out, indent=1))
            return 0 if ev.valid else 3
        elif a.cmd == "audit":
            priv_raw = guard._server_key()
            if not priv_raw:
                print("this server is not registered yet")
                return 1
            store = StateStore(guard.paths, priv_raw)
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
