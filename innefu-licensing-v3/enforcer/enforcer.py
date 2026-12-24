"""Enforcer: the only component with access to the Docker socket. Python standard library only.

It accepts exactly one kind of instruction, from the licence manager: per container GROUP, "running" or
"stopped". Messages must carry a valid HMAC-SHA256 over the body (shared secret from a Docker secret
file), a timestamp within 30 seconds, and a nonce not seen before. Group -> container names come from the
[groups] section of this server's site.toml, which the enforcer reads itself; the manager cannot name containers.

Fail closed: if no valid message arrives for `deadman_seconds` (manager stopped, crashed or cut off), every
group is treated as "stopped". Every `reconcile_seconds` the wanted state is applied again, so a container
someone restarts by hand is stopped again.
"""
from __future__ import annotations

import http.client
import json
import logging
import re
import socket
import sys
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

import hashlib
import hmac

log = logging.getLogger("innefu.enforcer")
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
MAX_BODY = 4096
TS_WINDOW = 30


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 30):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class Docker:
    """Three calls only: inspect, stop, start. Nothing else is ever sent to the Docker API."""
    def __init__(self, socket_path: str, stop_timeout: int):
        self.socket_path, self.stop_timeout = socket_path, stop_timeout

    def _call(self, method: str, path: str) -> tuple[int, bytes]:
        conn = UnixHTTPConnection(self.socket_path, timeout=self.stop_timeout + 20)
        try:
            conn.request(method, path, headers={"Content-Length": "0"} if method == "POST" else {})
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def running(self, name: str) -> bool | None:
        status, body = self._call("GET", f"/containers/{quote(name, safe='')}/json")
        if status != 200:
            return None
        return bool(json.loads(body)["State"]["Running"])

    def stop(self, name: str) -> int:
        return self._call("POST", f"/containers/{quote(name, safe='')}/stop?t={self.stop_timeout}")[0]

    def start(self, name: str) -> int:
        return self._call("POST", f"/containers/{quote(name, safe='')}/start")[0]


class Enforcer:
    def __init__(self, config: dict, secret: bytes, docker, clock=time.time, mono=time.monotonic):
        e = config.get("enforcer", {})
        self.deadman = int(e.get("deadman_seconds", 180))
        self.startup_grace = int(e.get("startup_grace_seconds", 90))
        self.reconcile_every = int(e.get("reconcile_seconds", 15))
        self.groups: dict[str, dict] = {}
        for name, g in config.get("groups", {}).items():
            containers = list(g.get("containers", []))
            if not containers or not all(NAME_RE.match(c) for c in containers):
                raise ValueError(f"group {name}: invalid container names")
            self.groups[name] = {"containers": containers, "restart": bool(g.get("start_when_running", True))}
        if len(secret) < 32:
            raise ValueError("enforcer secret must be at least 32 characters")
        self.secret, self.docker, self.clock, self.mono = secret, docker, clock, mono
        self.started = mono()
        self.last_report: float | None = None
        self.desired: dict[str, str] = {g: "stopped" for g in self.groups}
        self.nonces: dict[str, float] = {}
        self.lock = threading.Lock()
        self.reconcile_lock = threading.Lock()     # one reconcile at a time

    def accept(self, body: bytes, signature: str) -> dict:
        """Validates and records a manager report (does not touch Docker). Raises PermissionError or ValueError."""
        expected = hmac.new(self.secret, body, hashlib.sha256).hexdigest()
        if not signature or not hmac.compare_digest(expected, signature):
            raise PermissionError("bad signature")
        msg = json.loads(body)
        ts, nonce, desired = msg["ts"], msg["nonce"], msg["desired"]
        if not isinstance(ts, int) or abs(self.clock() - ts) > TS_WINDOW:
            raise PermissionError("stale or future timestamp")
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 64:
            raise ValueError("bad nonce")
        if not isinstance(desired, dict):
            raise ValueError("bad desired state")
        with self.lock:
            now = self.clock()
            self.nonces = {n: t for n, t in self.nonces.items() if now - t < 2 * TS_WINDOW + 5}
            if nonce in self.nonces:
                raise PermissionError("replayed message")
            self.nonces[nonce] = now
            # A group the manager does not mention (its product file was removed) must not keep running.
            self.desired = {g: "running" if desired.get(g) == "running" else "stopped" for g in self.groups}
            self.last_report = self.mono()
            return dict(self.desired)

    def wanted(self) -> dict[str, str]:
        with self.lock:
            silent_since = self.last_report if self.last_report is not None else self.started
            in_grace = self.last_report is None and self.mono() - self.started < self.startup_grace
            if not in_grace and self.mono() - silent_since > self.deadman:
                return {g: "stopped" for g in self.groups}          # fail closed: the manager went quiet
            if in_grace:
                return {}                                         # just started: wait for the first report
            return dict(self.desired)

    def reconcile(self) -> dict:
        with self.reconcile_lock:
            return self._reconcile()

    def _reconcile(self) -> dict:
        result = {}
        for group, want in self.wanted().items():
            g = self.groups[group]
            for name in g["containers"]:
                try:
                    running = self.docker.running(name)
                    if running is None:
                        result[name] = "not found"
                    elif want == "stopped" and running:
                        result[name] = f"stopped ({self.docker.stop(name)})"
                        log.warning("stopped %s (group %s)", name, group)
                    elif want == "running" and not running and g["restart"]:
                        result[name] = f"started ({self.docker.start(name)})"
                        log.warning("started %s (group %s)", name, group)
                    else:
                        result[name] = "running" if running else "stopped"
                except OSError as e:
                    result[name] = f"docker unreachable ({type(e).__name__})"
        return result


def make_handler(enf: Enforcer):
    class Handler(BaseHTTPRequestHandler):
        server_version = "enforcer"
        sys_version = ""

        def log_message(self, fmt, *args):
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status: int, obj: dict):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send(200, {"ok": True}) if self.path == "/health" else self._send(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/enforce":
                return self._send(404, {"error": "not_found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._send(400, {"error": "bad_length"})
            if not 0 < length <= MAX_BODY:
                return self._send(413, {"error": "bad_length"})
            body = self.rfile.read(length)
            try:
                desired = enf.accept(body, self.headers.get("X-Innefu-Sig", ""))
            except PermissionError as e:
                log.warning("refused report: %s", e)
                return self._send(403, {"error": "refused"})
            except (ValueError, KeyError, TypeError):
                return self._send(400, {"error": "bad_message"})
            self._send(200, {"accepted": desired})
            threading.Thread(target=enf.reconcile, daemon=True).start()   # apply after answering
    return Handler


def main(config_path: str = "/etc/innefu-enforcer/site.toml") -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config = tomllib.loads(Path(config_path).read_text())
    e = config.get("enforcer", {})
    secret = Path(e.get("secret_file", "/run/secrets/enforcer_secret")).read_text().strip().encode()
    enf = Enforcer(config, secret, Docker(e.get("docker_socket", "/var/run/docker.sock"),
                                          int(e.get("stop_timeout_seconds", 10))))

    def loop():
        while True:
            time.sleep(enf.reconcile_every)
            try:
                enf.reconcile()
            except Exception:
                log.exception("reconcile failed")

    threading.Thread(target=loop, daemon=True).start()
    port = int(e.get("listen_port", 9000))
    log.info("enforcer listening on %s, groups: %s", port, {g: v["containers"] for g, v in enf.groups.items()})
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(enf)).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
