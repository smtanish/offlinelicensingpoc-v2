"""The whole story on one test machine: a client that already has Argus gets the licensing middleware.

  python3 scripts/demo.py            after setup_office.sh, release.sh and setup_client.sh. Can be run again: it
                                     first puts the test server back to "Argus installed, no licensing"

REAL here: the issuer, the middleware, the installer (innefu.sh) and every licence and product file.
STAND-INS: Argus itself and the second product (standin/). They answer with fixed text.
"""
import asyncio
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx
import websockets

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OFFICE, KIT = ROOT / "deploy" / "office", ROOT / "test-server" / "licensing"
ISSUER, GATE = "https://localhost:8443", "http://localhost:8080"
results: list[tuple[str, bool]] = []


def step(title):
    print(f"\n== {title}")


def check(label, ok):
    results.append((label, bool(ok)))
    print(f"   [{'PASS' if ok else 'FAIL'}] {label}")


def show(text):
    print("   | " + text.strip().replace("\n", "\n   | "))


def run(*args, cwd=ROOT, must=True) -> subprocess.CompletedProcess:
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if must and r.returncode:
        raise SystemExit(f"{' '.join(map(str, args))} failed:\n{r.stdout}{r.stderr}")
    return r


def innefu(*args) -> subprocess.CompletedProcess:
    r = run("./innefu.sh", *args, cwd=KIT, must=False)
    r.text = r.stdout + r.stderr
    return r


def argus(own_ports: bool):
    files = ["-f", "compose.yml"] + (["-f", "ports.yml"] if own_ports else [])
    run("docker", "compose", *files, "up", "-d", "--wait", cwd=ROOT / "standin" / "argus")


def started_at(name) -> str:
    return run("docker", "inspect", "-f", "{{.State.StartedAt}} {{.State.Running}}", name).stdout.strip()


def running(name) -> bool:
    return started_at(name).endswith("true")


def wait_for(fn, want, seconds=75):
    end = time.time() + seconds
    while time.time() < end:
        if fn() == want:
            return True
        time.sleep(2)
    return False


def get(url, **kw) -> httpx.Response:
    for _ in range(10):
        try:
            return httpx.get(url, timeout=10, trust_env=False, **kw)
        except httpx.TransportError:
            time.sleep(1)
    raise SystemExit(f"{url} does not answer")


async def live(url) -> dict:
    async with websockets.connect(url, proxy=None) as ws:
        await ws.send("hello")
        return json.loads(await ws.recv())


def image_ids() -> str:
    return run("docker", "image", "inspect", "-f", "{{.Id}}", "innefu/licence-manager:3.1", "innefu/licence-enforcer:3.1").stdout


def reset():
    print("== putting the test server back to: Argus installed, no licensing")
    if (KIT / "compose.site.yml").exists():
        run("docker", "compose", "-f", "compose.yml", "-f", "compose.site.yml", "down", "-v", cwd=KIT)
    run("docker", "compose", "down", cwd=ROOT / "standin" / "sample")
    shutil.rmtree(KIT)
    subprocess.run(["bash", "scripts/make_kit.sh", "argus"], cwd=ROOT, check=True, capture_output=True,
                   env={**__import__("os").environ, "OUT": "test-server/licensing", "IMAGES": "no", "PYTHON": sys.executable})
    run("docker", "start", "innefu-etl", must=False)
    argus(own_ports=True)


def main() -> int:
    if not KIT.exists():
        print("run scripts/setup_client.sh first")
        return 2
    reset()
    pw = dict(line.split()[:2] for line in (OFFICE / "secrets" / "initial-passwords.txt").read_text().splitlines() if line.strip())
    api = httpx.Client(base_url=ISSUER, verify=str(OFFICE / "secrets" / "tls_cert.pem"), timeout=30, trust_env=False)

    def login(user):
        r = api.post("/api/auth/login", json={"username": user, "password": pw[user]})
        r.raise_for_status()
        return {"Authorization": "Bearer " + r.json()["access_token"]}

    rep, boss = login("rep1"), login("approver1")

    def licence(server_id, items, target, kind="new"):
        r = api.post("/api/requests", headers=rep, json={"server_id": server_id, "kind": kind, "items": items, "valid_days": 30})
        if r.status_code != 201:
            raise SystemExit(f"request refused: {r.text}")
        rid = r.json()["id"]
        own = api.post(f"/api/requests/{rid}/approve", json={}, headers=rep).status_code
        r = api.post(f"/api/requests/{rid}/approve", json={"note": "payment received"}, headers=boss)
        r.raise_for_status()
        target.write_text(api.get(f"/api/licences/{r.json()['id']}/download", headers=rep).text)
        return own

    step("1. before: the client uses Argus, nothing is licensed")
    check("the app reaches Argus on its usual port 8101", get("http://localhost:8101/api/cases").json()["service"] == "django-v1")
    before = [started_at(n) for n in ("nginx-v1", "nginx-v2", "nginx-nlp", "innefu-etl")]
    images = image_ids()

    step("2. on the client server: ./innefu.sh prepare")
    out = innefu("prepare")
    show(out.text)
    check("found every Argus container without editing anything", out.returncode == 0 and "found, on network" in out.text)
    request = (KIT / "server-request.txt").read_text().strip()
    check("printed this server's request line", request.startswith("INNEFU-SRV1."))
    check("Argus was not touched", before == [started_at(n) for n in ("nginx-v1", "nginx-v2", "nginx-nlp", "innefu-etl")]
          and get("http://localhost:8101/api/cases").status_code == 200)

    step("3. at the office: the server is registered, a licence is requested by one person and approved by another")
    stamp = time.strftime("%H%M%S")
    customer = api.post("/api/customers", json={"name": f"Demo Police HQ {stamp}"}, headers=rep).json()

    def add_server(name, server_request):
        return api.post(f"/api/customers/{customer['id']}/servers", headers=rep, json={"name": name, "server_request": server_request})

    r = add_server("Main server", request)
    if r.status_code == 409 and "machine is already registered" in r.text:     # an earlier demo run on this machine
        for old in api.get("/api/servers", headers=rep).json():
            if old["active"] and old["name"] == "Main server":
                api.post(f"/api/servers/{old['id']}/retire", headers=rep)
        r = add_server("Main server", request)
    check("server registered; the check code matches the one on the server's screen",
          r.status_code == 201 and r.json()["machine"]["check_code"] in out.text)
    server = r.json()
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    from licensing_common.crypto import b64e, x25519_public_raw
    from licensing_common.formats import ServerIdentity, hash_component, make_server_request, read_server_request

    def other_request(anchor, components):
        return make_server_request(ServerIdentity(public_key=b64e(x25519_public_raw(X25519PrivateKey.generate())),
                                                  anchor=anchor, components=components))
    mine = read_server_request(request)
    check("the same machine cannot be registered a second time",
          add_server("Twin", other_request(mine.anchor, mine.components)).status_code == 409)
    other = add_server("Another server", other_request("product_uuid", {
        n: hash_component(n, f"another machine {stamp}") for n in ("product_uuid", "machine_id", "mac")})).json()
    first, wrong, second = (ROOT / "test-server" / n for n in ("licence.lic", "other-server.lic", "licence-2.lic"))
    check("the person who asks cannot approve", licence(server["id"], {"argus": ["analytics", "etl"]}, first) == 403)
    licence(other["id"], {"argus": ["analytics", "etl"]}, wrong)

    step("4. back on the client server: ./innefu.sh start licence.lic")
    out = innefu("start", str(wrong))
    check("a licence made for another server is refused", out.returncode != 0 and "different server" in out.text)
    out = innefu("start", str(first))
    show(out.text)
    check("licence installed and middleware running", out.returncode == 0 and 'Licence: active' in out.text)
    r = get(f"{GATE}/v1/api/cases?page=1")
    check("Argus v1 answers through the middleware", r.status_code == 200 and r.json()["service"] == "django-v1"
          and r.json()["query"] == "page=1" and r.headers["x-innefu-licence"] == "active")
    check("Argus v2 answers through it, with its own login untouched",
          get(f"{GATE}/v2/x").status_code == 401 and get(f"{GATE}/v2/x", headers={"Authorization": "Bearer demo"}).status_code == 200)
    r = get(f"{GATE}/nlp/analyse")
    check("NLP was not bought: 'renew'", r.status_code == 402 and r.json()["feature"] == "nlp")
    check("live updates (WebSocket) work through it", asyncio.run(live("ws://localhost:8080/v1/live"))["echo"] == "hello")
    check("an address that belongs to no product is refused", get(f"{GATE}/admin/").status_code == 404)
    check("ETL keeps running", running("innefu-etl"))

    step("5. handing the ports over: the app needs no change, and the way around the licence closes")
    check("until then port 8101 still leads straight to Argus", "x-innefu-licence" not in get("http://localhost:8101/api/cases").headers)
    argus(own_ports=False)                                    # the one line removed from Argus' own compose file
    out = innefu("start")
    check("middleware took over 8101-8103", out.returncode == 0 and out.text.count("taken over") == 3)
    r = get("http://localhost:8101/api/cases")
    check("same address as before, now licensed", r.status_code == 200 and r.json()["path"] == "/api/cases"
          and r.headers.get("x-innefu-licence") == "active" and r.json()["host"] == "localhost:8101")
    check("NLP on its own port is refused too", get("http://localhost:8103/analyse").status_code == 402)

    step("6. a second product: one signed file and a licence that names it, no new build")
    run(sys.executable, "scripts/sign_product.py", "products/sample.toml", "--out", "test-server")
    run("docker", "compose", "up", "-d", "--wait", cwd=ROOT / "standin" / "sample")
    out = innefu("add-product", str(ROOT / "test-server" / "sample.product"))
    show(out.text)
    check("product added", out.returncode == 0 and "sample revision 1" in out.text)
    check("it answers 'renew' until it is licensed", get("http://localhost:8201/reports").status_code == 402)
    check("Argus carries on meanwhile", get("http://localhost:8101/api/cases").status_code == 200)
    licence(server["id"], {"argus": ["analytics", "etl"], "sample": ["reports"]}, second, kind="renewal")
    out = innefu("licence", str(second))
    check("new licence installed", out.returncode == 0)
    check("the second product answers", get("http://localhost:8201/reports").json()["service"] == "sample")
    check("the middleware images are the very same ones", image_ids() == images)

    step("7. without a licence")
    volumes = run("docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project=innefu-licensing").stdout.split()
    innefu("stop")
    run("docker", "volume", "rm", *volumes)
    check("the installer refuses to switch products off by accident", innefu("start").returncode != 0 and running("innefu-etl"))
    innefu("start", "--without-licence")
    r = get("http://localhost:8101/api/cases")
    check("Argus answers 'renew'", r.status_code == 402)
    show(json.dumps(r.json()))
    check("ETL is stopped", wait_for(lambda: running("innefu-etl"), False))
    run("docker", "start", "innefu-etl")
    check("started by hand, it is stopped again", wait_for(lambda: running("innefu-etl"), False))

    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    if not failed:
        print("The test server is now in the 'no licence' state. Run this again to start over.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
