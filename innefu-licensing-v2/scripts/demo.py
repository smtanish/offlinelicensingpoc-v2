"""End-to-end walk-through against the running office and client stacks (Docker Compose).

  python scripts/demo.py            (after setup_office.sh, release.sh, setup_client.sh)
  python scripts/demo.py --fresh    wipe the client stack's licence data first (a brand-new client server)

What it does, printing each step:
  1. on the client server, the rep creates the customer key: only its PUBLIC half is shown
  2. rep1 registers the customer at the issuer with that public key and gets a signed customer card,
     which is "carried" to the client (copied to deploy/client/incoming) and installed
  3. with no licence: the APIs answer 402 "renew" and the enforcer stops the ETL container
  4. rep1 requests a licence (argus: analytics + etl), rep1 cannot approve it, approver1 approves
  5. the licence is carried over and installed: APIs answer 200, ETL runs again, NLP (not bought) gets 402
  6. shows the known gap: nginx on 8101 answers directly, without the licence manager
"""
import json
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
OFFICE, CLIENT = ROOT / "deploy" / "office", ROOT / "deploy" / "client"
ISSUER = "https://localhost:8443"
GATE = "http://localhost:8080"
results: list[tuple[str, bool]] = []


def step(title):
    print(f"\n== {title}")


def check(label, ok):
    results.append((label, bool(ok)))
    print(f"   [{'PASS' if ok else 'FAIL'}] {label}")


def passwords() -> dict:
    out = {}
    for line in (OFFICE / "secrets" / "initial-passwords.txt").read_text().splitlines():
        if line.strip():
            name, pw = line.split()[:2]
            out[name] = pw
    return out


def client_cli(*args) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", "exec", "-T", "licence-manager", "licence-manager", *args],
                          cwd=CLIENT, capture_output=True, text=True)


def etl_running() -> bool:
    out = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "innefu-etl"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def wait_for(fn, want, seconds=75):
    end = time.time() + seconds
    while time.time() < end:
        if fn() == want:
            return True
        time.sleep(3)
    return False


def fresh_client() -> None:
    print("== resetting the client stack (all licence data removed)")
    subprocess.run(["docker", "compose", "down", "-v"], cwd=CLIENT, check=True, capture_output=True)
    subprocess.run(["docker", "compose", "up", "-d", "--wait"], cwd=CLIENT, check=True, capture_output=True)


def main() -> int:
    if "--fresh" in sys.argv:
        fresh_client()
    status = client_cli("status")
    if '"not_installed"' not in status.stdout:
        print("This client server is already set up for a customer. Run again with --fresh to start over.")
        return 2
    pw = passwords()
    api = httpx.Client(base_url=ISSUER, verify=str(OFFICE / "secrets" / "tls_cert.pem"), timeout=30)

    def login(user):
        r = api.post("/api/auth/login", json={"username": user, "password": pw[user]})
        r.raise_for_status()
        return {"Authorization": "Bearer " + r.json()["access_token"]}

    rep, boss = login("rep1"), login("approver1")

    step("1. on the client server: create the customer key (the secret half never leaves the server)")
    out = client_cli("create-key")
    public = next(l.strip() for l in out.stdout.splitlines() if l.startswith("    "))
    check("customer key created; public half shown", out.returncode == 0 and len(public) == 43)
    print(f"   public key for the portal: {public}")

    step("2. rep1 registers the customer at the issuer and installs the signed card")
    name = f"Demo Police HQ {time.strftime('%H%M%S')}"
    r = api.post("/api/customers", json={"name": name, "public_key": public}, headers=rep)
    check("customer registered; issuer returned only a signed card", r.status_code == 201 and set(r.json()) == {"customer", "card"})
    cust = r.json()
    (CLIENT / "incoming").mkdir(exist_ok=True)
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    sys.path.insert(0, str(ROOT))
    from licensing_common.crypto import b64e, x25519_public_raw
    decoy = api.post("/api/customers", headers=rep, json={"name": f"Decoy Org {time.strftime('%H%M%S')}",
                     "public_key": b64e(x25519_public_raw(X25519PrivateKey.generate()))}).json()
    (CLIENT / "incoming" / "decoy.card").write_text(decoy["card"] + "\n")
    check("a card for another key is refused", client_cli("install-card", "/incoming/decoy.card").returncode != 0)
    (CLIENT / "incoming" / "customer.card").write_text(cust["card"] + "\n")
    out = client_cli("install-card", "/incoming/customer.card")
    print("   " + (out.stdout or out.stderr).strip())
    check("customer card installed", out.returncode == 0)

    step("3. no licence yet")
    r = httpx.get(f"{GATE}/v1/api/cases")
    check("Django v1 through the gate answers 402 renew", r.status_code == 402)
    print("   " + json.dumps(r.json()))
    check("ETL container stopped by the enforcer", wait_for(etl_running, False))

    step("4. licence request and approval")
    r = api.post("/api/requests", headers=rep, json={"customer_id": cust["customer"]["id"], "kind": "new",
                                                     "items": {"argus": ["analytics", "etl"]}, "valid_days": 30,
                                                     "note": "PO 1234"})
    check("rep1 raised a request", r.status_code == 201)
    rid = r.json()["id"]
    check("rep1 cannot approve it", api.post(f"/api/requests/{rid}/approve", json={}, headers=rep).status_code == 403)
    r = api.post(f"/api/requests/{rid}/approve", json={"note": "payment received"}, headers=boss)
    check("approver1 approved it: licence signed", r.status_code == 200)
    lic = api.get(f"/api/licences/{r.json()['id']}/download", headers=rep).text
    (CLIENT / "incoming" / "licence.lic").write_text(lic)

    step("5. the rep installs the licence on the client server")
    out = client_cli("install", "/incoming/licence.lic")
    print("   " + (out.stdout or out.stderr).strip())
    check("licence installed", out.returncode == 0)
    r = httpx.get(f"{GATE}/v1/api/cases?page=1")
    check("Django v1 through the gate answers 200", r.status_code == 200 and r.json()["service"] == "django-v1")
    print(f"   X-Innefu-Licence: {r.headers.get('x-innefu-licence')}")
    r = httpx.get(f"{GATE}/v2/api/cases", headers={"Authorization": "Bearer demo"})
    check("Django v2 through the gate answers 200", r.status_code == 200)
    r = httpx.get(f"{GATE}/nlp/analyse")
    check("NLP (feature not bought) answers 402", r.status_code == 402)
    check("ETL container running again", wait_for(etl_running, True))
    check("unknown path refused (404)", httpx.get(f"{GATE}/admin/").status_code == 404)

    step("6. known gap (gate-only design): nginx answers directly")
    r = httpx.get("http://localhost:8101/api/cases")
    print(f"   GET http://localhost:8101/api/cases -> {r.status_code} (no licence check on this path)")

    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
