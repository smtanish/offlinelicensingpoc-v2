# Security testing guide

For the team testing this system. It covers how to run it, what it claims to protect, what is in scope,
and how to observe what happens. Setup steps are in [SETUP.md](SETUP.md), Part B.

## 1. What you are testing

Two halves, run on one VM here for convenience:

| Half | Containers | Reachable at |
| --- | --- | --- |
| Office (Innefu) | `issuer`, `issuer-db` (PostgreSQL) | `https://localhost:8443` (API, Swagger UI at `/docs`) |
| Middleware | `licence-manager`, `enforcer` | `http://localhost:8080`, and `8101`–`8103` once handed over |
| Stand-in products | `standin-argus` (nginx, two APIs, NLP, ETL) and `standin-sample` | `8101`–`8103` until handed over |

The product containers are stand-ins that echo requests. The licensing code is what is under test. The client's folder
is `test-server/licensing`, exactly as it would arrive on a pen drive. `python3 scripts/demo.py` ends in the "no licence"
state; to get a licensed server to work on, follow SETUP.md B7.

Test accounts are in `deploy/office/secrets/initial-passwords.txt`:
`admin1` (admin), `rep1`, `rep2` (rep), `approver1`, `approver2` (approver).

## 2. What the system claims

Each claim below is something the design says should hold. Findings that break one are the most useful.

**Issuer (office)**
1. A licence is signed only after a second, different person with the approver role approves the request.
   The same holds for moving a server's registration to another machine or key: a rep raises the change, a
   different approver approves it, and nothing changes before that. The licence re-issued for it keeps the old
   end date.
2. Roles are enforced on the server: reps request, approvers approve or reject, admins manage users and products.
3. Requests can only name products and features in the catalogue, within the validity limit (366 days) and
   grace limit (30 days). A request from a user who has since been disabled cannot be approved. Malformed input
   (wrong types, control or invisible characters, bodies over 64 KB) is refused, and errors reveal no internals.
4. Login: generic errors; 5 failures from one address lock that user at that address only (so a stranger
   cannot lock a real rep out); 50 failures from all addresses in an hour lock the user everywhere; 20
   attempts a minute per address; 15-minute tokens. Limits are counted in the database, so they hold across
   restarts, and attempts sent at the same moment cannot outrun them. Disabling a user, changing a password or
   logging out ends their existing tokens; an admin password reset lifts a lock. Changing your own password
   needs the current one.
5. A licence key can be downloaded only by its requester, its approver or an admin.
6. The licence signing key is encrypted at rest and is never returned by any endpoint.
7. The issuer never holds a server's private key or raw machine identifiers. It receives only the public key
   and salted hashes. One machine can be registered only once, across all customers.
8. The audit log is HMAC-chained with a key outside the database. Edits and deleted rows are detected
   (`issuer-cli verify-audit`), PostgreSQL refuses UPDATE and DELETE on it, and the running issuer connects as a
   restricted account with no schema rights and no DELETE. An anchor file outside the database (written every
   24 hours) also catches the newest entries being cut off.

**Licence manager (client)**
9. Without a valid licence covering a route's product and feature, the route answers 402 "renew". This holds on
   the main port, on ports taken over from a product, and for WebSockets; an open WebSocket is closed within about
   30 seconds of the licence ending. Unknown paths answer 404. The open status endpoint shows only the state and days left.
10. Licences are verified offline against public keys pinned into the build. Forged or edited licences are refused.
11. A licence works on one server only. It names the server's key and its hashed identifiers: the anchor (the
    hardware UUID, or the machine ID where there is none) must match, and at most one other may have changed.
    The server's key is stored encrypted for that machine, so copied files do not open elsewhere.
12. An older licence cannot replace a newer one (sequence numbers).
13. Moving the clock back is detected, within a 10-minute tolerance.
14. Editing, swapping or deleting the local licence, state or audit files is detected, and the gate then refuses.
15. In the release image, any changed, missing or extra file in the code, standard library or packages makes
    every route refuse (code integrity, checked at start and every 10 minutes). Images install only
    hash-pinned dependency versions.
16. The ETL container runs only while the licence covers `argus/etl`. A container started by hand is stopped
    again within about 15 seconds. If the licence manager goes silent for 3 minutes, the enforcer stops ETL.
17. Which path or container needs which licensed feature comes only from product files signed by Innefu. An edited
    or foreign file stops the middleware from starting, and a file older than one already used is refused. The
    server's own `config/site.toml` can say where things are, but cannot add a path or change what it needs.
18. The enforcer accepts only HMAC-signed, fresh, non-replayed instructions, and only acts on containers in
    its own config.

## 3. Scope

**In scope:** all of the above, from three positions:
- a network user who can reach ports 8080, 8101–8103, 8201 and 8443
- an insider with a rep or approver account at the issuer
- a user with root on the client server (treat everything outside `test-server/licensing` as Innefu-only: on a real
  site they are not there)

**Known design limits.** Report them only if you find something beyond what is described here:
- **Going around the gate.** Until the product's ports are handed over (SETUP.md, Part C), calling them skips the
  licence check. After that, someone on the server itself can still reach the product's containers on the Docker
  network, and root can point `site.toml` at another address. The middleware guards the door only.
- **Features without a path.** `argus/ocr` and `argus/export` can be sold but nothing enforces them yet.
- **Root on the client server.** Root controls the files, clock, containers and memory. The software layers
  detect and slow tampering; they do not make it impossible. That includes the machine fingerprint: someone with
  root who can give a second machine the same identifiers has copied the server. A hardware dongle is the
  planned next layer.
- **Test setup.** Office and client share one VM, the issuer uses a self-signed certificate and Swagger UI is
  on. These are test conveniences, not the production layout.

**Out of scope:** the real Argus (the test server uses a stand-in), and denial of service
by flooding.

## 4. Observing what happens

```bash
cd test-server/licensing
./innefu.sh status                                              # state + detailed reason code
docker compose exec licence-manager licence-manager fingerprint # which identifiers are read here (hashes only)
docker compose exec licence-manager licence-manager audit       # local audit log (chain verified)
docker compose exec licence-manager licence-manager verify-code
docker compose logs -f enforcer                                 # stops / starts and refused instructions
docker inspect -f '{{.State.Running}}' innefu-etl
curl -s localhost:8080/__licence/status

cd ../../deploy/office
docker compose exec issuer issuer-cli verify-audit
# admin token, then:  GET /api/audit  and  GET /api/audit/verify
```

Reason codes in `status`: `not_installed`, `no_licence`, `licence_invalid`, `licence_file_changed`,
`state_missing`, `state_tampered`, `state_mismatch`, `audit_tampered`, `audit_mismatch`, `different_machine`,
`machine_id_unavailable`, `server_key_damaged`, `product_file_old`, `clock_back`, `expired`, `code_integrity`.

To start from a clean client server: `python3 scripts/demo.py`, or SETUP.md B8.
To run the automated tests: `pytest` (251 tests).

## 5. Reporting

For each finding, please give: the claim it breaks (number from section 2), the position you tested from,
the steps, what you expected, what happened, and the severity in your judgement. Send findings to
Tanish Goindi (tanish.goindi@innefu.com) and Subrat Singh (subrat.singh@innefu.com).
