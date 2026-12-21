# Innefu offline licensing — version 2

An offline licensing system in two halves:

- **Issuer** (office side, at Innefu). A service where a rep raises a licence request and a second person
  (an approver) approves it before the key is signed; changing a customer's key needs the same approval.
  It registers customers by the PUBLIC half of a key their server generated (it never holds a customer's
  secret key), and keeps a tamper-evident audit log. The portal team's login page calls its API.
- **Licence manager** (client side, on the client's server). A reverse proxy in front of the product APIs.
  It checks the licence fully offline on every call, answers "renew service" when the licence does not
  cover a route, and has the ETL container stopped through a small separate **enforcer**.

Licence keys travel by hand: the rep downloads the key from the issuer and copies it to the client server
on a pendrive or CD. The client server never contacts Innefu. Nothing secret travels: the pendrive carries
only the signed customer card and the signed licence.

```
 OFFICE (Innefu)                                   CLIENT SERVER (offline)
 rep ──┐                                           client app
       ├─► issuer ─► signed key ─► pendrive ─►       │
 approver┘   │                                       ▼
          PostgreSQL                          licence manager :8080 ──► nginx ──► Django v1 / v2 / NLP
                                                     │
                                                  enforcer ──► stops / starts the ETL container
```

## Folder layout

| Path | What it is |
| --- | --- |
| `issuer/` | Office signing service (FastAPI, SQLAlchemy, PostgreSQL) |
| `manager/` | Client licence manager: licence checks, reverse proxy, CLI |
| `enforcer/` | Stops and starts containers on the manager's signed instruction (standard library only) |
| `licensing_common/` | Crypto helpers and the licence, card and bundle formats shared by both halves |
| `stubs/` | Stand-ins for the Django, NLP and ETL containers in the test stack |
| `deploy/office/` | Office Docker Compose stack and issuer Dockerfile |
| `deploy/client/` | Client Docker Compose stack, policy, site and enforcer configuration, nginx configs |
| `scripts/` | Setup, release build (Cython + signed code manifest), demo, dependency lock refresh |
| `requirements-*.lock` | Exact, hash-pinned dependencies the images install (`--require-hashes`) |
| `tests/` | Automated tests (111), no Docker needed |
| `docs/` | `SETUP.md` (start here), `TESTING.md` (for the security test team) |

## Start here

- Set it up from scratch: **[docs/SETUP.md](docs/SETUP.md)**
- Run and test it as a security tester: **[docs/TESTING.md](docs/TESTING.md)**

## Algorithms

Ed25519 (licence, customer card and code-manifest signatures) · X25519 (customer keys) · AES-256-GCM ·
HKDF-SHA256 · scrypt (passwords, keystore, on-site key exports) · HMAC-SHA256 (state files, audit logs, enforcer
messages) · JWT HS256 (issuer access tokens, 15 minutes).

## Status

Proof of concept for internal security testing. The Django, NLP and ETL containers in the test stack are
stand-ins, not the real products. The portal login screen is built by another team; this project provides
the issuer API behind it.
