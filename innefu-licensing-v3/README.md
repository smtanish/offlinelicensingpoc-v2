# Innefu offline licensing — version 3.1 (software approach)

Offline licensing for Innefu products, in two halves:

- **Issuer** (office side, at Innefu). A rep registers a client server and asks for a licence; a second person
  approves it before the key is signed. It keeps a tamper-evident audit log. The portal team's login page calls
  its API.
- **Middleware** (client side, on the client's server). Two small containers that stand in front of the products.
  The **licence manager** checks the licence, fully offline, on every call and answers "renew" when it does not
  cover what was called. The **enforcer** stops containers, such as ETL, that must not run without a licence.

**The middleware is the same for every product and every client.** What it needs to know about a product is one
small signed file. A new product means a new file and a new licence, not a new build, and no product code changes.
See **[docs/PRODUCTS.md](docs/PRODUCTS.md)**, which also says what is still a stand-in and what this cannot do.

**One licence works on one server.** The licence names the server's own key and its machine fingerprint
(hardware UUID, machine ID, network card, disk). Copied to another machine, neither the licence nor the local
files work. One replaced network card or disk is tolerated. This is the software stand-in for the planned
hardware dongle, which will also be one per server.

Licences travel by hand: the rep downloads one from the issuer and copies it to the client server on a pen drive. The client server never contacts Innefu. Nothing secret travels: the pen drive carries
only the software, the server request (once, to the portal), and signed licences and product files.

```
 OFFICE (Innefu)                                  CLIENT SERVER (offline)
 rep ------+                                      the product's app
           +-> issuer -> licence -> pen drive ->     |  same address as before
 approver -+     |                                   v
             PostgreSQL                        licence manager ----> the product's own containers
                                                     |               (Argus, and any other)
 product file (one per product, signed) ----->    enforcer --------> stops / starts ETL
```

## Folder layout

| Path | What it is |
| --- | --- |
| `products/` | One text file per product. **The values in `argus.toml` are assumptions so far** |
| `manager/`, `enforcer/` | The middleware |
| `deploy/client/` | What goes to a client: compose file, installer `innefu.sh`, readme. Names no product |
| `issuer/`, `deploy/office/` | The issuer and its Docker Compose stack |
| `licensing_common/` | Crypto helpers and file formats shared by both halves |
| `standin/` | **Stand-ins**: a pretend Argus and a pretend second product, for the test server only |
| `scripts/` | Office setup, release build, product signing, client kit, test server, demo |
| `tests/` | Automated tests (251), no Docker needed |
| `docs/` | `SETUP.md` (start here), `PRODUCTS.md`, `TESTING.md` (for the security test team) |

## Algorithms

Ed25519 (licence, product-file and code-manifest signatures) · X25519 (each server's key) · AES-256-GCM (that key at rest,
locked to the machine) · HKDF-SHA256 · scrypt (passwords, keystore) · HMAC-SHA256 (state files, audit logs, enforcer
messages) · JWT HS256 (issuer access tokens, 15 minutes).

## Status

Proof of concept for internal security testing. It has run only in front of the stand-in products, not the real
Argus. The portal login screen is built by another team; this project provides the issuer API behind it.
