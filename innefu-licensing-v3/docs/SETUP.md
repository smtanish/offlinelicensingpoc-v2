# Setup from scratch

There are two places to run this, plus notes for a real client install:

- **Part A — your Windows laptop (Cursor).** Run the automated tests. No Docker needed.
- **Part B — a Linux VM with Docker.** Run the full system: issuer, release build, a test client server with a
  pretend Argus, demo. This is what the security team uses.
- **Part C — a real client server.** Preparing the pen drive, and the visit.

Version 3 lives in its **own folder**, next to version 2, which stays as it is. A version 2 database or client
server cannot be carried over: licences are tied to a server now, so every server is registered afresh.

---

## Part A — Windows laptop

### A1. Put the project in a new folder

Unzip `innefu-licensing-v3.zip` to, for example:

```
C:\Users\tanish.goindi\Downloads\innefu-licensing-v3
```

Open that folder in Cursor (File → Open Folder), then open a terminal (Terminal → New Terminal).

### A2. Create a virtual environment and install the requirements

Script activation is blocked on the office laptop, so call the venv's Python directly:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

### A3. Run the tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Expected: 251 tests, none failing, in about three minutes (on Windows up to two are skipped). They cover the issuer
(logins, roles, two-person approval, limits, bad input, sessions, audit log), the licence manager (machine
fingerprint, sequence, clock, expiry, tampered files), product files, the proxy (paths, ports taken over, HTTPS,
WebSockets) and the enforcer.

### A4. Put it on GitHub

The repository is **https://github.com/smtanish/offlinelicensingpoc-v2** (private). The project sits in its
`innefu-licensing-v3/` folder, beside `innefu-licensing-v2/`. It is uploaded through the browser, because the
git CLI cannot be installed on the office laptop:

1. Open the repository's top level, not a folder inside it.
2. Choose **Add file → Upload files** and drag in the freshly unzipped `innefu-licensing-v3` folder. Leave out
   `.venv`, `.pytest_cache` and every `__pycache__` folder.
3. Check that `innefu-licensing-v3/.gitignore` arrived. If not, open the folder, choose **Add file → Create new
   file**, name it `.gitignore` and paste its contents.
4. Before sharing, check that none of these appear in the repository: `secrets`, `keys`, `release_keys`,
   `.pem`, `.key`, `.lic`, `.product`, `test-server`, `dist`, `.venv`.

To give the security team access: **Settings → Collaborators → Add people**, with read access.

Changing a file later: see the end of this page.

---

## Part B — Linux VM with Docker (full system)

Tested on Ubuntu 24.04 with Docker Engine 29 and Compose v2. Allow about 4 GB of RAM and 10 GB of disk.
The VM needs internet access during setup (Docker Hub for base images, PyPI for packages).

### B1. Install Docker and Python

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 docker-buildx python3-venv git
sudo usermod -aG docker $USER      # then log out and back in
docker compose version             # should print v2.x
```

### B2. Get the code and the Python tools

```bash
git clone https://github.com/smtanish/offlinelicensingpoc-v2.git
cd offlinelicensingpoc-v2/innefu-licensing-v3
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

The repository is private, so `git clone` asks for a GitHub username and a personal access token (not the
account password). The token is created at GitHub → Settings → Developer settings → Personal access tokens.

Keep the venv activated for the steps below: the scripts use `python3` and need its packages. The scripts are
started with `bash scripts/...`, because a browser upload does not keep the files' "executable" flag.

### B3. Office side: the issuer

```bash
bash scripts/setup_office.sh
```

This creates the office secrets in `deploy/office/secrets/` and builds and starts the issuer with PostgreSQL.
A one-off `issuer-init` step creates the tables, the audit-log trigger and a restricted database account
(`issuer_app`). The running issuer uses only that account, which cannot change the tables or delete anything.
It creates the licence signing key, the test users (`admin1`, `rep1`, `rep2`, `approver1`, `approver2`) and
reads the products and what can be sold from `products/*.toml`. It also exports the public key to
`keys/licence_keys.json`.

- Passwords for the test users: `deploy/office/secrets/initial-passwords.txt`
- Issuer API and Swagger UI: `https://localhost:8443/docs` (self-signed certificate)

### B4. Release build: the middleware images

```bash
bash scripts/release.sh
```

This creates Innefu's code-signing key in `release_keys/` on first run. It then builds the licence manager
(compiled with Cython, with a signed manifest covering its code, the Python standard library and its packages) and
the enforcer. Allow a few minutes. It ends with `code integrity OK`.

The images hold no product details. This step is needed when the middleware itself changes, not for a new product.

### B5. A test client server

```bash
bash scripts/setup_client.sh
```

This plays a client that already has Argus: it starts the **stand-in** Argus (`standin/argus`) on ports 8101–8103,
and puts the **real** licensing kit in `test-server/licensing`, as it would arrive on a pen drive. Nothing is
licensed yet and Argus still answers directly.

### B6. Run the end-to-end demo

```bash
python3 scripts/demo.py
```

It goes through a whole client visit: prepare, register, approve, install, hand over the ports, add a second
product without a new build, and what happens without a licence. Expected last lines: `29/29 checks passed` and a note
about the state it leaves behind. It can be run again: it first puts the test server back to the beginning. On a
physical server or VM, the `Identifiers used` line should include `product_uuid`.

### B7. Doing the steps by hand

On the "client" side, everything goes through one script:

```bash
cd test-server/licensing
./innefu.sh prepare                 # finds the products, writes server-request.txt, touches nothing that runs
./innefu.sh start licence.lic       # installs the licence and switches the middleware on
./innefu.sh status                  # detailed reason when blocked
./innefu.sh licence FILE            # renewal
./innefu.sh add-product FILE        # another product
./innefu.sh logs                    # recent messages
./innefu.sh stop
```

Between the first two, at the issuer (Swagger UI, or `scripts/demo.py` as an example): a rep adds the customer
(`POST /api/customers`) and the server with the request line (`POST /api/customers/<id>/servers`), compares the check
code with the one on the server's screen, and raises a request (`POST /api/requests`). An approver approves it, and
the rep downloads the licence.

Commands for support and testing, in the same folder:

```bash
docker compose exec licence-manager licence-manager audit         # local audit log
docker compose exec licence-manager licence-manager verify-code
docker compose exec licence-manager licence-manager fingerprint   # which machine identifiers can be read
cd ../../deploy/office
docker compose exec issuer issuer-cli verify-audit                 # office audit chain, checked against its anchors
```

**When a server is replaced, rebuilt or moved** (or more than one identifier changed, or its key may have leaked):

1. On the server, `./innefu.sh replace`. The current licence, if it still works there, keeps working.
2. A rep raises the change with the new request line (`POST /api/servers/<id>/replace`).
3. A different approver sees which identifiers changed and approves (`POST /api/server-changes/<id>/approve`).
4. The running licence is re-issued for the new machine with the same end date: `./innefu.sh licence FILE`.

A renewal needs none of this: the server is already registered.

### B8. Stop, reset, remove

```bash
(cd test-server/licensing && ./innefu.sh stop)                    # licence data kept
(cd test-server/licensing && docker compose down -v)              # and wiped
(cd standin/argus && docker compose down); (cd standin/sample && docker compose down)
(cd deploy/office && docker compose down -v)                      # wipes the issuer database and signing key
```

Wiping the office creates a new signing key on the next setup. The client images must then be rebuilt with
`bash scripts/release.sh`, because they pin the old public key.

### B9. Refreshing the dependency locks

The images install exact, hash-checked versions from `requirements-*.lock`. To move to newer versions, edit
the ranges in `requirements-*.txt`, then run `bash scripts/lock_requirements.sh` and review the diff.

---

## Part C — A real client server

`deploy/client/` is what goes to a client, and none of it is a stand-in. What is still assumed is the product file:
read [PRODUCTS.md](PRODUCTS.md) first, get the answers from the Argus team, and correct `products/argus.toml`.

### At Innefu, before the visit

```bash
python3 scripts/sign_product.py --check products/argus.toml       # finds mistakes in the file
bash scripts/make_kit.sh argus                                    # -> dist/innefu-licensing-kit-3.1.tar.gz
```

Copy that one file to a pen drive (about 100 MB). It holds the images, the installer and the signed product file. It holds no
secret, no licence and no product software.

### On the client's server

It needs Docker with Docker Compose v2, and root. No Python, no internet.

1. Unpack the kit, for example to `/opt/innefu-licensing`, and run `sudo ./innefu.sh prepare`. It checks that every
   container the product file names exists, and says which ones to correct in `config/site.toml` if a name differs.
   Argus is not touched.
2. Send `server-request.txt` to the portal. This is the only thing that travels from the client, and only once.
3. When the licence arrives: `sudo ./innefu.sh start licence.lic`.
4. Hand over the ports, so that the app needs no change and nobody can go around the licence by calling the old
   ports. `start` prints which compose file to edit: remove the `ports:` lines there, run `docker compose up -d`
   in that folder, then `sudo ./innefu.sh start` again. Argus is unreachable for the moment in between.
5. Check with the app itself, and check that ETL is running.

**To undo:** put the `ports:` lines back, `./innefu.sh stop`, then `docker compose up -d` in the product's folder.
If ETL was stopped, start it with `docker start`.

### Points to check

- **HTTPS.** If the app uses `https://`, put the certificate and key in `config/tls/` as `cert.pem` and `key.pem`,
  then `./innefu.sh start`. HTTPS then applies to all ports of the middleware.
- **ETL restart policy.** With `restart: always`, Docker starts ETL again whenever Docker itself restarts. The
  enforcer stops it again within about 15 seconds while the licence is invalid.
- **Virtual machines.** A cloned VM normally gets a new hardware UUID and is refused. Moving a VM between hosts
  normally keeps its UUID and works. If a move changes it, use the replacement steps in B7.
- **Not tested yet:** the real Argus, a physical server, SELinux hosts (RHEL, CentOS), and Podman.

## Updating files in the GitHub repository (browser, no git)

To replace a file you have already uploaded (for example this `SETUP.md`):

1. Open the file on GitHub, for example `innefu-licensing-v3/docs/SETUP.md`.
2. Click the **pencil icon** (Edit this file). Select all the text in the editor and delete it, then paste in
   the new content.
3. Click **Commit changes…**, write a short message (for example "Update SETUP.md"),
   keep **Commit directly to the main branch**, and confirm.

Alternatively, open the folder (for example `innefu-licensing-v3/docs/`), choose **Add file → Upload files**,
and drop in the new file under the **same name**. GitHub replaces the old one in that commit. Either way, the
old version stays in the repository's history.

---

## Where the secrets are, and what never leaves Innefu

| File | Holds | Lives |
| --- | --- | --- |
| `deploy/office/secrets/*` | database owner and app passwords, keystore passphrase, JWT secret, audit key, TLS key | issuer server only |
| issuer volume `/anchors/audit-anchors.log` | audit-chain anchors; copy it off the server regularly | issuer server + a backup |
| issuer volume `/data/keystore.json` | licence signing key (encrypted) | issuer server only |
| `release_keys/` | code-signing key (encrypted) and its passphrase. Signs the images' code and the product files | Innefu release machine only |
| `keys/` | public keys only | used for the release build |
| client volume `licence-data` | the server's private key (encrypted with a key derived from the machine), licence, state, audit log | client server only |
| `secrets/enforcer_secret.txt` in the kit folder | shared secret between licence manager and enforcer, made on that server by `innefu.sh` | that client server only |

In this test setup the office and client halves sit on one VM for convenience. In a real deployment only the kit
from `scripts/make_kit.sh` goes to a client.
