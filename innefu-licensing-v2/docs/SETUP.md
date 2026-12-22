# Setup from scratch

There are two places to run this, plus notes for a real client install:

- **Part A — your Windows laptop (Cursor).** Run the automated tests. No Docker needed.
- **Part B — a Linux VM with Docker.** Run the full system: office stack, release build, client stack, demo.
  This is what the security team uses.
- **Part C — a real client server.** Which parts of `deploy/client/` are stand-ins and what to change for a
  real Argus install.

Version 2 lives in its **own folder and its own repository**. The old PoC folder stays as it is.

---

## Part A — Windows laptop

### A1. Put the project in a new folder

Unzip `innefu-licensing-v2.zip` to, for example:

```
C:\Users\tanish.goindi\Downloads\innefu-licensing-v2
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

Expected: `156 passed`, in about two minutes. The tests cover the issuer (logins, roles, two-person approval,
limits, bad input, error answers, sessions, audit log),
the licence manager (binding, sequence, clock, expiry, tampered files) and the enforcer.

### A4. Put it on GitHub as a new private repository

The repository is **https://github.com/smtanish/offlinelicensingpoc-v2** (private). The project sits in its
`innefu-licensing-v2/` folder. It was uploaded through the browser, because the git CLI cannot be installed
on the office laptop:

1. On github.com, create a new **private** repository with no README.
2. Choose **Add file → Upload files** and drag in the unzipped `innefu-licensing-v2` folder. Leave out
   `.venv`, `.pytest_cache` and every `__pycache__` folder.
3. Windows hides `.gitignore`, so create it with **Add file → Create new file** and paste its contents.
4. Before sharing, check that none of these appear in the repository: `secrets`, `keys`, `release_keys`,
   `.pem`, `.key`, `.lic`, `.bundle`, `.venv`.

To give the security team access: **Settings → Collaborators → Add people**, with read access.

Changing a file later: see the end of Part C.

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
cd offlinelicensingpoc-v2/innefu-licensing-v2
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
the product `argus` (features `analytics`, `nlp`, `etl`, `ocr`, `export`). It also exports the public key to
`keys/licence_keys.json`.

- Passwords for the test users: `deploy/office/secrets/initial-passwords.txt`
- Issuer API and Swagger UI: `https://localhost:8443/docs` (self-signed certificate)

### B4. Release build: the client images

```bash
bash scripts/release.sh
```

This creates Innefu's code-signing key in `release_keys/` on first run. It then builds the licence manager:
compiled with Cython, with a signed manifest covering its code, the Python standard library and its
packages. It also builds the enforcer and the stand-in product containers. Allow a few minutes.
It ends with `code integrity OK`.

### B5. Client side: the stand-in client server

```bash
bash scripts/setup_client.sh
```

This starts the licence manager on port 8080, the enforcer, three nginx containers (ports 8101–8103) and the
stand-in Django v1, Django v2, NLP and ETL containers. With no licence installed yet, the gate answers 402
and the enforcer stops the ETL container within about 30 seconds.

### B6. Run the end-to-end demo

```bash
python3 scripts/demo.py --fresh
```

The demo creates the customer key on the client server, registers its public half at the issuer, installs the
signed customer card, raises a request, has it approved by a second person, installs the licence and checks
every result. Expected last line: `15/15 checks passed`.
`--fresh` wipes the client's licence data first, so it can be run any number of times.

### B7. Doing the steps by hand

```bash
# client status (detailed reason when blocked)
cd deploy/client
docker compose exec licence-manager licence-manager status
# first-time setup on a client server
docker compose exec licence-manager licence-manager create-key       # prints the PUBLIC key for the portal
#   rep registers the customer with that key (POST /api/customers) and copies the returned card to incoming/
docker compose exec licence-manager licence-manager install-card /incoming/customer.card
# install a licence the rep copied into deploy/client/incoming/
docker compose exec licence-manager licence-manager install /incoming/licence.lic
# a second server of the SAME customer: export here, import there (the one-time code is shown on screen)
docker compose exec -T licence-manager licence-manager export-key > incoming/key-export.bundle
docker compose exec licence-manager licence-manager import-key /incoming/key-export.bundle --code XXXXX-XXXXX-XXXXX-XXXXX
# replacing a customer's key (e.g. a rebuilt server): rotate-key here, then a rep raises the change at the
# portal (POST /api/customers/<id>/rotate-key), a DIFFERENT approver approves it
# (POST /api/key-changes/<id>/approve), and the new card is installed with install-card
docker compose exec licence-manager licence-manager rotate-key
# local audit log and code check
docker compose exec licence-manager licence-manager audit
docker compose exec licence-manager licence-manager verify-code
# office audit chain, checked against its anchors (also written automatically every 24 hours)
cd ../office
docker compose exec issuer issuer-cli verify-audit
docker compose exec issuer issuer-cli anchor-audit
```

### B8. Stop, reset, remove

```bash
cd deploy/client && docker compose down        # stop (licence data kept)
cd deploy/client && docker compose down -v     # stop and wipe licence data
cd deploy/office && docker compose down -v     # stop and wipe the issuer database and signing key
```

Wiping the office stack creates a new signing key on the next setup. The client images must then be rebuilt
with `bash scripts/release.sh`, because they pin the old public key.

### B9. Refreshing the dependency locks

The images install exact, hash-checked versions from `requirements-*.lock`. To move to newer versions, edit
the ranges in `requirements-*.txt`, then run `bash scripts/lock_requirements.sh` and review the diff.

---

## Part C — Adapting to a real client server

Everything in `deploy/client/` except the licence manager and the enforcer is a **stand-in** for the
client's own system, so the test stack can run without Argus. That covers the nginx containers and their
configs, ports 8101–8103, and the `stubs/` Django, NLP and ETL containers. Some of the files also contain
assumptions about the real system that nobody has checked yet. Before the first real install, get these
facts from the Argus team:

- the names of the real nginx containers, and the Docker network they are on
- the port each nginx listens on inside that network
- the URL paths the desktop app calls on each API
- the exact name of the ETL container, and its `restart:` setting
- which product and feature codes each API and the ETL should belong to

### What is reusable as it is

The `licence-manager` and `enforcer` images and their Dockerfiles, the guard, the proxy and the enforcer
logic. None of them depends on what sits behind the gate.

### What must be replaced or edited

| File | What it assumes now | What to do for a real client | Needs a new release build? |
| --- | --- | --- | --- |
| `compose.yml` | Brings up its own nginx, Django, NLP and ETL stand-ins | Don't ship those services. Add only `licence-manager` and `enforcer` to the client's existing compose (or run them as a second compose project), and attach `licence-manager` to the network the real nginx containers are on | No |
| `nginx/*.conf` | Point at the stand-in containers `django-v1`, `django-v2` and `nlp` | Not used. The client's own nginx and its config stay as they are | No |
| `site.toml` `[upstreams]` | `http://nginx-v1:80`, `http://nginx-v2:80`, `http://nginx-nlp:80` | Set each address to the real nginx name and port on the shared network | No: it is read at start-up, so restart `licence-manager` |
| `enforcer.toml` `[groups.etl]` | The ETL container is called `innefu-etl` | Put the real ETL container name(s) in `containers` | No: restart `enforcer` |
| `policy.toml` | The desktop app calls paths under `/v1/`, `/v2/` and `/nlp/`; both Django APIs are `argus/analytics`, NLP is `argus/nlp` and ETL is `argus/etl` | Set the prefixes and the product and feature codes to match the real API paths and the issuer's product catalogue (`issuer-cli add-product`) | **Yes.** The policy is inside the signed image. Edit it, run `bash scripts/release.sh`, and ship the new images |
| `secrets/enforcer_secret.txt` | Created by `setup_client.sh` | Create a fresh random one per client server, and never reuse one | No |

### Points to check while doing it

- **The desktop app's base URL must change** to the licence manager (port 8080 by default) plus the route
  prefix, for example `http://<server>:8080/v1/`. By default the prefix is removed before the request is
  passed on (`strip_prefix = true`), so `/v1/api/x` reaches nginx as `/api/x`. If the real API paths already
  begin with distinct prefixes, set `strip_prefix = false` on that route in `policy.toml` and the path passes
  through unchanged. This is a setting in the desktop app, not a change to Django.
- **ETL restart policy.** With `restart: always`, Docker starts the ETL container again whenever Docker
  itself restarts. The enforcer then stops it again within about 15 seconds while the licence is invalid.
  `restart: "no"` or `unless-stopped` avoids that short window.
- **Bypass stays possible.** The real nginx ports are still reachable unless the client's network says
  otherwise. This is the accepted gate-only design (see the security test guide).
- **Test it once** on a copy of the real stack before going on site: run `licence-manager status`, call
  each API through port 8080 with and without a licence, and check that the ETL stops and starts.

### Updating these files in the GitHub repository (browser, no git)

To replace a file you have already uploaded (for example this `SETUP.md`):

1. Open the file on GitHub, for example `innefu-licensing-v2/docs/SETUP.md`.
2. Click the **pencil icon** (Edit this file). Select all the text in the editor and delete it, then paste in
   the new content.
3. Click **Commit changes…**, write a short message (for example "Add Part C: adapting to a real client"),
   keep **Commit directly to the main branch**, and confirm.

Alternatively, open the folder (for example `innefu-licensing-v2/docs/`), choose **Add file → Upload files**,
and drop in the new file under the **same name**. GitHub replaces the old one in that commit. Either way, the
old version stays in the repository's history.

---

## Where the secrets are, and what never leaves Innefu

| File | Holds | Lives |
| --- | --- | --- |
| `deploy/office/secrets/*` | database owner and app passwords, keystore passphrase, JWT secret, audit key, TLS key | issuer server only |
| issuer volume `/anchors/audit-anchors.log` | audit-chain anchors; copy it off the server regularly | issuer server + a backup |
| issuer volume `/data/keystore.json` | licence signing key (encrypted) | issuer server only |
| `release_keys/` | code-signing key (encrypted) and its passphrase | Innefu release machine only |
| `keys/` | public keys only | used for the release build |
| `deploy/client/secrets/enforcer_secret.txt` | shared secret between licence manager and enforcer | client server |

In this test setup the office and client halves sit on one VM for convenience. In a real deployment, only the
client images and `deploy/client/` go to a client site (`SAVE=1 bash scripts/release.sh` writes the images to
`dist/` for `docker load`).
