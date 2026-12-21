#!/usr/bin/env bash
# OFFICE side, first-time setup: secrets, issuer image, signing key, test users, product catalogue,
# and the exported public keys that client builds will pin.
#   Run from the repository root:  ./scripts/setup_office.sh
# Re-running is safe: existing secrets, keys and users are kept.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
PY=${PYTHON:-python3}
NET=${BUILD_NETWORK:+--network $BUILD_NETWORK}
OFFICE="$ROOT/deploy/office"
S="$OFFICE/secrets"

mkdir -p "$S" keys && chmod 700 "$S"
gen() { [ -s "$S/$1" ] || { $PY -c "import secrets; print(secrets.token_urlsafe($2))" > "$S/$1"; chmod 644 "$S/$1"; }; }
gen db_password.txt 24
gen db_app_password.txt 24
gen key_passphrase.txt 32
gen jwt_secret.txt 48
gen audit_key.txt 48
if [ ! -s "$S/tls_key.pem" ]; then
  $PY scripts/make_tls_cert.py "$S/tls_key.pem" "$S/tls_cert.pem"
  chmod 644 "$S/tls_key.pem" "$S/tls_cert.pem"
fi

echo "== building the issuer image"
docker build $NET -q -f deploy/office/Dockerfile.issuer -t innefu/licence-issuer:2.0 . >/dev/null

cd "$OFFICE"
echo "== starting the database"
docker compose up -d --wait issuer-db

echo "== schema, audit trigger and restricted database role"
docker compose run --rm -T issuer-init

echo "== signing key"
docker compose run --rm -T issuer issuer-cli init-keys || echo "   (keystore already exists: kept)"

echo "== test users (passwords saved in deploy/office/secrets/initial-passwords.txt)"
PWFILE="$S/initial-passwords.txt"
touch "$PWFILE" && chmod 600 "$PWFILE"
add_user() {   # name roles
  if grep -q "^$1 " "$PWFILE"; then echo "   $1 exists"; return; fi
  local pw; pw="$($PY -c 'import secrets; print("Tt9!" + secrets.token_urlsafe(14))')"
  if echo "$pw" | docker compose run --rm -T issuer issuer-cli create-user "$1" --roles "$2" --password-stdin; then
    echo "$1 $pw   ($2)" >> "$PWFILE"
  fi
}
add_user admin1 admin
add_user rep1 rep
add_user rep2 rep
add_user approver1 approver
add_user approver2 approver

echo "== product catalogue"
docker compose run --rm -T issuer issuer-cli add-product argus --name "Argus" --features analytics,nlp,etl,ocr,export

echo "== exporting public keys to keys/licence_keys.json"
docker compose run --rm -T issuer issuer-cli export-public-keys > "$ROOT/keys/licence_keys.json"

echo "== starting the issuer on https://localhost:8443"
docker compose up -d --wait issuer
echo "done. Swagger UI: https://localhost:8443/docs  (self-signed certificate)"
