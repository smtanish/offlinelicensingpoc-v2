#!/usr/bin/env bash
# INNEFU release machine: build the client-side images. The licence manager image is compiled with
# Cython and its code manifest is signed with the code-signing key (passed as a build secret, so it is
# never stored in an image layer).
#   Needs: keys/licence_keys.json (from setup_office.sh) and release_keys/ (created here on first run).
#   Run from the repository root:  ./scripts/release.sh
#   SAVE=1 also writes dist/innefu-client-images-2.0.tar to carry to a client site (docker load -i ...).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
VERSION=2.0
NET=${BUILD_NETWORK:+--network $BUILD_NETWORK}

[ -s keys/licence_keys.json ] || { echo "keys/licence_keys.json missing: run scripts/setup_office.sh first"; exit 1; }
if [ ! -s release_keys/code_signing.key ]; then
  mkdir -p release_keys && chmod 700 release_keys
  [ -s release_keys/passphrase.txt ] || { $PY -c "import secrets; print(secrets.token_urlsafe(32))" > release_keys/passphrase.txt; chmod 600 release_keys/passphrase.txt; }
  $PY scripts/release_keys.py init --dir release_keys --pass-file release_keys/passphrase.txt
fi
$PY scripts/release_keys.py public --dir release_keys --out keys/code_signing_public.json

echo "== licence manager (Cython + signed manifest; takes a few minutes)"
DOCKER_BUILDKIT=1 docker build $NET -f deploy/client/Dockerfile.manager \
  --secret id=code_signing_key,src=release_keys/code_signing.key \
  --secret id=code_signing_pass,src=release_keys/passphrase.txt \
  -t innefu/licence-manager:$VERSION .
echo "== enforcer"
docker build $NET -q -f deploy/client/Dockerfile.enforcer -t innefu/licence-enforcer:$VERSION . >/dev/null
echo "== product stand-ins (test stack only)"
docker build $NET -q -f deploy/client/Dockerfile.stub -t innefu/stub-service:$VERSION . >/dev/null

if [ -n "${SAVE:-}" ]; then
  mkdir -p dist
  docker save innefu/licence-manager:$VERSION innefu/licence-enforcer:$VERSION innefu/stub-service:$VERSION \
    -o dist/innefu-client-images-$VERSION.tar
  echo "saved dist/innefu-client-images-$VERSION.tar"
fi
docker run --rm --entrypoint python3 innefu/licence-manager:$VERSION -I -S /app/run_manager.py verify-code
echo "release built."
