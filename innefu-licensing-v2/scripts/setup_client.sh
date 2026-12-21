#!/usr/bin/env bash
# CLIENT side (the test stand-in of a client server): create the enforcer secret and start the stack.
#   Run from the repository root after scripts/release.sh:  ./scripts/setup_client.sh
set -euo pipefail
cd "$(dirname "$0")/../deploy/client"
PY=${PYTHON:-python3}
mkdir -p secrets incoming && chmod 700 secrets
if [ ! -s secrets/enforcer_secret.txt ]; then
  $PY -c "import secrets; print(secrets.token_urlsafe(48))" > secrets/enforcer_secret.txt
  chmod 644 secrets/enforcer_secret.txt
fi
docker compose up -d --wait
echo "client stack running. Licence gate: http://localhost:8080   (nginx directly: 8101, 8102, 8103)"
docker compose exec -T licence-manager licence-manager status || true
