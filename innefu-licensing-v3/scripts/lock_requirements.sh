#!/usr/bin/env bash
# Regenerates the hash-pinned lock files (requirements-*.lock) from the requirements-*.txt ranges, inside the
# same Python 3.12 image the containers use. Review the diff before committing: every hash is a promise.
#   Run from the repository root:  ./scripts/lock_requirements.sh
set -euo pipefail
cd "$(dirname "$0")/.."
NET=${BUILD_NETWORK:+--network $BUILD_NETWORK}
docker run --rm $NET -v "$PWD":/w -w /w python:3.12-slim bash -c '
  python3 -m venv /tmp/v && /tmp/v/bin/pip install -q pip-tools
  for n in manager issuer build; do
    /tmp/v/bin/pip-compile -q --generate-hashes --allow-unsafe --strip-extras --no-header \
      --output-file requirements-$n.lock requirements-$n.txt
  done'
echo "lock files updated: requirements-manager.lock requirements-issuer.lock requirements-build.lock"
