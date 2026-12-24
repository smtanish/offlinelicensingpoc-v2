#!/usr/bin/env bash
# TEST SERVER: play a client server that already has Argus installed, and put the licensing kit next to it.
#   Run from the repository root after setup_office.sh and release.sh:  bash scripts/setup_client.sh
# STAND-INS (standin/): the pretend Argus and the pretend second product.
# REAL: everything in test-server/licensing, exactly as it would go to a client on a pen drive.
set -euo pipefail
cd "$(dirname "$0")/.."
NET=${BUILD_NETWORK:+--network $BUILD_NETWORK}
echo "== building the stand-in product containers"
docker build $NET -q -f standin/Dockerfile -t innefu/standin-service . >/dev/null
echo "== starting the stand-in Argus, as an existing client has it (ports 8101-8103)"
( cd standin/argus && docker compose -f compose.yml -f ports.yml up -d --wait )
echo "== the licensing kit, as it arrives on the pen drive"
OUT=test-server/licensing IMAGES=no bash scripts/make_kit.sh argus
# Every normal Linux server has /etc/machine-id; some test machines (GitHub Codespaces) do not.
if [ ! -s /etc/machine-id ]; then
  echo "== this machine has no /etc/machine-id: creating one"
  tr -d '-' < /proc/sys/kernel/random/uuid | { sudo tee /etc/machine-id 2>/dev/null || tee /etc/machine-id; } >/dev/null
fi
echo "ready. Run the whole story:  python3 scripts/demo.py"
echo "or do it by hand:            cd test-server/licensing && ./innefu.sh prepare"
