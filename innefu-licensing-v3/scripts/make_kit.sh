#!/usr/bin/env bash
# INNEFU release machine: put together what goes on the pen drive for a client. Run after scripts/release.sh.
#   bash scripts/make_kit.sh argus            -> dist/innefu-licensing-kit-3.1.tar.gz with Argus' signed product file
#   bash scripts/make_kit.sh argus sample     several products
#   OUT=folder IMAGES=no bash scripts/make_kit.sh ...    a plain folder, without the image file (for the test server)
# The kit holds no secret and no product software.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
VERSION=3.1
[ $# -gt 0 ] || { echo "which products? e.g. bash scripts/make_kit.sh argus"; exit 1; }
KIT=${OUT:-dist/innefu-licensing-kit-$VERSION}
mkdir -p "$KIT/config/products" "$KIT/incoming"
cp deploy/client/compose.yml deploy/client/innefu.sh deploy/client/README.txt "$KIT/"
chmod +x "$KIT/innefu.sh"
$PY scripts/sign_product.py "${@/%/.toml}" --root products --out "$KIT/config/products"
if [ "${IMAGES:-yes}" = yes ]; then
  mkdir -p "$KIT/images"
  docker save innefu/licence-manager:$VERSION innefu/licence-enforcer:$VERSION -o "$KIT/images/innefu-licensing-$VERSION.tar"
fi
if [ -z "${OUT:-}" ]; then
  tar czf "$KIT.tar.gz" -C "$(dirname "$KIT")" "$(basename "$KIT")"
  echo "kit ready: $KIT.tar.gz"
fi
