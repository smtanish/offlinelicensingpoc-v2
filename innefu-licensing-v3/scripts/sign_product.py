"""Signs product files with the code-signing key (release machine only).

  python scripts/sign_product.py products/argus.toml --out dist/products
  python scripts/sign_product.py --check products/*.toml          only checks the text files, needs no key
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from licensing_common.formats import FormatError  # noqa: E402
from licensing_common.product import parse_product, sign_product  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--out", default="dist/products")
    ap.add_argument("--dir", default="release_keys", help="folder with the code-signing key")
    ap.add_argument("--root", default=".", help="folder the file names are in")
    a = ap.parse_args()
    products = []
    for f in a.files:
        try:
            products.append(parse_product((Path(a.root) / f).read_text(encoding="utf-8")))
        except (FormatError, OSError) as e:
            print(f"{f}: {e}", file=sys.stderr)
            return 1
        print(f"{f}: {products[-1].name}, revision {products[-1].revision}: fine")
    if a.check:
        return 0
    from scripts.release_keys import load_private
    kid, key = load_private(Path(a.dir) / "code_signing.key", Path(a.dir) / "passphrase.txt")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for p in products:
        target = out / f"{p.code}.product"
        target.write_text(sign_product(p, kid, key) + "\n")
        print(f"signed {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
