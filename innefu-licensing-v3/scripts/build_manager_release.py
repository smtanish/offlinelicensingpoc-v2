"""Compile the licence manager into a release folder (runs inside the Docker build stage).

  python scripts/build_manager_release.py --src /src --out /out/app --keys /src/keys

Steps:
  1. copy manager/ and licensing_common/ 
  2. rewrite manager/trusted.py with the pinned public keys as constants and RELEASE = True
  3. compile every module except package __init__ files with Cython (no docstrings, no source comments in
     the generated C), strip symbol tables, delete the .py and .c files
  4. write the launcher run_manager.py, which fixes sys.path so environment variables, user site folders
     and sitecustomize hooks cannot add code (it is started with  python -B -I -S)

Signing happens later, in the final image stage (scripts/sign_release.py), so the manifest describes the
exact files of the final image.
"""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

PACKAGES = ("manager", "licensing_common")

SETUP = '''
import Cython.Compiler.Options as options
from Cython.Build import cythonize
from setuptools import setup
options.docstrings = False
options.emit_code_comments = False
setup(ext_modules=cythonize({modules!r}, language_level=3, quiet=True,
      compiler_directives={{"binding": True, "embedsignature": False}}),
      script_args=["build_ext", "--inplace"])
'''


def write_trusted(out: Path, keys_dir: Path, python_paths: list[str]) -> None:
    lic = json.loads((keys_dir / "licence_keys.json").read_text())
    code = json.loads((keys_dir / "code_signing_public.json").read_text())
    src = (out / "manager" / "trusted.py").read_text()
    marker = "\nRELEASE = False\n"                       # the line itself, not the docstring mention
    if src.count(marker) != 1:
        raise SystemExit("manager/trusted.py: cannot find the RELEASE line to rewrite")
    head, _, tail = src.partition(marker)
    block = (f"\nRELEASE = True\nLICENCE_KEYS: dict = {dict(lic['keys'])!r}\n"
             f"CODE_KEYS: dict = {{{code['kid']!r}: {code['public']!r}}}\nPYTHON_PATHS: list = {python_paths!r}\n")
    tail = tail.split("PYTHON_PATHS: list = []\n", 1)[1]
    (out / "manager" / "trusted.py").write_text(head + block + tail)


LAUNCHER = '''"""Starts the licence manager with a fixed import path. Run as:  python3 -B -I -S /app/run_manager.py"""
import sys
sys.dont_write_bytecode = True            # it starts as root: never leave cache files next to the signed code
sys.path[:] = {paths!r}
from manager.cli import main
sys.exit(main())
'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--keys", required=True)
    ap.add_argument("--venv", default="/opt/venv")
    ap.add_argument("--python", default="python3", help="the base interpreter the image will run")
    a = ap.parse_args()
    src, out = Path(a.src), Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for pkg in PACKAGES:
        shutil.copytree(src / pkg, out / pkg, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

    base = json.loads(subprocess.check_output([a.python, "-I", "-S", "-c", "import sys,json;print(json.dumps(sys.path))"]))
    ver = subprocess.check_output([a.python, "-c", "import sys;print(f'{sys.version_info[0]}.{sys.version_info[1]}')"]).decode().strip()
    paths = ["/app"] + [p for p in base if p] + [f"{a.venv}/lib/python{ver}/site-packages"]
    write_trusted(out, Path(a.keys), paths)

    modules = sorted(str(p.relative_to(out)) for pkg in PACKAGES for p in (out / pkg).glob("*.py")
                     if p.name != "__init__.py")
    (out / "setup_build.py").write_text(SETUP.format(modules=modules))
    subprocess.run([sys.executable, "setup_build.py"], cwd=out, check=True)
    for m in modules:
        (out / m).unlink()
        (out / m).with_suffix(".c").unlink(missing_ok=True)
    (out / "setup_build.py").unlink()
    shutil.rmtree(out / "build", ignore_errors=True)
    strip = shutil.which("strip")
    for so in out.rglob("*.so"):
        if strip:
            subprocess.run([strip, "--strip-unneeded", str(so)], check=True)
    leftovers = [p for p in out.rglob("*") if p.suffix in (".py", ".c", ".pyc") and p.name != "__init__.py"]
    if leftovers:
        print(f"unexpected leftovers: {leftovers}", file=sys.stderr)
        return 1
    (out / "run_manager.py").write_text(LAUNCHER.format(paths=paths))
    print(f"compiled {len(modules)} modules into {out}; import path {paths}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
