"""Which keys this build trusts.

In a RELEASE build, scripts/build_manager_release.py rewrites this file with the public keys written in
as constants and RELEASE = True, then compiles it with Cython. Environment variables are then ignored.

In a development checkout (RELEASE = False) the keys are read from the JSON file named by
INNEFU_TRUSTED_KEYS_FILE:  {"licence": {"<kid>": "<b64>"}, "code": {"<kid>": "<b64>"}}
"""
import json
import os

RELEASE = False
LICENCE_KEYS: dict = {}
CODE_KEYS: dict = {}
PYTHON_PATHS: list = []


def _load() -> tuple[dict, dict]:
    if RELEASE:
        return LICENCE_KEYS, CODE_KEYS
    path = os.environ.get("INNEFU_TRUSTED_KEYS_FILE")
    if not path:
        return {}, {}
    with open(path) as f:
        data = json.load(f)
    return dict(data.get("licence", {})), dict(data.get("code", {}))


def licence_keys():
    from licensing_common.crypto import load_ed25519_public
    return {kid: load_ed25519_public(pub) for kid, pub in _load()[0].items()}


def code_keys():
    from licensing_common.crypto import load_ed25519_public
    return {kid: load_ed25519_public(pub) for kid, pub in _load()[1].items()}
