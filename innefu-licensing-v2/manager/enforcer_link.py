"""Tells the enforcer which container groups should run. Messages are HMAC-signed and time-stamped.

The manager never touches Docker itself. It only says, per group, "running" or "stopped"; the enforcer
(a separate small container that alone holds the Docker socket) decides which containers that means.
"""
from __future__ import annotations

import json
import secrets
import time
from pathlib import Path

import httpx

from licensing_common.crypto import hmac_hex


def sign(secret: bytes, payload: dict) -> tuple[bytes, str]:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return body, hmac_hex(secret, body)


class EnforcerLink:
    def __init__(self, url: str, secret_file: Path, timeout: float = 5.0):
        self.url = url.rstrip("/")
        self.secret = secret_file.read_text().strip().encode()
        if len(self.secret) < 32:
            raise ValueError("enforcer secret must be at least 32 characters")
        self.client = httpx.AsyncClient(timeout=timeout, trust_env=False)

    async def report(self, desired: dict[str, str]) -> dict:
        """desired: group -> "running" | "stopped". Doubles as the heartbeat the enforcer waits for."""
        payload = {"desired": desired, "ts": int(time.time()), "nonce": secrets.token_hex(16)}
        body, mac = sign(self.secret, payload)
        r = await self.client.post(f"{self.url}/enforce", content=body,
                                   headers={"Content-Type": "application/json", "X-Innefu-Sig": mac})
        r.raise_for_status()
        return r.json()

    async def close(self) -> None:
        await self.client.aclose()
