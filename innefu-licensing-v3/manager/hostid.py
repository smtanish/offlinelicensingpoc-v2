"""Machine fingerprint: identifiers that are stable for one server and different on another.

  product_uuid  the hardware (or virtual machine) UUID from the firmware tables. Only root can read it.
  machine_id    /etc/machine-id, created when the operating system was installed
  mac           address of the first real network card (virtual interfaces are skipped)
  disk          serial number or WWID of the first fixed disk

Raw values stay on this server. Only salted hashes go into the server request and the licence.

The licence manager runs in a container, so it reads the HOST's values through two read-only mounts:
/host/sys (the host's /sys) and /host/etc/machine-id. Values from /sys count only if they really come from the
kernel's sysfs: an ordinary file mounted over one of them is ignored. That stops the simple way of faking an
identifier. Root on another server can still find harder ways; only a hardware dongle closes that.
"""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path

from licensing_common.formats import ANCHORS, hash_component

log = logging.getLogger("innefu.manager")

HOST = Path("/host")
RUN_UID = RUN_GID = 10001                  # the unprivileged account the service runs as (see Dockerfile.manager)

UUID_RE = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
MACHINE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
PLACEHOLDER_UUIDS = {"00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff",
                     "03000200-0400-0500-0006-000700080009", "12345678-1234-5678-90ab-cddeefaabbcc"}
# Emulated disks often report the same serial on every machine, which identifies nothing.
GENERIC_DISK = re.compile(r"qemu harddisk|qm0000\d|vmware virtual|1234567", re.IGNORECASE)

_product_uuid: str | None = None           # read once while still root, before privileges are dropped


class HostId:
    """Reads the identifiers below `root` ("/host" in the container, "/" when run directly on a Linux machine)."""

    def __init__(self, root: Path = HOST, mountinfo: Path | None = Path("/proc/self/mountinfo")):
        self.root = Path(root)
        self.mountinfo = mountinfo         # None: skip the sysfs check (tests with a fake /sys tree)

    # ---- reading -------------------------------------------------------------------------------------
    @staticmethod
    def _text(path: Path) -> str | None:
        try:
            return path.read_text(errors="replace").strip("\x00 \t\r\n").lower() or None
        except OSError:
            return None

    def _sysfs_path(self, path: Path) -> str | None:
        """Where `path` lies inside the kernel's sysfs, or None if something else is mounted there."""
        try:
            real = os.path.realpath(path, strict=True)
            best = None
            for line in self.mountinfo.read_text().splitlines():
                left, _, right = line.partition(" - ")
                f = left.split()
                mount_root, point = f[3], f[4].replace("\\040", " ")
                if real == point or real.startswith(point.rstrip("/") + "/"):
                    if best is None or len(point) >= len(best[1]):        # later mounts cover earlier ones
                        best = (mount_root, point, right.split()[0])
        except (OSError, IndexError):
            return None
        if best is None or best[2] != "sysfs":
            return None
        return best[0].rstrip("/") + real[len(best[1].rstrip("/")):]

    def _sys(self, path: Path, ends_with: str) -> str | None:
        if self.mountinfo is not None:
            inside = self._sysfs_path(path)
            if not inside or not inside.startswith("/devices/") or not inside.endswith(ends_with):
                return None
        return self._text(path)

    def product_uuid(self) -> str | None:
        v = self._sys(self.root / "sys/class/dmi/id/product_uuid", "/dmi/id/product_uuid")
        return v if v and UUID_RE.match(v) and v not in PLACEHOLDER_UUIDS else None

    def machine_id(self) -> str | None:
        v = self._text(self.root / "etc/machine-id")
        return v if v and MACHINE_ID_RE.match(v) and set(v) != {"0"} else None

    def mac(self) -> str | None:
        for nic in self._children("sys/class/net"):
            if (nic / "device").exists():                      # virtual interfaces have no device behind them
                v = self._sys(nic / "address", "/address")
                if v and MAC_RE.match(v) and v != "00:00:00:00:00:00":
                    return v
        return None

    def disk(self) -> str | None:
        for disk in self._children("sys/block"):
            if not (disk / "device").exists() or self._text(disk / "removable") == "1":
                continue
            for name in ("wwid", "device/wwid", "serial", "device/serial"):
                v = self._sys(disk / name, "/" + name.split("/")[-1])
                v = " ".join(v.split()) if v else ""
                if len(v) >= 8 and len(set(v)) >= 5 and any(c.isdigit() for c in v) \
                        and not GENERIC_DISK.search(v):
                    return v
        return None

    def _children(self, rel: str) -> list[Path]:
        try:
            return sorted((self.root / rel).iterdir())
        except OSError:
            return []

    def raw(self) -> dict[str, str]:
        """The identifiers this server has right now. Never leaves the server."""
        found = {"product_uuid": _product_uuid or self.product_uuid(), "machine_id": self.machine_id(),
                 "mac": self.mac(), "disk": self.disk()}
        return {k: v for k, v in found.items() if v}


def default_host() -> HostId:
    from manager import trusted
    # A release never falls back to the container's own files: they say nothing about the server.
    return HostId(HOST if trusted.RELEASE or HOST.exists() else Path("/"))


def choose_anchor(raw: dict[str, str]) -> str | None:
    """The identifier that must always match: the hardware UUID, or the machine ID where there is none."""
    return next((name for name in ANCHORS if name in raw), None)


def component_hashes(raw: dict[str, str]) -> dict[str, str]:
    return {name: hash_component(name, value) for name, value in raw.items()}


def read_root_only_then_drop() -> None:
    """The container starts as root with every capability removed except changing user. It reads the one
    identifier that needs root, then becomes an unprivileged user for good, before touching anything else."""
    global _product_uuid
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    from manager import trusted
    _product_uuid = default_host().product_uuid()
    if not trusted.RELEASE:
        return
    os.setgroups([])
    os.setgid(RUN_GID)
    os.setuid(RUN_UID)
    if os.geteuid() == 0 or os.getuid() == 0:
        raise SystemExit("could not drop root privileges")
