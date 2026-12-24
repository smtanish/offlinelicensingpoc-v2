"""Reading the machine's identifiers: what counts, what is ignored, and values that did not come from the kernel."""
import os

import pytest

from manager.hostid import HostId, choose_anchor, component_hashes

UUID = "4c4c4544-0042-3510-8054-b9c04f333233"
MID = "0123456789abcdef0123456789abcdef"


def put(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


@pytest.fixture
def host(tmp_path):
    """A pretend /host tree of an ordinary server."""
    put(tmp_path, "sys/class/dmi/id/product_uuid", UUID.upper() + "\n")
    put(tmp_path, "etc/machine-id", MID + "\n")
    put(tmp_path, "sys/class/net/docker0/address", "02:42:00:00:00:01\n")          # virtual: no device
    put(tmp_path, "sys/class/net/eth0/address", "00:50:56:AA:BB:CC\n")
    put(tmp_path, "sys/class/net/eth0/device/vendor", "x")
    put(tmp_path, "sys/block/loop0/size", "0")
    put(tmp_path, "sys/block/sda/removable", "0\n")
    put(tmp_path, "sys/block/sda/device/wwid", "naa.6000c29a4b1d3f5e7a90\n")
    return tmp_path


def read(root):
    return HostId(root, mountinfo=None).raw()


def test_reads_the_four_identifiers(host):
    assert read(host) == {"product_uuid": UUID, "machine_id": MID, "mac": "00:50:56:aa:bb:cc",
                          "disk": "naa.6000c29a4b1d3f5e7a90"}


@pytest.mark.parametrize("value", ["00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
                                   "03000200-0400-0500-0006-000700080009", "Not Settable", ""])
def test_placeholder_uuids_ignored(host, value):
    put(host, "sys/class/dmi/id/product_uuid", value)
    ids = read(host)
    assert "product_uuid" not in ids and choose_anchor(ids) == "machine_id"


@pytest.mark.parametrize("value", ["QM00001", "0x00000000", "overlayblk", "t10.ATA QEMU HARDDISK QM00001", "short1",
                                   "t10.ATA VMware Virtual SATA Hard Drive 00000000000000000001"])
def test_disk_names_shared_by_many_machines_ignored(host, value):
    put(host, "sys/block/sda/device/wwid", value)
    assert "disk" not in read(host)


def test_removable_disk_ignored(host):
    put(host, "sys/block/sda/removable", "1")
    assert "disk" not in read(host)


@pytest.mark.parametrize("value", ["", "uninitialized", "0" * 32, "abc"])
def test_bad_machine_id_ignored(host, value):
    put(host, "etc/machine-id", value)
    assert "machine_id" not in read(host)


def test_missing_mounts_give_nothing(tmp_path):
    assert read(tmp_path / "nowhere") == {} and choose_anchor({}) is None


def test_hashes_are_per_identifier(host):
    h = component_hashes({"machine_id": MID, "mac": MID})
    assert h["machine_id"] != h["mac"] and MID not in str(h)


@pytest.mark.skipif(os.name != "posix", reason="mount table exists only on Linux")
def test_only_values_from_the_kernels_sysfs_count(host, tmp_path_factory):
    """An ordinary file mounted over the hardware UUID, or a whole fake /sys folder, is ignored."""
    real = host.resolve()
    dmi = real / "sys/devices/virtual/dmi/id"
    dmi.mkdir(parents=True)
    (dmi / "product_uuid").write_text(UUID)
    (real / "sys/class/dmi/id/product_uuid").unlink()
    (real / "sys/class/dmi/id").rmdir()
    (real / "sys/class/dmi/id").symlink_to(dmi)
    table = tmp_path_factory.mktemp("proc") / "mountinfo"
    root = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n"
    sysfs = f"2 1 0:20 / {real}/sys ro - sysfs sysfs ro\n"
    fake = f"3 2 8:1 /tmp/x {dmi}/product_uuid ro - ext4 /dev/sda1 rw\n"
    other = f"3 2 0:20 /devices/virtual/net/x/ifalias {dmi}/product_uuid ro - sysfs sysfs ro\n"

    def uuid_with(text):
        table.write_text(text)
        return HostId(real, mountinfo=table).product_uuid()
    assert uuid_with(root + sysfs) == UUID
    assert uuid_with(root) is None                        # a plain folder pretending to be /sys
    assert uuid_with(root + sysfs + fake) is None         # a file mounted over the real one
    assert uuid_with(root + sysfs + other) is None        # another kernel file mounted over it


@pytest.mark.skipif(not os.path.isdir("/sys/class/net"), reason="needs Linux")
def test_real_machine_reads_without_error():
    ids = HostId("/").raw()
    assert set(ids) <= {"product_uuid", "machine_id", "mac", "disk"} and all(ids.values())
