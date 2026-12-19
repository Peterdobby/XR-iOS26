import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import apfs_container, apfs_role, role_apply, role_reverse


def block(name: str, role: int, flags: int) -> bytes:
    raw = bytearray(4096)
    raw[32:36] = b"APSB"
    value = name.encode() + b"\0"
    raw[0x2C0:0x2C0 + len(value)] = value
    struct.pack_into("<H", raw, 0x3C4, role)
    struct.pack_into("<Q", raw, 0x108, flags)
    struct.pack_into("<Q", raw, 0, apfs_role.fletcher64(raw))
    return bytes(raw)


class FakeRemote:
    def __init__(self):
        self.blocks = {50: block("System", 1, 1),
                       100: block("Data", 0, 0x100),
                       200: block("XR26-Data", 0x40, 1)}
        self.writes = []
        self.fail_xr_once = False
        self.version = role_apply.REVERSE_VERSION
        self.identity = "ECID_RAW:7B00000000000000 TARGET:N841"
        self.mounts = "/dev/md0 on / (apfs, local)"

    def read_block(self, address):
        return self.blocks[address]

    def records(self):
        return [dict(slot=slot, physical_block=address,
                     **apfs_role.inspect_block(self.blocks[address]))
                for slot, address in ((1, 50), (2, 100), (12, 200))]

    def run(self, command, timeout=60):
        if command.endswith(" version"):
            return self.version + "\n"
        if command.endswith(" identity"):
            return self.identity + "\n"
        if command == "/sbin/mount":
            return self.mounts
        if " set " in command:
            _, _, address, name, old, new, expected = command.split()
            address = int(address)
            if hashlib.sha256(self.blocks[address]).hexdigest() != expected:
                raise ValueError("wrong before hash")
            if name == "XR26-Data" and self.fail_xr_once:
                self.fail_xr_once = False
                raise RuntimeError("simulated disconnect")
            self.writes.append(name)
            raw = bytearray(self.blocks[address])
            self.assert_role(raw, int(old, 0))
            struct.pack_into("<H", raw, 0x3C4, int(new, 0))
            struct.pack_into("<Q", raw, 0, apfs_role.fletcher64(raw))
            self.blocks[address] = bytes(raw)
            return "verified"
        raise AssertionError(command)

    @staticmethod
    def assert_role(raw, expected):
        if struct.unpack_from("<H", raw, 0x3C4)[0] != expected:
            raise AssertionError("old role differs")


class ReverseRoleTests(unittest.TestCase):
    def test_v2_helper_keeps_ordinary_forward_plan_compatible(self):
        remote = FakeRemote()
        remote.blocks[100] = block("Data", 0x40, 0x100)
        remote.blocks[200] = block("XR26-Data", 0x20, 1)
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", lambda _: remote.records()):
            preview = role_apply.apply(remote, Path(directory), 123)
        self.assertEqual(preview["write_order"], ["XR26-Data", "Data"])
        self.assertEqual(remote.writes, [])

    def test_read_only_plan_and_exact_reverse_write_order(self):
        remote = FakeRemote()
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", lambda _: remote.records()):
            output = Path(directory)
            preview = role_reverse.apply(remote, output, 123)
            self.assertEqual(preview["write_order"], ["Data", "XR26-Data"])
            self.assertEqual(remote.writes, [])
            self.assertEqual((output / "Data-before-reverse.bin").read_bytes(), remote.blocks[100])
            self.assertEqual((output / "XR26-Data-before-reverse.bin").read_bytes(), remote.blocks[200])
            result = role_reverse.apply(remote, output, 123, execute=True)
            self.assertTrue(result["final_state_verified"])
            self.assertEqual(remote.writes, ["Data", "XR26-Data"])
            self.assertEqual(apfs_role.inspect_block(remote.blocks[100])["role"], 0x40)
            self.assertEqual(apfs_role.inspect_block(remote.blocks[200])["role"], 0x20)
            reused = role_reverse.apply(remote, output, 123, execute=True)
            self.assertTrue(reused["already_applied"])
            self.assertEqual(remote.writes, ["Data", "XR26-Data"])

    def test_resume_only_with_matching_saved_reverse_backups(self):
        remote = FakeRemote()
        remote.fail_xr_once = True
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", lambda _: remote.records()):
            output = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "disconnect"):
                role_reverse.apply(remote, output, 123, execute=True)
            self.assertEqual(remote.writes, ["Data"])
            with tempfile.TemporaryDirectory() as other:
                with self.assertRaisesRegex(ValueError, "备份"):
                    role_reverse.apply(remote, Path(other), 123, execute=True)
            result = role_reverse.apply(remote, output, 123, execute=True)
            self.assertTrue(result["final_state_verified"])
            self.assertEqual(remote.writes, ["Data", "XR26-Data"])

    def test_v1_helper_rejected_before_scan_or_write(self):
        remote = FakeRemote()
        remote.version = role_apply.VERSION
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", side_effect=AssertionError("scanned")):
            with self.assertRaisesRegex(ValueError, "V2"):
                role_reverse.apply(remote, Path(directory), 123, execute=True)
        self.assertEqual(remote.writes, [])

    def test_wrong_identity_and_mounted_volume_rejected(self):
        remote = FakeRemote()
        remote.identity = "ECID_RAW:7C00000000000000 TARGET:N841"
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "ECID"):
                role_reverse.apply(remote, Path(directory), 123, execute=True)
        remote.identity = "ECID_RAW:7B00000000000000 TARGET:N841"
        remote.mounts = "/dev/disk1s9 on /mnt9 (apfs, local)"
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "已挂载"):
                role_reverse.apply(remote, Path(directory), 123, execute=True)
        self.assertEqual(remote.writes, [])

    def test_wrong_slot_or_backup_blocks_write(self):
        remote = FakeRemote()
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", lambda _: remote.records()):
            output = Path(directory)
            role_reverse.apply(remote, output, 123)
            (output / "Data-before-reverse.bin").write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "备份"):
                role_reverse.apply(remote, output, 123, execute=True)
        self.assertEqual(remote.writes, [])
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes",
                lambda _: [{**item, "slot": 11} if item["name"] == "XR26-Data" else item
                           for item in remote.records()]):
            with self.assertRaisesRegex(ValueError, "槽位"):
                role_reverse.apply(remote, Path(directory), 123, execute=True)
        self.assertEqual(remote.writes, [])


if __name__ == "__main__":
    unittest.main()
