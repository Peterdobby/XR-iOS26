import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import apfs_container, apfs_role, role_apply


def make_block(name, role, flags):
    block = bytearray(4096)
    block[32:36] = b"APSB"
    value = name.encode() + b"\0"
    block[0x2C0:0x2C0 + len(value)] = value
    struct.pack_into("<H", block, 0x3C4, role)
    struct.pack_into("<Q", block, 0x108, flags)
    struct.pack_into("<Q", block, 0, apfs_role.fletcher64(block))
    return bytes(block)


class FakeRemote:
    def __init__(self):
        self.blocks = {50: make_block("System", 1, 1),
                       100: make_block("Data", 0x40, 0x100),
                       200: make_block("XR26-Data", 0x20, 1)}
        self.writes = []
        self.fail_data_once = False
        self.identity = "ECID_RAW:7B00000000000000 TARGET:N841"

    def read_block(self, address):
        return self.blocks[address]

    def records(self):
        return [dict(slot=slot, physical_block=address, **apfs_role.inspect_block(self.blocks[address]))
                for slot, address in ((1, 50), (2, 100), (12, 200))]

    def run(self, command, timeout=60):
        if command.endswith(" version"):
            return role_apply.VERSION + "\n"
        if command.endswith(" identity"):
            return self.identity + "\n"
        if command == "/sbin/mount":
            return "/dev/md0 on / (apfs, local)"
        if " set " in command:
            _, _, address, name, old, new, expected = command.split()
            address = int(address)
            if hashlib.sha256(self.blocks[address]).hexdigest() != expected:
                raise ValueError("wrong before hash")
            if name == "Data" and self.fail_data_once:
                self.fail_data_once = False
                raise RuntimeError("simulated disconnect")
            self.writes.append(name)
            block = bytearray(self.blocks[address])
            struct.pack_into("<H", block, 0x3C4, int(new, 0))
            struct.pack_into("<Q", block, 0, apfs_role.fletcher64(block))
            self.blocks[address] = bytes(block)
            return "verified"
        raise AssertionError(command)


class RoleApplyTests(unittest.TestCase):
    def test_read_only_then_guarded_two_step_change(self):
        remote = FakeRemote()
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", lambda _: remote.records()):
            output = Path(directory)
            preview = role_apply.apply(remote, output, 123)
            self.assertFalse(preview["device_write_performed"])
            self.assertEqual(remote.writes, [])
            remote.identity = "ECID_RAW:000000000000007B TARGET:N841"
            result = role_apply.apply(remote, output, 123, execute=True)
            self.assertTrue(result["final_state_verified"])
            self.assertEqual(remote.writes, ["XR26-Data", "Data"])
            self.assertEqual(apfs_role.inspect_block(remote.blocks[100])["role"], 0)
            self.assertEqual(apfs_role.inspect_block(remote.blocks[200])["role"], 0x40)

    def test_execute_scans_once_before_and_once_after_writes(self):
        remote = FakeRemote()
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", side_effect=lambda: remote.records()) as scans:
            role_apply.apply(remote, Path(directory), 123, execute=True)
        self.assertEqual(scans.call_count, 2)
        self.assertEqual(remote.writes, ["XR26-Data", "Data"])

    def test_wrong_identity_blocks_before_write(self):
        remote = FakeRemote()
        remote.identity = "ECID_RAW:7C00000000000000 TARGET:N841"
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "ECID"):
                role_apply.apply(remote, Path(directory), 123, execute=True)
        self.assertEqual(remote.writes, [])

    def test_resume_after_first_role_change(self):
        remote = FakeRemote()
        remote.fail_data_once = True
        with tempfile.TemporaryDirectory() as directory, patch.object(
                apfs_container.ContainerReader, "volumes", lambda _: remote.records()):
            output = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "disconnect"):
                role_apply.apply(remote, output, 123, execute=True)
            self.assertEqual(remote.writes, ["XR26-Data"])
            result = role_apply.apply(remote, output, 123, execute=True)
            self.assertTrue(result["final_state_verified"])
            self.assertEqual(remote.writes, ["XR26-Data", "Data"])
