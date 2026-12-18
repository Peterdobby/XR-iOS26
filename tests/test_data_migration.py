"""Device-independent checks for the XR26-Data migration marker stage."""
import hashlib
import plistlib
import struct
import unittest
from unittest.mock import patch

from xr26_inspector import data_migration
from xr26_inspector.apfs_role import fletcher64


def volume_block(name="XR26-Data", *, role=0x40, unencrypted=True):
    block = bytearray(4096)
    block[32:36] = b"APSB"
    encoded = name.encode() + b"\0"
    block[0x2C0:0x2C0 + len(encoded)] = encoded
    struct.pack_into("<H", block, 0x3C4, role)
    struct.pack_into("<Q", block, 0x108, 1 if unencrypted else 0x100)
    struct.pack_into("<Q", block, 0, fletcher64(block))
    return bytes(block)


class FakeRemote:
    def __init__(self):
        self.commands = []
        self.mounts = "/dev/md0 on / (apfs, local, read-only)\n"
        self.blocks = {100: volume_block(), 101: volume_block("Data", role=0, unencrypted=False)}
        self.reads = []
        self.marker = None
        self.metadata_correct = False
        self.symlinks = set()
        self.identity = "ECID_RAW:7B00000000000000 TARGET:N841"

    def read_block(self, address):
        self.reads.append(address)
        return self.blocks[address]

    def run_bytes(self, command, **_):
        self.commands.append(command)
        if command == f"/bin/cat {data_migration.MARKER}":
            return self.marker
        raise AssertionError(f"Unexpected byte command: {command}")

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command.endswith(" version"):
            return "XR26_ROLEBLOCK_HASH_GUARD_V1\n"
        if command.endswith(" identity"):
            return self.identity + "\n"
        if command == "/sbin/mount":
            return self.mounts
        if command.startswith("[ -L "):
            path = command.split("[ -L ", 1)[1].split(" ]", 1)[0]
            return "LINK" if path in self.symlinks else "CLEAR"
        if command.startswith("if [ -L "):
            return "LINK" if data_migration.MARKER in self.symlinks else (
                "PRESENT" if self.marker is not None else "ABSENT")
        if command == f"/bin/cat > {data_migration.MARKER}":
            self.marker = data
            return ""
        if command == f'/usr/sbin/mtree -e -p {data_migration.PREFERENCES} || [ "$?" -eq 2 ]':
            return "" if self.metadata_correct else "mode=0644\n"
        if command == f"/usr/sbin/mtree -U -e -p {data_migration.PREFERENCES} >/dev/null":
            self.metadata_correct = True
            return ""
        if command.startswith("/sbin/mount_apfs "):
            self.mounts += f"{data_migration.DATA_DEVICE} on {data_migration.DATA_MOUNT} (apfs, local)\n"
            return ""
        if command.startswith("/usr/local/bin/xr26_fastcopy --umount "):
            self.mounts = "/dev/md0 on / (apfs, local, read-only)\n"
            return ""
        if command in (f"[ -d {data_migration.DATA_MOUNT} ]",
                       f"/bin/mkdir -p {data_migration.PREFERENCES}",
                       f"/sbin/fsck_apfs -q -y {data_migration.DATA_DEVICE}"):
            return ""
        raise AssertionError(f"Unexpected command: {command}")


class DataMigrationTests(unittest.TestCase):
    def setUp(self):
        self.remote = FakeRemote()
        self.volumes = {"Data": "/dev/disk1s2", "XR26-Data": "/dev/disk1s12"}
        self.known = {
            "XR26-Data": {"slot": 12, "physical_block": 100, "name": "XR26-Data",
                          "role": 0x40, "unencrypted": True,
                          "sha256": hashlib.sha256(self.remote.blocks[100]).hexdigest()},
            "Data": {"slot": 2, "physical_block": 101, "name": "Data",
                     "role": 0, "unencrypted": False,
                     "sha256": hashlib.sha256(self.remote.blocks[101]).hexdigest()},
        }

    def stage(self, **kwargs):
        with patch.object(data_migration, "_layout", return_value=(self.volumes, {})):
            return data_migration.stage(self.remote, 123, known_record=self.known, **kwargs)

    def test_generated_binary_plist_matches_reviewed_generic_asset(self):
        data = data_migration.marker_bytes()
        self.assertEqual(len(data), 178)
        self.assertEqual(hashlib.sha256(data).hexdigest(), data_migration.REVIEWED_SHA256)
        self.assertEqual(plistlib.loads(data), {
            "DMUserDataDisposition": {"EraseIsRapidReturnToService": False,
                                      "SyntheticDidUpgrade": False, "buildVersion": "23A355"},
            "LastSystemVersion": "23A355"})

    def test_missing_marker_writes_only_data_preferences_and_verifies_metadata_and_hash(self):
        result = self.stage(execute=True)
        self.assertTrue(result["device_write_performed"])
        self.assertFalse(result["reused"])
        self.assertTrue(result["readback_verified"])
        self.assertTrue(result["metadata_verified"])
        self.assertEqual(self.remote.marker, data_migration.marker_bytes())
        self.assertEqual(self.remote.reads, [101, 100])
        self.assertIn(f"/sbin/mount_apfs {data_migration.DATA_DEVICE} {data_migration.DATA_MOUNT}", self.remote.commands)
        self.assertIn(f"/usr/sbin/mtree -U -e -p {data_migration.PREFERENCES} >/dev/null", self.remote.commands)
        self.assertIn(f"/usr/local/bin/xr26_fastcopy --umount {data_migration.DATA_MOUNT}", self.remote.commands)
        self.assertIn(f"/sbin/fsck_apfs -q -y {data_migration.DATA_DEVICE}", self.remote.commands)
        self.assertFalse(any("newfs" in command or "--sync-tree" in command for command in self.remote.commands))

    def test_metadata_differences_are_repaired_before_final_check(self):
        result = self.stage(execute=True)
        self.assertTrue(result["metadata_verified"])
        probes = [command for command in self.remote.commands if command.startswith("/usr/sbin/mtree -e -p ")]
        self.assertEqual(len(probes), 2)
        self.assertTrue(all(command.endswith('|| [ "$?" -eq 2 ]') for command in probes))
        self.assertLess(self.remote.commands.index(probes[0]),
                        self.remote.commands.index(f"/usr/sbin/mtree -U -e -p {data_migration.PREFERENCES} >/dev/null"))

    def test_matching_existing_marker_is_not_rewritten(self):
        self.remote.marker = data_migration.marker_bytes()
        self.remote.metadata_correct = True
        result = self.stage(execute=True)
        self.assertTrue(result["reused"])
        self.assertFalse(result["device_write_performed"])
        self.assertFalse(any(command.startswith("/bin/cat >") or "mtree -U" in command
                             for command in self.remote.commands))

    def test_mismatched_existing_marker_is_preserved_without_metadata_changes(self):
        original = b"different data"
        self.remote.marker = original
        with self.assertRaisesRegex(ValueError, "preserved"):
            self.stage(execute=True)
        self.assertEqual(self.remote.marker, original)
        self.assertFalse(any(command.startswith("/bin/cat >") or "mtree -U" in command
                             for command in self.remote.commands))
        self.assertIn(f"/usr/local/bin/xr26_fastcopy --umount {data_migration.DATA_MOUNT}", self.remote.commands)

    def test_read_only_preview_does_not_mount_or_write(self):
        result = self.stage()
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["device_write_performed"])
        self.assertFalse(any("mount_apfs" in command or "cat >" in command for command in self.remote.commands))

    def test_wrong_identity_slot_and_role_stop_before_mount(self):
        self.remote.identity = "ECID_RAW:7C00000000000000 TARGET:N841"
        with self.assertRaisesRegex(ValueError, "ECID"):
            self.stage(execute=True)
        self.remote.identity = "ECID_RAW:7B00000000000000 TARGET:N841"
        self.volumes["XR26-Data"] = "/dev/disk1s13"
        with self.assertRaisesRegex(ValueError, "slot"):
            self.stage(execute=True)
        self.volumes["XR26-Data"] = "/dev/disk1s12"
        with patch.object(data_migration, "_data_role", return_value=({"slot": 12,
                "name": "XR26-Data", "role": 0x20, "unencrypted": True}, "test")):
            with self.assertRaisesRegex(ValueError, "Data-role"):
                self.stage(execute=True)
        self.assertFalse(any("mount_apfs" in command for command in self.remote.commands))

    def test_mountpoint_or_other_internal_mount_conflict_blocks_before_write(self):
        for mount in ("/dev/disk5s1 on /mnt10 (apfs, local, read-only)\n",
                      "/dev/disk1s9 on /mnt9 (apfs, local)\n"):
            with self.subTest(mount=mount):
                self.remote.mounts = "/dev/md0 on / (apfs, local, read-only)\n" + mount
                with self.assertRaisesRegex(ValueError, "already mounted"):
                    self.stage(execute=True)
                self.assertFalse(any(command.startswith("/sbin/mount_apfs") for command in self.remote.commands))
                self.remote.commands.clear()

    def test_symlinked_parent_or_file_is_rejected_before_writing(self):
        for name in (data_migration.DATA_MOUNT + "/mobile", data_migration.MARKER):
            with self.subTest(path=name):
                self.remote.symlinks = {name}
                with self.assertRaisesRegex(ValueError, "symlink"):
                    self.stage(execute=True)
                self.assertIsNone(self.remote.marker)
                self.assertFalse(any(command.startswith("/bin/cat >") for command in self.remote.commands))
                self.remote.commands.clear()

    def test_stale_saved_record_falls_back_to_live_apfs_record(self):
        record = {**self.known, "XR26-Data": {**self.known["XR26-Data"], "sha256": "0" * 64}}
        with patch.object(data_migration.ContainerReader, "volumes", return_value=[self.known["Data"], self.known["XR26-Data"]]) as scan:
            selected, source = data_migration._data_role(self.remote, record)
        self.assertEqual(source, "live_apfs_scan")
        self.assertEqual(selected, self.known["XR26-Data"])
        scan.assert_called_once_with()

    def test_live_scan_with_missing_native_data_reports_error(self):
        stale = {**self.known, "Data": {**self.known["Data"], "sha256": "0" * 64}}
        other = {"name": "System", "slot": 1, "role": 1, "unencrypted": True}
        with patch.object(data_migration.ContainerReader, "volumes",
                          return_value=[other, self.known["XR26-Data"]]):
            with self.assertRaisesRegex(ValueError, "APFS Data roles"):
                data_migration._data_role(self.remote, stale)
