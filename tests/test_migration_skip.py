"""The historical marker trial must preserve unknown Data state."""
from __future__ import annotations

import hashlib
import plistlib
import re
import unittest
from unittest.mock import patch

from xr26_inspector import data_migration, migration_skip


class FakeRemote:
    def __init__(self):
        self.files = {migration_skip.V50_MARKER: data_migration.marker_bytes()}
        self.metadata = {"com.apple.migration.plist"}
        self.links = set()
        self.commands = []
        self.writes = []
        self.mounted = False

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return ("/dev/md0 on / (apfs)\n"
                    + (f"{migration_skip.DATA_DEVICE} on {migration_skip.DATA_MOUNT} (apfs)\n"
                       if self.mounted else ""))
        if command == f"/sbin/mount_apfs {migration_skip.DATA_DEVICE} {migration_skip.DATA_MOUNT}":
            self.mounted = True
            return ""
        if command == f"/usr/local/bin/xr26_fastcopy --umount {migration_skip.DATA_MOUNT}":
            self.mounted = False
            return ""
        if command == f"/sbin/fsck_apfs -q -y {migration_skip.DATA_DEVICE}":
            return ""
        if command.startswith("[ -d ") and " && [ ! -L " in command:
            path = command[len("[ -d "):].split(" ]", 1)[0]
            if command != f"[ -d {path} ] && [ ! -L {path} ]":
                raise AssertionError(command)
            if path in self.links:
                raise RuntimeError("symlinked parent")
            return ""
        if command.startswith("if [ -L "):
            path = re.search(r"^if \[ -L ([^ ]+) \]", command).group(1)
            return "LINK\n" if path in self.links else ("FILE\n" if path in self.files else "ABSENT\n")
        if command.startswith("/bin/cat > "):
            path = command[len("/bin/cat > "):]
            self.files[path] = data
            self.writes.append(path)
            return ""
        if command.startswith("/bin/mv "):
            _, source, target = command.split()
            self.files[target] = self.files.pop(source)
            self.writes.append(target)
            return ""
        if command.startswith("/usr/sbin/mtree -e -p "):
            name = data.decode().splitlines()[1].strip().split()[0]
            return "" if name in self.metadata else name + " changed\n"
        if command.startswith("/usr/sbin/mtree -U -e -p "):
            name = data.decode().splitlines()[1].strip().split()[0]
            self.metadata.add(name)
            return ""
        raise AssertionError(f"Unexpected remote command: {command}")

    def run_bytes(self, command, timeout=60):
        if not command.startswith("/bin/cat "):
            raise AssertionError(command)
        return self.files[command[len("/bin/cat "):]]


class MigrationSkipTests(unittest.TestCase):
    def setUp(self):
        self.remote = FakeRemote()
        self.identity = patch.object(migration_skip, "verify_identity")
        self.layout = patch.object(migration_skip, "_layout", return_value=(
            {"Data": "/dev/disk1s2", "XR26-Data": migration_skip.DATA_DEVICE}, {}))
        self.role = patch.object(data_migration, "_data_role", return_value=(
            {"slot": 12, "name": "XR26-Data", "role": 0x40, "unencrypted": True},
            "live_apfs_scan"))
        for item in (self.identity, self.layout, self.role):
            item.start()
            self.addCleanup(item.stop)

    def run_stage(self, **kwargs):
        return migration_skip.stage(self.remote, 123, **kwargs)

    def test_payload_matches_reviewed_generic_v51_snapshot(self):
        payload = migration_skip.marker_bytes()
        self.assertEqual(len(payload), 72)
        self.assertEqual(hashlib.sha256(payload).hexdigest(), migration_skip.SPRINGBOARD_SHA256)
        self.assertEqual(plistlib.loads(payload), {"lastBuildVersion": "23A355"})

    def test_dry_run_does_not_mount_or_write(self):
        result = self.run_stage()
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["device_write_performed"])
        self.assertNotIn(f"/sbin/mount_apfs {migration_skip.DATA_DEVICE} {migration_skip.DATA_MOUNT}",
                         self.remote.commands)

    def test_creates_only_springboard_marker_with_readback(self):
        original = self.remote.files[migration_skip.V50_MARKER]
        result = self.run_stage(execute=True)
        self.assertEqual(self.remote.files[migration_skip.V50_MARKER], original)
        self.assertEqual(self.remote.files[migration_skip.SPRINGBOARD_MARKER],
                         migration_skip.marker_bytes())
        self.assertEqual(self.remote.writes, [migration_skip.STAGING,
                                              migration_skip.SPRINGBOARD_MARKER])
        self.assertTrue(result["readback_verified"])
        self.assertTrue(result["device_write_performed"])
        self.assertFalse(self.remote.mounted)

    def test_reuses_known_marker_without_rewriting(self):
        self.remote.files[migration_skip.SPRINGBOARD_MARKER] = migration_skip.marker_bytes()
        self.remote.metadata.add("com.apple.springboard.datamigrator.plist")
        result = self.run_stage(execute=True)
        self.assertTrue(result["reused"])
        self.assertFalse(result["device_write_performed"])
        self.assertEqual(self.remote.writes, [])

    def test_unknown_existing_marker_is_preserved(self):
        self.remote.files[migration_skip.SPRINGBOARD_MARKER] = b"unexpected"
        with self.assertRaisesRegex(ValueError, "differs; preserved"):
            self.run_stage(execute=True)
        self.assertEqual(self.remote.files[migration_skip.SPRINGBOARD_MARKER], b"unexpected")
        self.assertEqual(self.remote.writes, [])
        self.assertFalse(self.remote.mounted)

    def test_missing_or_changed_v50_marker_blocks_before_write(self):
        for value in (None, b"wrong"):
            remote = FakeRemote()
            if value is None:
                del remote.files[migration_skip.V50_MARKER]
            else:
                remote.files[migration_skip.V50_MARKER] = value
            self.remote = remote
            with self.assertRaises(ValueError):
                self.run_stage(execute=True)
            self.assertEqual(remote.writes, [])
            self.assertFalse(remote.mounted)

    def test_interrupted_exact_stage_resumes_and_unknown_stage_stops(self):
        self.remote.files[migration_skip.STAGING] = migration_skip.marker_bytes()
        result = self.run_stage(execute=True)
        self.assertTrue(result["device_write_performed"])
        self.assertNotIn(migration_skip.STAGING, self.remote.files)
        remote = FakeRemote()
        remote.files[migration_skip.STAGING] = b"unknown"
        self.remote = remote
        with self.assertRaisesRegex(ValueError, "Unknown SpringBoard marker staging"):
            self.run_stage(execute=True)
        self.assertEqual(remote.writes, [])


if __name__ == "__main__":
    unittest.main()
