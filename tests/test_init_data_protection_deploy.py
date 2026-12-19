"""The one-boot stub must preserve and restore the exact stock symlink."""
from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import init_data_protection_deploy as deploy


class Remote:
    def __init__(self, stock: bytes):
        self.files = {deploy.SEPUTIL: stock}
        self.links = {deploy.TARGET: "seputil"}
        self.mounts = "/dev/disk1s9 on /mnt9 (apfs, local, nosuid, journaled)\n"
        self.commands = []
        self.parent_symlink = False
        self.metadata_bad = False

    def _kind(self, path):
        return "LINK" if path in self.links else "FILE" if path in self.files else "ABSENT"

    def _bytes(self, path):
        if path in self.links:
            path = deploy.PARENT + "/" + self.links[path]
        return self.files[path]

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        if command.startswith("for p in "):
            if self.parent_symlink or deploy.SEPUTIL in self.links:
                raise RuntimeError("symlinked parent")
            return ""
        if command == f"[ -d {deploy.PARENT} ]":
            return ""
        if command.startswith("if [ -L "):
            path = command.split("if [ -L ", 1)[1].split(" ]", 1)[0]
            return self._kind(path)
        if command.startswith("/bin/cat > "):
            self.files[command[len("/bin/cat > "):]] = data
            return ""
        if command.startswith("/bin/ln -s seputil "):
            self.links[command[len("/bin/ln -s seputil "):]] = "seputil"
            return ""
        if command.startswith("/bin/mv "):
            source, target = command[len("/bin/mv "):].split(" ")
            self.files.pop(target, None)
            self.links.pop(target, None)
            if source in self.files:
                self.files[target] = self.files.pop(source)
            else:
                self.links[target] = self.links.pop(source)
            return ""
        if command.startswith("/usr/sbin/mtree -e -p "):
            line = data.decode().splitlines()[1]
            name = line.strip().split(" ", 1)[0]
            path = deploy.PARENT + "/" + name
            if "type=link" in line:
                return "" if self.links.get(path) == "seputil" else "link_ref differs"
            return ". changed" if self.metadata_bad else ""
        if command.startswith("/usr/sbin/mtree -U -e -p "):
            self.metadata_bad = False
            return ""
        raise AssertionError(command)

    def run_bytes(self, command, **_):
        self.commands.append(command)
        if command.startswith("/bin/cat "):
            return self._bytes(command[len("/bin/cat "):])
        raise AssertionError(command)


class DeployTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stock = b"reviewed stock seputil"
        self.stub_bytes = b"signed source-built stub"
        self.stock_hash = hashlib.sha256(self.stock).hexdigest()
        self.stub_hash = hashlib.sha256(self.stub_bytes).hexdigest()
        self.stub = self.root / "init_data_protection"
        self.stub.write_bytes(self.stub_bytes)
        self.tc = self.root / "RestoreTrustCache.bin"
        self.tc.write_bytes(b"test trustcache")
        self.remote = Remote(self.stock)

    def stage(self):
        details = subprocess.CompletedProcess([], 0, b"", b"Identifier=com.apple.seputil\n")
        with patch.object(deploy, "STOCK_SHA256", self.stock_hash), patch.object(
                deploy, "verify_identity"), patch.object(
                deploy, "_layout", return_value=({"XR26-System": deploy.DEVICE}, {})), patch.object(
                deploy, "missing_cdhashes", return_value=[]), patch.object(
                deploy.subprocess, "run", return_value=details):
            return deploy.stage(self.remote, 0x123, self.stub, self.tc)

    def restore(self):
        with patch.object(deploy, "STOCK_SHA256", self.stock_hash), patch.object(
                deploy, "verify_identity"), patch.object(
                deploy, "_layout", return_value=({"XR26-System": deploy.DEVICE}, {})):
            return deploy.restore_stock(self.remote, 0x123, self.stub_hash)

    def writes(self):
        return [command for command in self.remote.commands if command.startswith(("/bin/cat > ", "/bin/ln -s ", "/bin/mv "))]

    def test_stage_preserves_stock_link_and_is_idempotent(self):
        first = self.stage()
        self.assertTrue(first["ready"])
        self.assertEqual(first["files_written"], ["usr/libexec/init_data_protection.orig",
                                                   "usr/libexec/init_data_protection"])
        self.assertEqual(self.remote.links[deploy.BACKUP], "seputil")
        self.assertNotIn(deploy.TARGET, self.remote.links)
        self.assertEqual(self.remote.files[deploy.TARGET], self.stub_bytes)
        self.assertEqual(self.remote.files[deploy.SEPUTIL], self.stock)
        self.assertNotIn(deploy.STAGING, self.remote.files)
        self.remote.commands.clear()
        second = self.stage()
        self.assertFalse(second["device_write_performed"])
        self.assertEqual(self.writes(), [])

    def test_restore_original_relative_link_and_idempotence(self):
        self.stage()
        restored = self.restore()
        self.assertTrue(restored["stock_restored"])
        self.assertTrue(restored["device_write_performed"])
        self.assertEqual(self.remote.links[deploy.TARGET], "seputil")
        self.assertEqual(self.remote.links[deploy.BACKUP], "seputil")
        self.assertNotIn(deploy.TARGET, self.remote.files)
        self.remote.commands.clear()
        self.assertFalse(self.restore()["device_write_performed"])
        self.assertEqual(self.writes(), [])

    def test_wrong_symlink_target_rejected_before_write(self):
        self.remote.links[deploy.TARGET] = "other"
        with self.assertRaisesRegex(ValueError, "point exactly"):
            self.stage()
        self.assertEqual(self.writes(), [])

    def test_symlinked_seputil_or_unknown_seputil_rejected(self):
        self.remote.files.pop(deploy.SEPUTIL)
        self.remote.links[deploy.SEPUTIL] = "other"
        with self.assertRaisesRegex(RuntimeError, "symlink"):
            self.stage()
        self.assertEqual(self.writes(), [])
        self.remote.links.pop(deploy.SEPUTIL)
        self.remote.files[deploy.SEPUTIL] = b"unknown"
        with self.assertRaisesRegex(ValueError, "seputil"):
            self.stage()
        self.assertEqual(self.writes(), [])

    def test_unknown_target_and_backup_are_preserved(self):
        self.remote.links.pop(deploy.TARGET)
        self.remote.files[deploy.TARGET] = b"unknown"
        with self.assertRaisesRegex(ValueError, "unknown"):
            self.stage()
        self.assertEqual(self.writes(), [])
        self.remote.files.pop(deploy.TARGET)
        self.remote.links[deploy.TARGET] = "seputil"
        self.remote.links[deploy.BACKUP] = "other"
        with self.assertRaisesRegex(ValueError, "point exactly"):
            self.stage()
        self.assertEqual(self.writes(), [])

    def test_stub_without_stock_link_backup_is_rejected(self):
        self.remote.links.pop(deploy.TARGET)
        self.remote.files[deploy.TARGET] = self.stub_bytes
        with self.assertRaisesRegex(ValueError, "no verified stock link backup"):
            self.stage()
        self.assertEqual(self.writes(), [])

    def test_wrong_mount_or_symlinked_parent_stops_before_write(self):
        for mount in ("", "/dev/disk1s10 on /mnt9 (apfs, local)\n",
                      "/dev/disk1s9 on /mnt9 (apfs, local, read-only)\n",
                      "/dev/disk1s9 on /mnt9 (apfs, local)\n"
                      "/dev/disk1s12 on /mnt10 (apfs, local)\n"):
            with self.subTest(mount=mount):
                self.remote.mounts = mount
                with self.assertRaisesRegex(ValueError, "writable"):
                    self.stage()
                self.assertEqual(self.writes(), [])
        self.remote.mounts = "/dev/disk1s9 on /mnt9 (apfs, local)\n"
        self.remote.parent_symlink = True
        with self.assertRaisesRegex(RuntimeError, "symlink"):
            self.stage()
        self.assertEqual(self.writes(), [])

    def test_wrong_identifier_or_trustcache_stops_before_contact(self):
        wrong = subprocess.CompletedProcess([], 0, b"", b"Identifier=com.example.wrong\n")
        with patch.object(deploy.subprocess, "run", return_value=wrong):
            with self.assertRaisesRegex(ValueError, "identifier"):
                deploy.stage(self.remote, 0x123, self.stub, self.tc)
        self.assertEqual(self.remote.commands, [])
        right = subprocess.CompletedProcess([], 0, b"", b"Identifier=com.apple.seputil\n")
        with patch.object(deploy.subprocess, "run", return_value=right), patch.object(
                deploy, "missing_cdhashes", return_value=["init_data_protection"]):
            with self.assertRaisesRegex(ValueError, "TrustCache"):
                deploy.stage(self.remote, 0x123, self.stub, self.tc)
        self.assertEqual(self.remote.commands, [])

    def test_interrupted_matching_stub_stage_resumes(self):
        self.remote.links[deploy.BACKUP] = "seputil"
        self.remote.files[deploy.STAGING] = self.stub_bytes
        result = self.stage()
        self.assertTrue(result["device_write_performed"])
        self.assertEqual(self.remote.files[deploy.TARGET], self.stub_bytes)
        self.assertNotIn(deploy.STAGING, self.remote.files)
        self.assertFalse(any(command.startswith("/bin/cat > ") for command in self.writes()))

    def test_unknown_stub_staging_is_preserved(self):
        self.remote.links[deploy.BACKUP] = "seputil"
        self.remote.files[deploy.STAGING] = b"unknown"
        with self.assertRaisesRegex(ValueError, "Unknown interrupted staging"):
            self.stage()
        self.assertEqual(self.remote.links[deploy.TARGET], "seputil")
        self.assertEqual(self.remote.files[deploy.STAGING], b"unknown")

    def test_interrupted_restore_link_stage_resumes(self):
        self.stage()
        self.remote.links[deploy.LINK_STAGING] = "seputil"
        result = self.restore()
        self.assertTrue(result["device_write_performed"])
        self.assertEqual(self.remote.links[deploy.TARGET], "seputil")
        self.assertNotIn(deploy.LINK_STAGING, self.remote.links)

    def test_restore_rejects_unknown_target_or_backup_link(self):
        self.stage()
        self.remote.files[deploy.TARGET] = b"unknown"
        with self.assertRaisesRegex(ValueError, "unknown"):
            self.restore()
        self.remote.files[deploy.TARGET] = self.stub_bytes
        self.remote.links[deploy.BACKUP] = "other"
        with self.assertRaisesRegex(ValueError, "point exactly"):
            self.restore()
