"""Guarded keybagd replacement preserves the installed stock executable."""
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import keybagd_deploy


class Remote:
    def __init__(self, stock: bytes):
        self.files = {keybagd_deploy.TARGET: stock}
        self.mounts = "/dev/md0 on / (apfs, local, read-only)\n"
        self.mounts += "/dev/disk1s9 on /mnt9 (apfs, local, nosuid, journaled)\n"
        self.commands = []
        self.symlink = False
        self.bad_metadata = False

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        if command.startswith("for p in "):
            if self.symlink:
                raise RuntimeError("symlinked keybagd target")
            return ""
        if command == f"[ -d {keybagd_deploy.PARENT} ]":
            return ""
        if command.startswith("[ -f "):
            target = command.split("[ -f ", 1)[1].split(" ]", 1)[0]
            return "YES" if target in self.files else "NO"
        if command.startswith("/bin/cat > "):
            target = command[len("/bin/cat > "):]
            self.files[target] = data
            return ""
        if command.startswith("/usr/sbin/mtree -U -e -p "):
            return ""
        if command.startswith("/usr/sbin/mtree -e -p "):
            return ". changed" if self.bad_metadata else ""
        raise AssertionError(f"Unexpected command: {command}")

    def run_bytes(self, command, **_):
        self.commands.append(command)
        if command.startswith("/bin/cat "):
            return self.files[command[len("/bin/cat "):]]
        raise AssertionError(command)


class KeybagdDeployTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stock = b"reviewed-stock-keybagd"
        self.patched_bytes = b"signed-patched-keybagd"
        self.stock_hash = hashlib.sha256(self.stock).hexdigest()
        self.patched = self.root / "keybagd.patched"
        self.patched.write_bytes(self.patched_bytes)
        self.tc = self.root / "RestoreTrustCache.bin"
        self.tc.write_bytes(b"test trustcache")
        self.remote = Remote(self.stock)

    def run_stage(self):
        with patch.object(keybagd_deploy, "verify_identity"), patch.object(
                keybagd_deploy, "_layout", return_value=({"XR26-System": "/dev/disk1s9"}, {})), patch.object(
                keybagd_deploy, "missing_cdhashes", return_value=[]), patch.object(
                keybagd_deploy.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            return keybagd_deploy.stage(self.remote, 123, self.patched, self.stock_hash, self.tc)

    def writes(self):
        return [command for command in self.remote.commands if command.startswith("/bin/cat > ")]

    def test_first_stage_backs_up_stock_then_writes_signed_repair(self):
        result = self.run_stage()
        self.assertTrue(result["ready"])
        self.assertTrue(result["backup_verified"])
        self.assertEqual(result["files_written"], ["usr/libexec/keybagd.orig", "usr/libexec/keybagd"])
        self.assertEqual(self.remote.files[keybagd_deploy.BACKUP], self.stock)
        self.assertEqual(self.remote.files[keybagd_deploy.TARGET], self.patched_bytes)
        self.assertEqual(self.writes(), [f"/bin/cat > {keybagd_deploy.BACKUP}",
                                          f"/bin/cat > {keybagd_deploy.TARGET}"])

    def test_second_stage_verifies_both_files_without_rewriting(self):
        self.run_stage()
        self.remote.commands.clear()
        result = self.run_stage()
        self.assertFalse(result["device_write_performed"])
        self.assertEqual(result["files_written"], [])
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.remote.files[keybagd_deploy.BACKUP], self.stock)

    def test_unknown_installed_binary_is_preserved(self):
        self.remote.files[keybagd_deploy.TARGET] = b"unknown"
        with self.assertRaisesRegex(ValueError, "preserved"):
            self.run_stage()
        self.assertEqual(self.writes(), [])
        self.assertNotIn(keybagd_deploy.BACKUP, self.remote.files)

    def test_unknown_existing_backup_is_preserved(self):
        self.remote.files[keybagd_deploy.BACKUP] = b"unknown backup"
        with self.assertRaisesRegex(ValueError, "keybagd.orig"):
            self.run_stage()
        self.assertEqual(self.writes(), [])

    def test_patched_target_without_stock_backup_is_rejected(self):
        self.remote.files[keybagd_deploy.TARGET] = self.patched_bytes
        with self.assertRaisesRegex(ValueError, "no verified stock backup"):
            self.run_stage()
        self.assertEqual(self.writes(), [])

    def test_missing_target_and_symlink_are_rejected_before_write(self):
        del self.remote.files[keybagd_deploy.TARGET]
        with self.assertRaises(FileNotFoundError):
            self.run_stage()
        self.assertEqual(self.writes(), [])
        self.remote.files[keybagd_deploy.TARGET] = self.stock
        self.remote.symlink = True
        with self.assertRaisesRegex(RuntimeError, "symlink"):
            self.run_stage()
        self.assertEqual(self.writes(), [])

    def test_wrong_or_readonly_system_mount_is_rejected(self):
        for mounts in ("/dev/disk1s9 on /mnt9 (apfs, local, nosuid, read-only)\n",
                       "/dev/disk1s10 on /mnt9 (apfs, local)\n", ""):
            with self.subTest(mounts=mounts):
                self.remote.mounts = mounts
                with self.assertRaisesRegex(ValueError, "writable"):
                    self.run_stage()
                self.assertEqual(self.writes(), [])

    def test_missing_trustcache_entry_blocks_before_device_contact(self):
        with patch.object(keybagd_deploy, "missing_cdhashes", return_value=["keybagd"]), patch.object(
                keybagd_deploy.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(ValueError, "TrustCache"):
                keybagd_deploy.stage(self.remote, 123, self.patched, self.stock_hash, self.tc)
        self.assertEqual(self.remote.commands, [])

    def test_invalid_signature_stops_before_device_contact(self):
        with patch.object(keybagd_deploy.subprocess, "run",
                          side_effect=subprocess.CalledProcessError(1, ["codesign"])):
            with self.assertRaises(subprocess.CalledProcessError):
                keybagd_deploy.stage(self.remote, 123, self.patched, self.stock_hash, self.tc)
        self.assertEqual(self.remote.commands, [])

    def test_readback_or_metadata_error_is_reported(self):
        self.remote.bad_metadata = True
        with self.assertRaisesRegex(ValueError, "metadata differs"):
            self.run_stage()
        self.assertEqual(self.remote.files[keybagd_deploy.BACKUP], self.stock)
