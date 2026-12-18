"""The launchd repair mounts only the expected Data volume and always cleans up."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import service_repair
from xr26_inspector.config import load


class Remote:
    def __init__(self, mounts="/dev/md0 on / (apfs, local, read-only)\n"):
        self.mounts = mounts
        self.commands = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def run(self, command, **_):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        return ""


class ServiceRepairTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = {"workspace": str(self.root)}
        self.key = self.root / "key"

    def run_repair(self, remote, *, execute):
        with patch.object(service_repair.boot_transport, "validate_maintenance",
                return_value={"target": {"ECID": 123}}), patch.object(
                service_repair.system_deploy, "USBRemote", return_value=remote), patch.object(
                service_repair.system_deploy, "_layout", return_value=({"XR26-Data": "/dev/disk1s12"}, {})), patch.object(
                service_repair, "verify_identity"), patch.object(
                service_repair.service_state, "reconcile", return_value={
                    "device_write_performed": execute, "files": {}}) as reconcile:
            result = service_repair.repair(self.config, self.key, execute=execute)
        return result, reconcile

    def test_preview_mounts_read_only_and_does_not_write_report(self):
        remote = Remote()
        result, reconcile = self.run_repair(remote, execute=False)
        reconcile.assert_called_once_with(remote, 123,
            self.root / "xr26-inspector/private/service-state-backups", execute=False)
        self.assertFalse(result["device_write_performed"])
        self.assertIn("/sbin/mount_apfs -o ro /dev/disk1s12 /mnt10", remote.commands)
        self.assertIn("/usr/local/bin/xr26_fastcopy --umount /mnt10", remote.commands)
        self.assertFalse(any("fsck_apfs" in command for command in remote.commands))
        self.assertFalse((self.root / "xr26-inspector/service-state-result.json").exists())

    def test_execute_mounts_rw_unmounts_fscks_and_records_result(self):
        remote = Remote()
        result, _ = self.run_repair(remote, execute=True)
        self.assertTrue(result["device_write_performed"])
        self.assertIn("/sbin/mount_apfs /dev/disk1s12 /mnt10", remote.commands)
        self.assertIn("/usr/local/bin/xr26_fastcopy --umount /mnt10", remote.commands)
        self.assertIn("/sbin/fsck_apfs -q -y /dev/disk1s12", remote.commands)
        self.assertTrue(load(self.root / "xr26-inspector/service-state-result.json")["device_write_performed"])

    def test_occupied_mountpoint_blocks_before_mounting(self):
        remote = Remote("/dev/md0 on / (apfs, local, read-only)\n"
                        "/dev/disk4s1 on /mnt10 (apfs, local)\n")
        with self.assertRaisesRegex(ValueError, "already mounted"):
            self.run_repair(remote, execute=True)
        self.assertFalse(any(command.startswith("/sbin/mount_apfs") for command in remote.commands))

    def test_failed_reconcile_still_unmounts(self):
        remote = Remote()
        with patch.object(service_repair.boot_transport, "validate_maintenance",
                return_value={"target": {"ECID": 123}}), patch.object(
                service_repair.system_deploy, "USBRemote", return_value=remote), patch.object(
                service_repair.system_deploy, "_layout", return_value=({"XR26-Data": "/dev/disk1s12"}, {})), patch.object(
                service_repair, "verify_identity"), patch.object(
                service_repair.service_state, "reconcile", side_effect=RuntimeError("bad state")):
            with self.assertRaisesRegex(RuntimeError, "bad state"):
                service_repair.repair(self.config, self.key, execute=True)
        self.assertIn("/usr/local/bin/xr26_fastcopy --umount /mnt10", remote.commands)
