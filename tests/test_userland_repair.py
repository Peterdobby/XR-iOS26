"""The repair path must reuse the installed system and stop on partial errors."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import userland_repair
from xr26_inspector.config import load, save


class Remote:
    def __init__(self):
        self.commands = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def run(self, command, **_):
        self.commands.append(command)
        if command == "/sbin/mount":
            return "/dev/md0 on / (apfs, read-only)\n"
        return ""


class UserlandRepairTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.workspace = self.root / "xr26-inspector"
        self.config = {"workspace": str(self.root)}
        self.key = self.root / "ssh-key"
        self.ipsw = self.root / "ipsw"
        self.img4 = self.root / "img4"
        for path in (self.key, self.ipsw, self.img4):
            path.write_text("fixture")
        self.hashes = {"xr": "a", "ipad": "b", "phone": "c"}
        save(self.workspace / "make-custom.json", {
            "offline_prepared": True, "boot_candidates_ready": True,
            "ipsw_sha256": self.hashes})
        save(self.workspace / "source-disk-bundle/readback.json", {
            "input_ipsw_sha256": self.hashes})
        save(self.workspace / "live-role-plan/data-role-live-plan.json", {
            "blocks": {"Data": {"slot": 2}, "XR26-Data": {"slot": 12}}})

    def mocks(self, remote):
        from contextlib import ExitStack
        stack = ExitStack()
        stack.enter_context(patch.object(userland_repair.boot_transport, "validate_maintenance",
                                         return_value={"target": {"ECID": 123}}))
        stack.enter_context(patch.object(userland_repair.system_deploy, "USBRemote", return_value=remote))
        stack.enter_context(patch.object(userland_repair.system_deploy, "_layout",
                                         return_value=({"XR26-System": "/dev/disk1s9"}, {})))
        refresh = stack.enter_context(patch.object(userland_repair.disk_ssh,
            "refresh_existing_disk_candidate", return_value={"disk_ssh_binaries": {
                "bin/sh": str(self.root / "sh"),
                "usr/local/bin/dropbear": str(self.root / "dropbear"),
                "usr/local/bin/dropbearkey": str(self.root / "dropbearkey")}}))
        layout = stack.enter_context(patch.object(userland_repair.data_prepare,
            "repair_existing_layout", return_value={"device_write_performed": True,
                                                       "data_bootstrap_layout": {"changed": ["keybags"]}}))
        migration = stack.enter_context(patch.object(userland_repair.data_migration, "stage",
            return_value={"device_write_performed": True, "readback_verified": True}))
        ssh = stack.enter_context(patch.object(userland_repair.disk_ssh, "stage",
            return_value={"ready": True, "files_written": ["bin/sh"], "host_key_secret_exported": False}))
        return stack, refresh, layout, migration, ssh

    def test_default_plan_does_not_change_host_or_device(self):
        remote = Remote()
        stack, refresh, layout, migration, ssh = self.mocks(remote)
        with stack:
            result = userland_repair.repair(self.config, self.key, self.ipsw, self.img4)
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["device_write_performed"])
        refresh.assert_not_called()
        layout.assert_not_called()
        migration.assert_not_called()
        ssh.assert_not_called()
        self.assertEqual(remote.commands, [])

    def test_execute_repairs_data_layout_before_marker_and_disk_ssh(self):
        remote = Remote()
        stack, refresh, layout, migration, ssh = self.mocks(remote)
        order = []
        layout.side_effect = lambda *_, **__: (order.append("layout") or
            {"device_write_performed": True, "data_bootstrap_layout": {"changed": ["keybags"]}})
        migration.side_effect = lambda *_, **__: (order.append("migration") or
            {"device_write_performed": True, "readback_verified": True})
        with stack:
            result = userland_repair.repair(self.config, self.key, self.ipsw, self.img4,
                                            execute=True)
        self.assertTrue(result["completed"])
        self.assertTrue(result["ticket_refresh_required"])
        self.assertFalse(result["system_images_reuploaded"])
        self.assertFalse(result["data_role_modified"])
        self.assertEqual(order, ["layout", "migration"])
        layout.assert_called_once_with(remote, 123, execute=True)
        migration.assert_called_once_with(remote, 123, execute=True, known_record={
            "Data": {"slot": 2}, "XR26-Data": {"slot": 12}})
        ssh.assert_called_once()
        self.assertEqual(remote.commands, ["/sbin/mount", "/sbin/mount_apfs /dev/disk1s9 /mnt9",
            "/usr/local/bin/xr26_fastcopy --umount /mnt9", "/sbin/fsck_apfs -q -y /dev/disk1s9"])
        saved = load(self.workspace / "userland-repair-state.json")
        self.assertTrue(saved["completed"])
        refresh.assert_called_once_with(self.workspace, self.ipsw, self.img4)

    def test_ssh_stage_failure_still_unmounts_system(self):
        remote = Remote()
        stack, _, _, _, ssh = self.mocks(remote)
        ssh.side_effect = RuntimeError("Host key failure")
        with stack, self.assertRaisesRegex(RuntimeError, "Host key failure"):
            userland_repair.repair(self.config, self.key, self.ipsw, self.img4, execute=True)
        self.assertIn("/usr/local/bin/xr26_fastcopy --umount /mnt9", remote.commands)
        self.assertNotIn("/sbin/fsck_apfs -q -y /dev/disk1s9", remote.commands)

    def test_migration_failure_stops_before_system_mount(self):
        remote = Remote()
        stack, _, layout, migration, ssh = self.mocks(remote)
        migration.side_effect = RuntimeError("Migration marker mismatch")
        with stack, self.assertRaisesRegex(RuntimeError, "Migration marker mismatch"):
            userland_repair.repair(self.config, self.key, self.ipsw, self.img4, execute=True)
        ssh.assert_not_called()
        layout.assert_called_once_with(remote, 123, execute=True)
        self.assertEqual(remote.commands, [])

    def test_source_firmware_mismatch_stops_before_refresh(self):
        save(self.workspace / "source-disk-bundle/readback.json", {
            "input_ipsw_sha256": {**self.hashes, "phone": "changed"}})
        remote = Remote()
        stack, refresh, layout, _, _ = self.mocks(remote)
        with stack, self.assertRaisesRegex(ValueError, "does not match"):
            userland_repair.repair(self.config, self.key, self.ipsw, self.img4, execute=True)
        refresh.assert_not_called()
        layout.assert_not_called()
        self.assertEqual(remote.commands, [])
