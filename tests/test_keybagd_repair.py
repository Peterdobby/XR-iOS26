"""A signed keybagd repair can refresh the boot source without reflashing IPSWs."""
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import keybagd_repair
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
            return "/dev/md0 on / (apfs, local, read-only)\n"
        return ""


class KeybagdRepairTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "xr26-inspector"
        self.config = {"workspace": str(self.base), "phone": str(self.base / "phone.ipsw")}
        self.key = self.base / "key"
        self.ipsw = self.base / "ipsw"
        self.img4 = self.base / "img4"
        self.image = self.base / "phone.dmg"
        for path in (self.key, self.ipsw, self.img4, self.image, Path(self.config["phone"])):
            path.write_text("fixture")
        save(self.root / "make-custom.json", {"offline_prepared": True,
             "boot_candidates_ready": True, "images": {"phone-os": str(self.image)}})
        save(self.root / "overlays/build.json", {"image_provenance": {"manifest_sha384_verified": True}})

    def patches(self, remote):
        from contextlib import ExitStack
        stack = ExitStack()
        stack.enter_context(patch.object(keybagd_repair.boot_transport, "validate_maintenance",
                                         return_value={"target": {"ECID": 123}}))
        stack.enter_context(patch.object(keybagd_repair.image_mount, "mounted_os",
                                         return_value=nullcontext(self.base)))
        stack.enter_context(patch.object(keybagd_repair.keybagd_patch, "build", return_value={
            "file": {"sha256": "a" * 64, "cdhash": "b" * 40}}))
        refresh = stack.enter_context(patch.object(keybagd_repair.disk_ssh,
            "refresh_existing_disk_candidate", return_value={"reused": False}))
        stack.enter_context(patch.object(keybagd_repair, "missing_cdhashes", return_value=[]))
        stack.enter_context(patch.object(keybagd_repair.system_deploy, "USBRemote", return_value=remote))
        stack.enter_context(patch.object(keybagd_repair.system_deploy, "_layout",
                                         return_value=({"XR26-System": "/dev/disk1s9"}, {})))
        stack.enter_context(patch.object(keybagd_repair, "verify_identity"))
        staged = stack.enter_context(patch.object(keybagd_repair.keybagd_deploy, "stage",
            return_value={"device_write_performed": True, "files_written": ["usr/libexec/keybagd"]}))
        return stack, refresh, staged

    def test_plan_builds_only_offline_patch_without_device_contact(self):
        remote = Remote()
        stack, refresh, staged = self.patches(remote)
        with stack:
            result = keybagd_repair.repair(self.config, self.key, self.ipsw, self.img4)
        self.assertTrue(result["dry_run"])
        self.assertTrue(result["experimental"])
        self.assertFalse(result["device_write_performed"])
        refresh.assert_not_called()
        staged.assert_not_called()
        self.assertEqual(remote.commands, [])

    def test_execute_refreshes_tc_and_stages_with_stock_backup(self):
        remote = Remote()
        stack, refresh, staged = self.patches(remote)
        with stack:
            result = keybagd_repair.repair(self.config, self.key, self.ipsw, self.img4, execute=True)
        self.assertTrue(result["completed"])
        self.assertTrue(result["device_write_performed"])
        self.assertTrue(result["ticket_refresh_required"])
        self.assertFalse(result["system_images_reuploaded"])
        refresh.assert_called_once_with(self.root, self.ipsw, self.img4,
            additional_binaries={"keybagd": self.root / "keybagd/keybagd"})
        staged.assert_called_once_with(remote, 123, self.root / "keybagd/keybagd",
            keybagd_repair.keybagd_patch.STOCK_SHA256,
            self.root / "source-disk-bundle/RestoreTrustCache.bin")
        self.assertEqual(remote.commands, ["/sbin/mount", "/sbin/mount_apfs /dev/disk1s9 /mnt9",
            "/usr/local/bin/xr26_fastcopy --umount /mnt9", "/sbin/fsck_apfs -q -y /dev/disk1s9"])
        self.assertTrue(load(self.root / "keybagd-repair-state.json")["completed"])

    def test_stage_failure_unmounts_and_does_not_report_complete(self):
        remote = Remote()
        stack, _, staged = self.patches(remote)
        staged.side_effect = RuntimeError("device write failed")
        with stack, self.assertRaisesRegex(RuntimeError, "device write failed"):
            keybagd_repair.repair(self.config, self.key, self.ipsw, self.img4, execute=True)
        self.assertIn("/usr/local/bin/xr26_fastcopy --umount /mnt9", remote.commands)
        self.assertFalse(load(self.root / "keybagd-repair-state.json").get("completed", False))
