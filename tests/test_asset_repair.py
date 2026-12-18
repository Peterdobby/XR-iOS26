"""Repaired data assets are staged and deployed as an explicit delta."""
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import asset_repair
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


class AssetRepairTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = self.root / "xr26-inspector"
        self.key = self.root / "key"
        self.config = {"workspace": str(self.root),
                       "ipad": str(self.root / "ipad.ipsw"), "phone": str(self.root / "phone.ipsw")}
        save(self.workspace / "make-custom.json", {"offline_prepared": True,
            "boot_candidates_ready": True, "images": {"ipad-os": str(self.root / "ipad.dmg"),
                                                         "phone-os": str(self.root / "phone.dmg")}})
        save(self.workspace / "h11_stage/manifest.json", {"image_provenance": {
            "manifest_sha384_verified": True, "image": str(self.root / "ipad.dmg")}, "files": []})

    def test_local_delta_is_saved_for_interrupted_device_deployment(self):
        row = ["System/Library/Extensions/AGXMetalA12.bundle/Info.plist", 40, "a" * 64]
        with patch.object(asset_repair.image_mount, "mounted_os", side_effect=[
                nullcontext(self.root), nullcontext(self.root), nullcontext(self.root), nullcontext(self.root)]), patch.object(
                asset_repair.asset_stage, "stage_metal_bundle_delta", side_effect=[
                    {"new_files": [row]}, {"new_files": []}]), patch.object(
                asset_repair.timing_assets, "stage_source", return_value={"manifest": {"files": [
                    ["System/Library/EventTimingProfiles/N841.Touch.plist", 165, "b" * 64]]}}):
            first = asset_repair.prepare_local(self.config)
            second = asset_repair.prepare_local(self.config)
        self.assertEqual(first["gpu_files"], [row])
        self.assertEqual(second["gpu_files"], [row])
        self.assertEqual(load(self.workspace / "asset-repair-plan.json")["gpu_files"], [row])
        self.assertFalse(second["system_image_reuploaded"])

    def test_execute_writes_only_delta_and_timing_then_unmounts(self):
        remote = Remote()
        plan = {"gpu_files": [["System/Library/Extensions/AGXMetalA12.bundle/Info.plist", 40, "a" * 64]],
                "timing_files": [["System/Library/EventTimingProfiles/N841.Touch.plist", 165, "b" * 64]]}
        with patch.object(asset_repair, "prepare_local", return_value=plan), patch.object(
                asset_repair.boot_transport, "validate_maintenance", return_value={"target": {"ECID": 123}}), patch.object(
                asset_repair.system_deploy, "USBRemote", return_value=remote), patch.object(
                asset_repair.system_deploy, "_layout", return_value=({"XR26-System": "/dev/disk1s9"}, {})), patch.object(
                asset_repair, "verify_identity"), patch.object(
                asset_repair.asset_delta_deploy, "stage", return_value={"files_written": ["Info.plist"]}) as gpu, patch.object(
                asset_repair.timing_assets, "deploy", return_value={"files_written": ["N841.Touch.plist"]}) as timing:
            result = asset_repair.repair(self.config, self.key, execute=True)
        gpu.assert_called_once_with(remote, 123, self.workspace / "h11_stage", plan["gpu_files"])
        timing.assert_called_once_with(remote, 123, self.workspace / "timing_stage")
        self.assertEqual(remote.commands, ["/sbin/mount", "/sbin/mount_apfs /dev/disk1s9 /mnt9",
            "/usr/local/bin/xr26_fastcopy --umount /mnt9", "/sbin/fsck_apfs -q -y /dev/disk1s9"])
        self.assertTrue(result["completed"])
        self.assertTrue(result["device_write_performed"])

    def test_failed_delta_preserves_mount_cleanup_and_does_not_start_timing(self):
        remote = Remote()
        with patch.object(asset_repair, "prepare_local", return_value={"gpu_files": [], "timing_files": []}), patch.object(
                asset_repair.boot_transport, "validate_maintenance", return_value={"target": {"ECID": 123}}), patch.object(
                asset_repair.system_deploy, "USBRemote", return_value=remote), patch.object(
                asset_repair.system_deploy, "_layout", return_value=({"XR26-System": "/dev/disk1s9"}, {})), patch.object(
                asset_repair, "verify_identity"), patch.object(
                asset_repair.asset_delta_deploy, "stage", side_effect=RuntimeError("asset mismatch")), patch.object(
                asset_repair.timing_assets, "deploy", side_effect=AssertionError("Should not deploy timing")):
            with self.assertRaisesRegex(RuntimeError, "asset mismatch"):
                asset_repair.repair(self.config, self.key, execute=True)
        self.assertIn("/usr/local/bin/xr26_fastcopy --umount /mnt9", remote.commands)
