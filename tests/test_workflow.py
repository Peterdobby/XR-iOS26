import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import workflow
from xr26_inspector.config import save


class FakeRemote:
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = {"workspace": str(self.root)}
        save(self.root / "xr26-inspector/make-custom.json", {
            "offline_prepared": True,
            "ipsw_sha256": {"xr": "a", "ipad": "b", "phone": "c"},
            "images": {"phone-os": "main", "ipad-system": "sys", "phone-app": "app"},
        })

    def test_flash_dry_run_never_connects_to_device(self):
        with patch.object(workflow, "audit", return_value={
                "xr": {"sha256": "a"}, "ipad": {"sha256": "b"}, "phone": {"sha256": "c"}}), patch.object(workflow.boot_transport, "validate_maintenance", return_value={
                "target": {"ECID": 123}}), patch.object(workflow.boot_transport, "validate_disk"), patch.object(
                workflow.system_plan, "plan_images", return_value={"target_volumes": {}}), patch.object(
                workflow, "built_inputs", return_value={}), patch.object(
                workflow.ramdisk_deploy, "deploy_fixes", return_value={"complete": True, "total_files": 218}), patch.object(
                workflow.system_deploy, "USBRemote") as remote:
            result = workflow.flash(self.config, loader=Path("loader"), irecovery=Path("irecovery"),
                                    ssh_key=Path("key"))
        self.assertEqual(result["planned_files"], 218)
        self.assertFalse(result["device_write_performed"])
        remote.assert_not_called()

    def test_flash_execute_orders_stages_and_saves_checkpoint(self):
        order = []
        def step(name, result=None):
            def call(*_, **__):
                order.append(name)
                return result or {}
            return call
        fake = FakeRemote()
        with patch.object(workflow, "audit", return_value={
                "xr": {"sha256": "a"}, "ipad": {"sha256": "b"}, "phone": {"sha256": "c"}}), patch.object(workflow.boot_transport, "validate_maintenance", return_value={
                "target": {"ECID": 123}}), patch.object(workflow.boot_transport, "validate_disk"), patch.object(
                workflow.system_plan, "plan_images", return_value={"target_volumes": {}}), patch.object(
                workflow, "built_inputs", return_value={}), patch.object(
                workflow.ramdisk_deploy, "deploy_fixes", side_effect=[
                    {"complete": True, "total_files": 218}, {}]), patch.object(
                workflow.system_deploy, "USBRemote", return_value=fake), patch.object(
                workflow.role_apply, "verify_identity", side_effect=step("identity")), patch.object(
                workflow.system_deploy, "populate", side_effect=step("volumes")), patch.object(
                workflow.data_prepare, "prepare", side_effect=step("data")), patch.object(
                workflow.preboot_prepare, "prepare", side_effect=step("preboot")), patch.object(
                workflow.role_apply, "apply", side_effect=step("roles")):
            result = workflow.flash(self.config, loader=Path("loader"), irecovery=Path("irecovery"),
                                    ssh_key=Path("key"), execute=True, maintenance_ready=True)
        self.assertEqual(order, ["identity", "volumes", "data", "preboot", "roles"])
        self.assertTrue(result["awaiting_pwned_dfu_for_disk_boot"])
        self.assertTrue((self.root / "xr26-inspector/flash-state.json").exists())

    def test_source_bundle_firmware_must_match_selected_ipsws(self):
        bundle = self.root / "source-bundle"
        hashes = {"xr": "a" * 64, "ipad": "b" * 64, "phone": "c" * 64}
        save(bundle / "readback.json", {"iboot": {"source": {"input_ipsw_sha256": hashes["xr"]}},
                                        "firmware": [{"input_ipsw_sha256": hashes["ipad"]}]})
        workflow._verify_bundle_firmware(bundle, hashes)
        with self.assertRaisesRegex(ValueError, "固件来源"):
            workflow._verify_bundle_firmware(bundle, dict(hashes, ipad="d" * 64))


if __name__ == "__main__":
    unittest.main()
