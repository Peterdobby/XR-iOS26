import hashlib
import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from xr26_inspector import source_boot


class SourceBootTests(unittest.TestCase):
    def test_audio_builder_inputs_are_extracted_from_xr_and_phone_ipsws(self):
        self.assertIn("KernelCache", source_boot.COMPONENTS["xr"])
        self.assertIn("KernelCache", source_boot.RAW["xr"])
        self.assertIn("AOP", source_boot.COMPONENTS["xr"])
        self.assertIn("AOP", source_boot.RAW["xr"])

    def test_selects_only_erase_identity(self):
        base = {"Info": {"DeviceClass": "n841ap", "Variant": "Customer Erase Install (IPSW)"}}
        identities = [base, {"Info": {"DeviceClass": "n841ap", "Variant": "Customer Upgrade Install (IPSW)"}}]
        self.assertIs(source_boot.selected_identity({"BuildIdentities": identities}, "n841ap"), base)
        with self.assertRaisesRegex(ValueError, "不唯一"):
            source_boot.selected_identity({"BuildIdentities": [base, base]}, "n841ap")

    def test_accepts_equivalent_a12_donor_boards(self):
        def identity(board, extra):
            return {"Info": {"DeviceClass": board, "Variant": "Customer Erase Install (IPSW)"},
                    "Manifest": {"KernelCache": {"Info": {"Path": "kernelcache"},
                                                   "Digest": b"same"}, "board-extra": extra}}
        selected = source_boot.selected_identity({"BuildIdentities": [identity("j210ap", b"a"),
                                                                         identity("j217ap", b"b")]},
                                                 source_boot.BOARD["ipad"], ("KernelCache",))
        self.assertEqual(selected["Info"]["DeviceClass"], "j210ap")

    def test_extract_manifest_digest_and_unpack_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ipsw = root / "xr.ipsw"
            raw = b"IM4P stock"
            manifest = {"ProductBuildVersion": "22H390", "BuildIdentities": [{
                "Info": {"DeviceClass": "n841ap", "Variant": "Customer Erase Install (IPSW)"},
                "Manifest": {"iBSS": {"Info": {"Path": "Firmware/dfu/iBSS.im4p"},
                                      "Digest": hashlib.sha384(raw).digest()}}}]}
            with zipfile.ZipFile(ipsw, "w") as archive:
                archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
                archive.writestr("Firmware/dfu/iBSS.im4p", raw)
            tool = root / "img4"
            tool.write_bytes(b"tool")
            def unpack(command, **_):
                Path(command[command.index("-o") + 1]).write_bytes(b"unpacked")
                return CompletedProcess(command, 0)
            with patch.dict(source_boot.COMPONENTS, {"xr": ("iBSS",)}, clear=True), patch.dict(
                    source_boot.RAW, {"xr": ("iBSS",)}, clear=True), patch.object(
                    source_boot.subprocess, "run", side_effect=unpack) as runner:
                first = source_boot.stage({"xr": str(ipsw)}, root / "out", tool, roles=("xr",))
                second = source_boot.stage({"xr": str(ipsw)}, root / "out", tool, roles=("xr",))
            self.assertTrue(first["stock_inputs_verified"])
            self.assertFalse(first["xr_compatible_boot_chain_built"])
            self.assertEqual(runner.call_count, 1)
            self.assertTrue(second["roles"]["xr"]["components"]["iBSS"]["payload"]["reused"])
            self.assertEqual((root / "out/xr/iBSS.raw").read_bytes(), b"unpacked")


if __name__ == "__main__":
    unittest.main()
