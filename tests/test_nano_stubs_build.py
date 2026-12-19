"""Focused guards for the V53 source-built NanoRegistry dependencies."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import nano_stubs_build


class NanoStubsBuildTests(unittest.TestCase):
    def test_checkout_and_packaged_sources_match(self):
        checkout = Path(__file__).resolve().parents[1] / "runtime"
        packaged = Path(nano_stubs_build.__file__).resolve().parent / "runtime"
        for name in nano_stubs_build.FRAMEWORKS:
            self.assertEqual((checkout / f"{name}.m").read_bytes(),
                             (packaged / f"{name}.m").read_bytes())

    def test_wrong_firmware_provenance_stops_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wrong = {"manifest_sha384_verified": True, "component": "OS",
                     "image_sha384": "a" * 96, "mount_root": str(root / "other"),
                     "ipsw": str(root / "phone.ipsw")}
            with self.assertRaisesRegex(ValueError, "provenance differs"):
                nano_stubs_build.build(root / "mounted", root / "phone.ipsw",
                                       root / "output", provenance=wrong)
            self.assertFalse((root / "output").exists())

    def test_missing_historical_export_is_rejected(self):
        name = "BridgeReporting"
        spec = nano_stubs_build.FRAMEWORKS[name]

        def output(command, **_):
            if command[0] == "lipo":
                return "arm64e\n"
            if command[0] == "otool":
                if "-l" in command:
                    return "Load command 1\n      cmd LC_UUID\n  cmdsize 24\n"
                return f"binary:\n{spec['install_name']}\n"
            if command[0] == "codesign":
                return f"Identifier={spec['identifier']}\n"
            if command[0] == "nm":
                return "0000000000004000 T _BRPairingTimeEventToString\n"
            raise AssertionError(command)

        with patch.object(nano_stubs_build.subprocess, "run"), patch.object(
                nano_stubs_build.subprocess, "check_output", side_effect=output):
            with self.assertRaisesRegex(ValueError, "exports missing"):
                nano_stubs_build._verify(Path("/nonexistent/BridgeReporting"), name)

    def test_missing_uuid_is_rejected_before_device_staging(self):
        name = "BridgeReporting"
        spec = nano_stubs_build.FRAMEWORKS[name]

        def output(command, **_):
            if command[0] == "lipo":
                return "arm64e\n"
            if command[0] == "otool" and "-l" in command:
                return "Load command 1\n      cmd LC_ID_DYLIB\n"
            if command[0] == "otool":
                return f"binary:\n{spec['install_name']}\n"
            if command[0] == "codesign":
                return f"Identifier={spec['identifier']}\n"
            raise AssertionError(command)

        with patch.object(nano_stubs_build.subprocess, "run"), patch.object(
                nano_stubs_build.subprocess, "check_output", side_effect=output):
            with self.assertRaisesRegex(ValueError, "LC_UUID"):
                nano_stubs_build._verify(Path("/nonexistent/BridgeReporting"), name)


if __name__ == "__main__":
    unittest.main()
