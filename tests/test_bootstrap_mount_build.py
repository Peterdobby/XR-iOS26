"""Offline checks for the temporary first-boot mount wrapper."""
from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import bootstrap_mount_build as target


class BootstrapMountBuildTests(unittest.TestCase):
    def test_source_keeps_phase_one_and_replaces_only_phase_two(self):
        source = target.default_source().read_text()
        self.assertIn('"/sbin/mount.orig", "-P", "1"', source)
        self.assertNotIn('"/sbin/mount.orig", "-P", "2"', source)
        self.assertIn('"/dev/disk1s12", "/private/var"', source)
        self.assertIn('"/dev/disk1s5", "/private/var/hardware"', source)
        self.assertIn('"rdonly,nosuid,nodev,nobrowse"', source)

    def test_rejects_unreviewed_stock_before_compilation(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            mounted = base / "mounted"
            (mounted / "sbin").mkdir(parents=True)
            (mounted / "sbin/mount").write_bytes(b"other stock")
            ipsw = base / "phone.ipsw"
            ipsw.write_bytes(b"fixture")
            provenance = {"manifest_sha384_verified": True, "component": "OS",
                          "image_sha384": "a" * 96, "mount_root": str(mounted),
                          "ipsw": str(ipsw)}
            with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
                target.build(mounted, ipsw, base / "out", provenance=provenance)
            self.assertFalse((base / "out/mount").exists())

    def test_builds_and_reuses_signed_output_with_stock_entitlements(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            mounted = base / "mounted"
            (mounted / "sbin").mkdir(parents=True)
            original = mounted / "sbin/mount"
            original.write_bytes(b"reviewed stock fixture")
            ipsw = base / "phone.ipsw"
            ipsw.write_bytes(b"fixture")
            provenance = {"manifest_sha384_verified": True, "component": "OS",
                          "image_sha384": "a" * 96, "mount_root": str(mounted),
                          "ipsw": str(ipsw)}
            real_sha = target._sha256
            def digest(path):
                return target.STOCK_MOUNT_SHA256 if Path(path) == original else real_sha(Path(path))
            entitlements = {"com.apple.private.fixture": True}
            xml = plistlib.dumps(entitlements)
            def check_output(command, **_):
                if Path(command[0]).name == "ldid":
                    return xml
                if command[0] == "codesign":
                    return "Identifier=com.apple.mount\n"
                if command[-1] == "--show-sdk-path":
                    return "/sdk\n"
                if command[-1] == "--version":
                    return "Apple clang fixture\n"
                raise AssertionError(command)
            calls = []
            def run(command, **_):
                calls.append(command)
                if "clang" in command:
                    Path(command[-1]).write_bytes(b"signed bootstrap mount fixture")
            with (patch.object(target, "_sha256", side_effect=digest),
                  patch.object(target.subprocess, "check_output", side_effect=check_output),
                  patch.object(target.subprocess, "run", side_effect=run),
                  patch.object(target, "resign_with_entitlements"),
                  patch.object(target, "get_cdhash", return_value=b"\x11" * 20)):
                first = target.build(mounted, ipsw, base / "out", provenance=provenance)
                second = target.build(mounted, ipsw, base / "out", provenance=provenance)
            self.assertFalse(first["reused"])
            self.assertTrue(second["reused"])
            self.assertEqual(first["file"]["cdhash"], "11" * 20)
            self.assertEqual(sum("clang" in call for call in calls), 1)


if __name__ == "__main__":
    unittest.main()
