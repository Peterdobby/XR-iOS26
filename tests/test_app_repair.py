"""Source and device guards for restoring official staged system apps."""
from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import app_repair


class FakeRemote:
    def __init__(self):
        self.commands = []

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return ("/dev/md0 on / (apfs, read-only)\n"
                    "/dev/disk1s9 on /mnt9 (apfs, local)\n"
                    "/dev/disk1s12 on /mnt10 (apfs, local)\n")
        if "--sync-tree" in command:
            return "FASTCOPY_DONE copied=2 skipped=0 errors=0"
        return ""


class AppRepairTests(unittest.TestCase):
    @unittest.skipUnless(Path("/usr/sbin/mtree").is_file(), "macOS mtree unavailable")
    def test_source_spec_keeps_apps_as_siblings_and_hashes_contents(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / app_repair.STAGED
            for name in ("Alpha.app", "Beta.app"):
                bundle = source / name
                (bundle / "Resources").mkdir(parents=True)
                (bundle / "Info.plist").write_bytes(b"plist " + name.encode())
                (bundle / "Resources/icon.png").write_bytes(name.encode())
            ipsw = root / "phone.ipsw"
            ipsw.write_bytes(b"fixture")
            with patch.object(app_repair, "verify_mounted_phone_os",
                              return_value={"manifest_sha384_verified": True}):
                plan = app_repair.prepare_source(root, ipsw, app_count=2)
            self.assertEqual(plan["app_names"], ("Alpha.app", "Beta.app"))
            self.assertEqual(plan["file_count"], 4)
            self.assertEqual(plan["mtree"].count(b"sha256digest="), 4)
            check = subprocess.run(
                ["/usr/sbin/mtree", "-e", "-p", str(source)],
                input=plan["mtree"], capture_output=True)
            self.assertIn(check.returncode, (0, 2))
            self.assertTrue(app_repair._safe_differences(
                check.stdout.decode(), allow_missing=False))
            self.assertNotIn("Alpha.app/Beta.app", check.stdout.decode())

    def _plan(self):
        spec = b"/set uid=0 gid=0\n. type=dir\nCalculator.app type=dir\n..\n..\n"
        return {"mtree": spec, "mtree_sha256": hashlib.sha256(spec).hexdigest(),
                "app_names": ("Calculator.app",), "app_count": 1,
                "file_count": 2, "bytes": 256}

    def test_conflicting_existing_app_aborts_before_copy(self):
        remote = FakeRemote()
        with patch.object(app_repair, "verify_identity"), patch.object(
                app_repair, "_layout", return_value=(
                    {"XR26-System": "/dev/disk1s9", "XR26-Data": "/dev/disk1s12"}, {})), patch.object(
                app_repair, "_diff", side_effect=[
                    "Calculator.app changed\n\tuser expected 0 found 501\n",
                    "Calculator.app/Info.plist changed\n\tsha256digest expected abc found def\n"]):
            with self.assertRaisesRegex(ValueError, "content conflicts"):
                app_repair.stage_apps(remote, 123, self._plan(), execute=True)
        self.assertFalse(any("--sync-tree" in command for command in remote.commands))

    def test_copy_then_full_mtree_readback_is_required(self):
        remote = FakeRemote()
        with patch.object(app_repair, "verify_identity"), patch.object(
                app_repair, "_layout", return_value=(
                    {"XR26-System": "/dev/disk1s9", "XR26-Data": "/dev/disk1s12"}, {})), patch.object(
                app_repair, "_diff", side_effect=[
                    "Calculator.app changed\n\tuser expected 0 found 501\n",
                    "Calculator.app missing\n", ""]):
            result = app_repair.stage_apps(remote, 123, self._plan(), execute=True)
        self.assertTrue(result["device_write_performed"])
        self.assertTrue(any("--sync-tree" in command for command in remote.commands))
        self.assertTrue(any("mtree -U -e -p /mnt9/Applications" in command
                            for command in remote.commands))

    def test_registration_tools_need_disk_trustcache_before_device_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binaries = {}
            for name in app_repair.UICACHE_FILES:
                path = root / name
                path.write_bytes(b"signed fixture")
                binaries[name] = path
            tc = root / "RestoreTrustCache.bin"
            tc.write_bytes(b"fixture")
            remote = FakeRemote()
            with patch.object(app_repair.subprocess, "run"), patch.object(
                    app_repair, "missing_cdhashes", return_value=["uicache"]):
                with self.assertRaisesRegex(ValueError, "lacks registration tools"):
                    app_repair.stage_uicache(remote, 123, binaries, tc, execute=True)
            self.assertEqual(remote.commands, [])

    def test_existing_registration_tool_with_different_bytes_is_preserved(self):
        class ConflictingRemote(FakeRemote):
            def run(self, command, data=None, timeout=60):
                self.commands.append(command)
                if command == "/sbin/mount":
                    return "/dev/disk1s12 on /mnt10 (apfs, local)\n"
                if command.startswith("if [ -L "):
                    return "FILE"
                return ""

            def run_bytes(self, command, timeout=60):
                return b"unrecognized installed tool"

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binaries = {}
            for name in app_repair.UICACHE_FILES:
                path = root / name
                path.write_bytes(b"signed fixture")
                binaries[name] = path
            tc = root / "RestoreTrustCache.bin"
            tc.write_bytes(b"fixture")
            remote = ConflictingRemote()
            with patch.object(app_repair.subprocess, "run"), patch.object(
                    app_repair, "missing_cdhashes", return_value=[]), patch.object(
                    app_repair, "verify_identity"), patch.object(
                    app_repair, "_layout", return_value=(
                        {"XR26-Data": "/dev/disk1s12"}, {})):
                with self.assertRaisesRegex(ValueError, "differs; preserved"):
                    app_repair.stage_uicache(remote, 123, binaries, tc, execute=True)
            self.assertFalse(any(command.startswith("/bin/cat > ") for command in remote.commands))

    def test_launchd_wrapper_uses_stock_shell_and_is_staged_on_data(self):
        class WrapperRemote(FakeRemote):
            def run(self, command, data=None, timeout=60):
                self.commands.append(command)
                if command == "/sbin/mount":
                    return "/dev/disk1s12 on /mnt10 (apfs, local)\n"
                if command.startswith("if [ -L "):
                    return "ABSENT"
                return ""

            def run_bytes(self, command, timeout=60):
                return app_repair.REGISTRATION_SCRIPT.read_bytes()

        remote = WrapperRemote()
        with patch.object(app_repair, "verify_identity"), patch.object(
                app_repair, "_layout", return_value=(
                    {"XR26-Data": "/dev/disk1s12"}, {})), patch.object(
                app_repair, "_diff", return_value=""):
            result = app_repair.stage_registration_script(remote, 123, execute=True)
        self.assertTrue(result["device_write_performed"])
        self.assertTrue(any("xr26-appregister.sh" in command for command in remote.commands))
        self.assertIn(b"#!/bin/sh\n", app_repair.REGISTRATION_SCRIPT.read_bytes())


if __name__ == "__main__":
    unittest.main()
