"""Source and signing checks for the read-only migration preference probe."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from xr26_inspector import pref_probe_build


def has_iphoneos_sdk() -> bool:
    return (sys.platform == "darwin" and shutil.which("xcrun") is not None
            and shutil.which("codesign") is not None
            and subprocess.run(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                               capture_output=True).returncode == 0)


class PrefProbeBuildTests(unittest.TestCase):
    def test_checkout_and_package_source_match(self):
        checkout = Path(__file__).resolve().parents[1] / "device/xr26_pref_probe.c"
        packaged = Path(pref_probe_build.__file__).resolve().parent / "device/xr26_pref_probe.c"
        self.assertEqual(checkout.read_bytes(), packaged.read_bytes())
        source = checkout.read_text()
        self.assertIn('CFSTR("LastSystemVersion")', source)
        self.assertIn('CFSTR("com.apple.migration")', source)
        self.assertIn("kCFPreferencesCurrentHost", source)
        self.assertIn("kCFPreferencesAnyHost", source)
        self.assertIn("setgroups(1, &mobile_gid)", source)
        self.assertIn('PREF_PATH "/var/mobile/Library/Preferences/com.apple.migration.plist"', source)
        self.assertIn('CACHE_PATH "/var/mobile/Library/Caches"', source)
        self.assertIn("open(PREF_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)", source)
        self.assertIn("listxattr(path, names, sizeof(names), XATTR_NOFOLLOW)", source)
        self.assertIn("getpwuid(501)", source)
        self.assertNotIn("CFPreferencesSetValue", source)

    def test_each_mobile_ancestor_is_checked_in_both_identity_phases(self):
        source = (Path(__file__).resolve().parents[1]
                  / "device/xr26_pref_probe.c").read_text()
        for label, path in (
                ("private", "/private"),
                ("data_root", "/private/var"),
                ("mobile_dir", "/private/var/mobile"),
                ("mobile_library", "/private/var/mobile/Library"),
                ("var_alias", "/var"),
                ("mobile_preferences", "/var/mobile/Library/Preferences")):
            self.assertIn(f'{{"{label}", "{path}"}}', source)
        self.assertIn("print_stat(phase, ANCESTORS[index].label", source)
        self.assertIn("print_dir_access(phase, ANCESTORS[index].label", source)
        self.assertIn('inspect("initial")', source)
        self.assertIn('inspect("mobile501")', source)

    def test_missing_source_is_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            with self.assertRaises(FileNotFoundError):
                pref_probe_build.build(output, source=Path(temporary) / "missing.c")
            self.assertFalse(output.exists())

    @unittest.skipUnless(has_iphoneos_sdk(), "iPhoneOS SDK and codesign required")
    def test_build_sign_and_reuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            first = pref_probe_build.build(Path(temporary))
            self.assertFalse(first["reused"])
            self.assertEqual(len(first["file"]["cdhash"]), 40)
            self.assertEqual(len(first["file"]["sha256"]), 64)
            second = pref_probe_build.build(Path(temporary))
            self.assertTrue(second["reused"])
            self.assertEqual(first["file"], second["file"])


if __name__ == "__main__":
    unittest.main()
