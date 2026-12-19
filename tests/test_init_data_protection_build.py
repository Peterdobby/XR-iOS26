import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import init_data_protection_build as builder


class InitDataProtectionBuildTests(unittest.TestCase):
    def test_build_uses_verified_stock_and_source_then_reuses_signed_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mounted = root / "mounted"
            original = mounted / "usr/libexec/seputil"
            original.parent.mkdir(parents=True)
            original.write_bytes(b"official stock fixture")
            (original.parent / "init_data_protection").symlink_to("seputil")
            ipsw = root / "phone.ipsw"
            ipsw.touch()
            source = root / "stub.c"
            source.write_text("int main(void) { return 0; }\n")
            out = root / "built"
            provenance = {"manifest_sha384_verified": True, "mount_root": str(mounted),
                          "ipsw": str(ipsw), "component": "OS", "image_sha384": "ab" * 48}
            commands = []

            def command(argv, **kwargs):
                commands.append(argv)
                if "clang" in argv and "-o" in argv:
                    Path(argv[argv.index("-o") + 1]).write_bytes(b"compiled arm64e stub")

            def output(argv, **kwargs):
                return "/fake/iPhoneOS.sdk\n" if "--show-sdk-path" in argv else "Apple clang 99\n"

            with patch.object(builder, "STOCK_SHA256", hashlib.sha256(original.read_bytes()).hexdigest()), patch.object(
                    builder, "_identifier", return_value=builder.IDENTIFIER), patch.object(
                    builder, "_entitlements", return_value=None), patch.object(
                    builder, "_sign"), patch.object(builder, "_verify_signed"), patch.object(
                    builder.subprocess, "run", side_effect=command), patch.object(
                    builder.subprocess, "check_output", side_effect=output), patch.object(
                    builder, "get_cdhash", return_value=b"\xaa" * 20):
                first = builder.build(mounted, ipsw, out, source=source, provenance=provenance)
                second = builder.build(mounted, ipsw, out, source=source, provenance=provenance)
            self.assertFalse(first["reused"])
            self.assertTrue(second["reused"])
            self.assertEqual((out / "init_data_protection").read_bytes(), b"compiled arm64e stub")
            self.assertEqual(second["file"]["cdhash"], "aa" * 20)
            compile_commands = [cmd for cmd in commands if "clang" in cmd]
            self.assertEqual(len(compile_commands), 1)
            self.assertEqual(compile_commands[0][compile_commands[0].index("-target") + 1],
                             "arm64e-apple-ios18.0")

    def test_unknown_stock_is_rejected_without_build_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mounted = root / "mounted"
            original = mounted / "usr/libexec/seputil"
            original.parent.mkdir(parents=True)
            original.write_bytes(b"unknown stock")
            (original.parent / "init_data_protection").symlink_to("seputil")
            ipsw = root / "phone.ipsw"
            ipsw.touch()
            source = root / "stub.c"
            source.write_text("int main(void) { return 0; }\n")
            provenance = {"manifest_sha384_verified": True, "mount_root": str(mounted),
                          "ipsw": str(ipsw), "component": "OS", "image_sha384": "ab" * 48}
            with self.assertRaisesRegex(ValueError, "official stock SHA-256 mismatch"):
                builder.build(mounted, ipsw, root / "out", source=source, provenance=provenance)
            self.assertFalse((root / "out").exists())

    def test_official_launch_link_must_point_to_reviewed_seputil(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mounted = root / "mounted"
            original = mounted / "usr/libexec/seputil"
            original.parent.mkdir(parents=True)
            original.write_bytes(b"official stock fixture")
            (original.parent / "init_data_protection").symlink_to("different-helper")
            ipsw = root / "phone.ipsw"
            ipsw.touch()
            source = root / "stub.c"
            source.write_text("int main(void) { return 0; }\n")
            provenance = {"manifest_sha384_verified": True, "mount_root": str(mounted),
                          "ipsw": str(ipsw), "component": "OS", "image_sha384": "ab" * 48}
            with self.assertRaisesRegex(ValueError, "reviewed seputil link"):
                builder.build(mounted, ipsw, root / "out", source=source, provenance=provenance)
            self.assertFalse((root / "out").exists())

    def test_empty_stock_entitlements_are_not_replaced_by_a_new_plist(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "stub"
            binary.touch()
            with patch.object(builder.subprocess, "run") as run:
                builder._sign(binary, None)
            argv = run.call_args.args[0]
            self.assertEqual(argv[-1], str(binary))
            self.assertEqual(argv[argv.index("--identifier") + 1], "com.apple.seputil")
            self.assertNotIn("--entitlements", argv)

    def test_provenance_from_other_image_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "stub.c"
            source.write_text("int main(void) { return 0; }\n")
            with self.assertRaisesRegex(ValueError, "provenance does not match"):
                builder.build(root / "mounted", root / "phone.ipsw", root / "out", source=source,
                              provenance={"manifest_sha384_verified": True,
                                          "mount_root": str(root / "elsewhere"),
                                          "ipsw": str(root / "phone.ipsw"),
                                          "component": "OS", "image_sha384": "ab" * 48})
            self.assertFalse((root / "out").exists())


if __name__ == "__main__":
    unittest.main()
