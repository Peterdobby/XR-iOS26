import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import keybagd_patch


def stock_fixture() -> bytes:
    data = bytearray(keybagd_patch.PATCH_OFFSET + 16)
    data[keybagd_patch.PATCH_OFFSET:keybagd_patch.PATCH_OFFSET + 4] = keybagd_patch.STOCK_INSTRUCTION
    return bytes(data)


class KeybagdPatchTests(unittest.TestCase):
    def test_exact_instruction_is_the_only_unsigned_change(self):
        stock = stock_fixture()
        patched = keybagd_patch.patch_stock_bytes(stock, expected_sha256=hashlib.sha256(stock).hexdigest())
        self.assertEqual(patched[keybagd_patch.PATCH_OFFSET:keybagd_patch.PATCH_OFFSET + 4],
                         keybagd_patch.PATCHED_INSTRUCTION)
        self.assertEqual(patched[:keybagd_patch.PATCH_OFFSET], stock[:keybagd_patch.PATCH_OFFSET])
        self.assertEqual(patched[keybagd_patch.PATCH_OFFSET + 4:], stock[keybagd_patch.PATCH_OFFSET + 4:])

    def test_unknown_stock_hash_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "stock SHA-256 mismatch"):
            keybagd_patch.patch_stock_bytes(stock_fixture())

    def test_changed_instruction_is_rejected_even_with_matching_hash(self):
        altered = bytearray(stock_fixture())
        altered[keybagd_patch.PATCH_OFFSET] ^= 1
        altered = bytes(altered)
        with self.assertRaisesRegex(ValueError, "instruction at 0x12EAC"):
            keybagd_patch.patch_stock_bytes(altered, expected_sha256=hashlib.sha256(altered).hexdigest())

    def test_build_preserves_source_identity_and_reuses_verified_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mounted = root / "mounted"
            original = mounted / "usr/libexec/keybagd"
            original.parent.mkdir(parents=True)
            original.write_bytes(stock_fixture())
            ipsw = root / "phone.ipsw"
            ipsw.touch()
            output_dir = root / "patched"
            provenance = {"manifest_sha384_verified": True, "mount_root": str(mounted),
                          "ipsw": str(ipsw), "component": "OS", "image_sha384": "ab" * 48}
            def sign_noop(source, destination, identifier):
                self.assertEqual(source, original)
                self.assertEqual(identifier, keybagd_patch.IDENTIFIER)
            with patch.object(keybagd_patch, "patch_stock_bytes", return_value=b"patched-keybagd"), patch.object(
                    keybagd_patch, "resign_with_entitlements", side_effect=sign_noop) as sign, patch.object(
                    keybagd_patch, "_entitlements", return_value={"original": True}), patch.object(
                    keybagd_patch.subprocess, "run"), patch.object(
                    keybagd_patch, "get_cdhash", return_value=b"\xaa" * 20):
                first = keybagd_patch.build(mounted, ipsw, output_dir, provenance=provenance)
                second = keybagd_patch.build(mounted, ipsw, output_dir, provenance=provenance)
            self.assertFalse(first["reused"])
            self.assertTrue(second["reused"])
            self.assertEqual(sign.call_count, 1)
            self.assertEqual((output_dir / "keybagd").read_bytes(), b"patched-keybagd")
            self.assertEqual(second["file"]["cdhash"], "aa" * 20)
            self.assertEqual(second["inputs"]["source_sha256"], keybagd_patch.STOCK_SHA256)

    def test_unrelated_provenance_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "provenance does not match"):
                keybagd_patch.build(root, root / "phone.ipsw", root / "out",
                                    provenance={"manifest_sha384_verified": True,
                                                "mount_root": str(root / "other"),
                                                "ipsw": str(root / "phone.ipsw")})
            self.assertFalse((root / "out").exists())


if __name__ == "__main__":
    unittest.main()
