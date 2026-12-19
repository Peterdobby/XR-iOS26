import hashlib
import pathlib
import platform
import struct
import subprocess
import tempfile
import unittest

from xr26_inspector.apfs_role import fletcher64, inspect_block


@unittest.skipUnless(platform.system() == "Darwin", "native CommonCrypto host probe requires macOS")
class RoleBlockHostTests(unittest.TestCase):
    def test_read_range_matches_single_reads_and_rejects_invalid_ranges_without_writes(self):
        source = pathlib.Path(__file__).resolve().parents[1] / "device/xr26_roleblock.c"
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            image = root / "container.bin"
            executable = root / "roleblock"
            data = b"".join(bytes([index]) * 4096 for index in range(8))
            image.write_bytes(data)
            subprocess.run(["clang", "-O2", "-Wall", "-Wextra", "-Werror",
                            f'-DXR26_ROLEBLOCK_DEVICE="{image}"', str(source),
                            "-framework", "IOKit", "-framework", "CoreFoundation", "-o", str(executable)], check=True)
            result = subprocess.run([str(executable), "read-range", "2", "4"], capture_output=True)
            singles = b"".join(subprocess.check_output([str(executable), "read", str(index)]) for index in range(2, 6))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, singles)
            self.assertEqual(result.stdout, data[2 * 4096:6 * 4096])
            for first, count in (("0", "0"), ("0", "4097"), ("-1", "1"), ("0", "-1"),
                                 ("2251799813685247", "2")):
                invalid = subprocess.run([str(executable), "read-range", first, count], capture_output=True)
                self.assertEqual(invalid.returncode, 2)
                self.assertEqual(invalid.stdout, b"")
            short = subprocess.run([str(executable), "read-range", "7", "2"], capture_output=True)
            self.assertNotEqual(short.returncode, 0)
            self.assertEqual(image.read_bytes(), data)

    def test_hash_guarded_data_transition_on_local_fixture(self):
        source = pathlib.Path(__file__).resolve().parents[1] / "device/xr26_roleblock.c"
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            image = root / "container.bin"
            executable = root / "roleblock"
            block = bytearray(4096)
            block[32:36] = b"APSB"
            block[0x2C0:0x2C5] = b"Data\0"
            struct.pack_into("<H", block, 0x3C4, 0x40)
            struct.pack_into("<Q", block, 0, fletcher64(block))
            image.write_bytes(block)
            subprocess.run(["clang", "-Wall", "-Wextra", "-Werror",
                            f'-DXR26_ROLEBLOCK_DEVICE="{image}"', str(source),
                            "-framework", "IOKit", "-framework", "CoreFoundation",
                            "-o", str(executable)], check=True)
            arguments = [str(executable), "set", "0", "Data", "0x40", "0x00"]
            wrong = subprocess.run(arguments + ["0" * 64], capture_output=True)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertEqual(image.read_bytes(), block)
            correct = subprocess.run(arguments + [hashlib.sha256(block).hexdigest()], capture_output=True)
            self.assertEqual(correct.returncode, 0, correct.stderr)
            self.assertEqual(inspect_block(image.read_bytes())["role"], 0)

    def test_v2_reverse_allowlist_requires_exact_hash_and_names(self):
        source = pathlib.Path(__file__).resolve().parents[1] / "device/xr26_roleblock.c"
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            image = root / "container.bin"
            executable = root / "roleblock"
            native = bytearray(4096)
            native[32:36] = b"APSB"
            native[0x2C0:0x2C5] = b"Data\0"
            struct.pack_into("<H", native, 0x3C4, 0)
            struct.pack_into("<Q", native, 0, fletcher64(native))
            xr26 = bytearray(4096)
            xr26[32:36] = b"APSB"
            xr26[0x2C0:0x2CA] = b"XR26-Data\0"
            struct.pack_into("<H", xr26, 0x3C4, 0x40)
            struct.pack_into("<Q", xr26, 0, fletcher64(xr26))
            image.write_bytes(native + xr26)
            subprocess.run(["clang", "-Wall", "-Wextra", "-Werror",
                            f'-DXR26_ROLEBLOCK_DEVICE="{image}"', str(source),
                            "-framework", "IOKit", "-framework", "CoreFoundation",
                            "-o", str(executable)], check=True)
            self.assertEqual(subprocess.check_output([str(executable), "version"]).strip(),
                             b"XR26_ROLEBLOCK_HASH_GUARD_V2")
            before = image.read_bytes()
            wrong_change = subprocess.run([str(executable), "set", "0", "Data", "0", "0x20",
                                           hashlib.sha256(native).hexdigest()], capture_output=True)
            self.assertNotEqual(wrong_change.returncode, 0)
            bad_hash = subprocess.run([str(executable), "set", "0", "Data", "0", "0x40",
                                       "0" * 64], capture_output=True)
            self.assertNotEqual(bad_hash.returncode, 0)
            self.assertEqual(image.read_bytes(), before)
            for number, name, old, new in ((0, "Data", "0", "0x40"),
                                           (1, "XR26-Data", "0x40", "0x20")):
                current = image.read_bytes()[number * 4096:(number + 1) * 4096]
                result = subprocess.run([str(executable), "set", str(number), name, old, new,
                                         hashlib.sha256(current).hexdigest()], capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            after = image.read_bytes()
            self.assertEqual(inspect_block(after[:4096])["role"], 0x40)
            self.assertEqual(inspect_block(after[4096:])["role"], 0x20)


if __name__ == "__main__":
    unittest.main()
