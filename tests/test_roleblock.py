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


if __name__ == "__main__":
    unittest.main()
