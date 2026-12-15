import subprocess
import tempfile
import unittest
from pathlib import Path

from xr26_inspector.cli import ssh_public_key_path


class CliKeyTests(unittest.TestCase):
    def test_derives_public_key_from_private_key(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / "custom_ed25519"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)], check=True,
                           stdout=subprocess.DEVNULL)
            expected = Path(str(private) + ".pub").read_text().strip()
            Path(str(private) + ".pub").unlink()
            output = ssh_public_key_path({"workspace": directory}, private)
            self.assertIsNotNone(output)
            self.assertEqual(output.read_text().strip(), expected)


if __name__ == "__main__":
    unittest.main()
