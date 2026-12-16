import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

from xr26_inspector.env_check import _which


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform == "darwin", "Bundled host tools target macOS")
class BundledHostToolTests(unittest.TestCase):
    def test_bundled_tools_are_discovered_and_ipsw_runs(self):
        for name in ("ipsw", "img4", "tsschecker"):
            self.assertEqual(Path(_which(name)), ROOT / "bin" / name)
        output = subprocess.check_output([str(ROOT / "bin/ipsw"), "version"], text=True, timeout=90)
        self.assertIn("Version: 3.1.761", output)

    def test_pinned_archive_and_wrappers(self):
        archive = ROOT / "bin/host/macos/ipsw_3.1.761_universal.tar.gz"
        digest = hashlib.sha256()
        with archive.open("rb") as stream:
            for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
                digest.update(block)
        self.assertEqual(digest.hexdigest(),
                         "9ed8f1bd1325eb5f375a8912253db2eb650b91267482822713700979623168d7")
        for name in ("img4", "tsschecker"):
            self.assertTrue((ROOT / "bin" / name).is_file())


if __name__ == "__main__":
    unittest.main()
