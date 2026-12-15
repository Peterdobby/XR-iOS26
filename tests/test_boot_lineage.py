import tempfile
import unittest
from pathlib import Path

from xr26_inspector.boot_lineage import trace
from xr26_inspector.config import save


class BootLineageTests(unittest.TestCase):
    def test_traces_two_local_source_packages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            a, b = root / "candidate-a", root / "candidate-b"
            save(a / "readback.json", {"files": {"image": {}}, "trial_source": str(b),
                                       "source": {"input_ipsw_sha256": "a" * 64}})
            save(b / "readback.json", {"files": {"image": {}}})
            result = trace(a, root / "lineage.json")
            self.assertEqual((result["stage_count"], result["base"]), (2, "candidate-b"))
            self.assertEqual(result["stages"][0]["firmware_hashes"], ["a" * 64])
            save(b / "readback.json", {"trial_source": str(a)})
            with self.assertRaisesRegex(ValueError, "循环"):
                trace(a, root / "cycle.json")


if __name__ == "__main__":
    unittest.main()
