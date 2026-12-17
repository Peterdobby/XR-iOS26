import tarfile
import unittest
from pathlib import Path


class VendorPayloadTests(unittest.TestCase):
    def test_ssh_payload_contains_only_open_source_entries(self):
        path = Path(__file__).parents[1] / "vendor/ssh-minimal.tar.gz"
        with tarfile.open(path, "r:gz") as archive:
            files = {item.name for item in archive.getmembers() if item.isfile()}
        self.assertEqual(files, {
            "bin/sh",
            "usr/local/bin/dropbear",
            "usr/local/bin/dropbearkey",
            "private/etc/dropbear/dropbear_rsa_host_key",
        })


if __name__ == "__main__":
    unittest.main()
