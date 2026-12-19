"""Native receiver and host protocol tests; no device connection is made."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from xr26_inspector import disk_transfer, receive_build
from xr26_inspector.system_deploy import USBRemote


class ReceiverNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("clang") is None:
            raise unittest.SkipTest("clang is unavailable")
        cls.temporary = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temporary.name).resolve()
        cls.parent = cls.directory / "root"
        cls.parent.mkdir(mode=0o700)
        cls.target = cls.parent / "xr26_tools"
        cls.target.mkdir(mode=0o700)
        cls.binary = cls.directory / "xr26_receive"
        source = Path(__file__).resolve().parents[1] / "device/xr26_receive.c"
        subprocess.run(["clang", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-Wno-deprecated-declarations",
                        f'-DXR26_RECEIVE_PARENT="{cls.parent}"',
                        "-DXR26_RECEIVE_TEST_ALLOW_NONROOT=1", str(source),
                        "-o", str(cls.binary)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        for path in self.target.iterdir():
            path.unlink()

    def receive(self, name: str, data: bytes, *, old: str = "-", declared: int | None = None,
                expected_hash: str | None = None):
        digest = expected_hash or hashlib.sha256(data).hexdigest()
        return subprocess.run([str(self.binary), name, digest,
                               str(len(data) if declared is None else declared), old],
                              input=data, capture_output=True)

    def test_atomic_install_reuse_and_verified_backup(self):
        first = b"first signed helper\n"
        second = b"second signed helper\n"
        name = "xr26_probe"
        installed = self.receive(name, first)
        self.assertEqual(installed.returncode, 0, installed.stderr)
        self.assertIn(b"written", installed.stdout)
        self.assertEqual((self.target / name).read_bytes(), first)
        self.assertEqual((self.target / name).stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o700)
        reused = self.receive(name, first)
        self.assertEqual(reused.returncode, 0, reused.stderr)
        self.assertIn(b"reused", reused.stdout)
        replaced = self.receive(name, second, old=hashlib.sha256(first).hexdigest())
        self.assertEqual(replaced.returncode, 0, replaced.stderr)
        self.assertEqual((self.target / name).read_bytes(), second)
        self.assertEqual((self.target / (name + ".xr26-prev")).read_bytes(), first)
        self.assertFalse(any(item.name.startswith(".") for item in self.target.iterdir()))

    def test_rejects_truncated_extra_and_wrong_hash_without_target(self):
        for kwargs in ({"declared": 7}, {"declared": 1}, {"expected_hash": "0" * 64}):
            result = self.receive("xr26_test", b"hello", **kwargs)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((self.target / "xr26_test").exists())
            self.assertEqual(list(self.target.iterdir()), [])

    def test_rejects_unexpected_target_symlink_and_unsafe_name(self):
        outside = self.directory / "outside"
        outside.write_bytes(b"safe")
        (self.target / "xr26_link").symlink_to(outside)
        result = self.receive("xr26_link", b"new")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(outside.read_bytes(), b"safe")
        for name in ("other", "xr26_bad/path", "xr26_../outside"):
            self.assertNotEqual(self.receive(name, b"new").returncode, 0)

    def test_rejects_unknown_old_file_and_mismatched_backup(self):
        name = "xr26_target"
        old = b"old"
        (self.target / name).write_bytes(old)
        wrong = self.receive(name, b"new", old="0" * 64)
        self.assertNotEqual(wrong.returncode, 0)
        self.assertEqual((self.target / name).read_bytes(), old)
        (self.target / (name + ".xr26-prev")).write_bytes(b"wrong backup")
        refused = self.receive(name, b"new", old=hashlib.sha256(old).hexdigest())
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual((self.target / name).read_bytes(), old)

    def test_creates_private_data_directory_and_rejects_directory_symlink(self):
        self.target.rmdir()
        created = self.receive("xr26_new", b"data")
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o700)
        (self.target / "xr26_new").unlink()
        self.target.rmdir()
        outside = self.directory / "outside_dir"
        outside.mkdir(exist_ok=True)
        self.target.symlink_to(outside)
        refused = self.receive("xr26_new", b"data")
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(list(outside.iterdir()), [])
        self.target.unlink()
        self.target.mkdir(mode=0o700)


class HostTransferTests(unittest.TestCase):
    def test_explicit_udid_selects_one_usb_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            key = Path(temporary) / "key"
            key.write_bytes(b"fixture")
            remote = USBRemote(key, udid="00008020-0011223344556677")
            self.assertEqual(remote.udid, "00008020-0011223344556677")
            with self.assertRaisesRegex(ValueError, "UDID"):
                USBRemote(key, udid="bad udid")

    def test_host_requires_device_readback_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "helper"
            source.write_bytes(b"signed fixture")
            sha = hashlib.sha256(source.read_bytes()).hexdigest()

            class Remote:
                def run_file(self, command, path, *, timeout):
                    self.command = command
                    self.timeout = timeout
                    self.data = path.read_bytes()
                    return f"XR26_RECEIVE_OK {sha} {len(self.data)} written\n"

            remote = Remote()
            result = disk_transfer.write_verified(remote, source, "xr26_diag")
            self.assertEqual(remote.command,
                f"/usr/local/bin/xr26_receive xr26_diag {sha} 14 -")
            self.assertEqual(result["status"], "written")
            self.assertEqual(result["target"], "/private/var/root/xr26_tools/xr26_diag")
            self.assertTrue(result["device_readback_verified"])
            with self.assertRaisesRegex(ValueError, "basenames"):
                disk_transfer.write_verified(remote, source, "../outside")
            remote.run_file = lambda *_args, **_kwargs: "unexpected"
            with self.assertRaisesRegex(ValueError, "readback"):
                disk_transfer.write_verified(remote, source, "xr26_diag")

    def test_arm64e_builder_is_reusable_and_signed(self):
        if shutil.which("xcrun") is None or shutil.which("codesign") is None:
            raise unittest.SkipTest("iOS SDK signing tools unavailable")
        source = Path(__file__).resolve().parents[1] / "device"
        with tempfile.TemporaryDirectory() as temporary:
            first = receive_build.build(source, Path(temporary))
            second = receive_build.build(source, Path(temporary))
            self.assertFalse(first["reused"])
            self.assertTrue(second["reused"])
            self.assertEqual(first["arch"], "arm64e")
            self.assertEqual(len(first["cdhash"]), 40)


if __name__ == "__main__":
    unittest.main()
