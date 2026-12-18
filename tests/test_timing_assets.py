"""N841 event timing profiles are exact pure-data copies from the phone OS."""
import hashlib
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import timing_assets


class TimingFixture:
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.phone = self.root / "mounted-phone"
        self.ipsw = self.root / "phone.ipsw"
        self.ipsw.write_bytes(b"fixture")
        self.output = self.root / "stage"
        self.source_dir = self.phone / timing_assets.PREFIX
        self.source_dir.mkdir(parents=True)
        self.plists = {
            "N841.Touch.plist": plistlib.dumps({"touch": [1, 2]}, fmt=plistlib.FMT_BINARY),
            "N841.Default.plist": plistlib.dumps({"default": True}, fmt=plistlib.FMT_BINARY),
        }
        self.records = {
            name: (name.replace("N841", "N104"), len(data), hashlib.sha256(data).hexdigest())
            for name, data in self.plists.items()}
        for name, (source, _, _) in self.records.items():
            (self.source_dir / source).write_bytes(self.plists[name])
        (self.source_dir / "unrelated.executable").write_bytes(b"\xcf\xfa\xed\xfe" + b"\x0c\x00\x00\x01")
        self.provenance = {"manifest_sha384_verified": True,
            "mount_root": str(self.phone.resolve()), "ipsw": str(self.ipsw.resolve()), "component": "OS"}

    def stage(self):
        with patch.object(timing_assets, "SOURCES", self.records), patch.object(
                timing_assets, "verify_mounted_phone_os", return_value=self.provenance) as verify:
            result = timing_assets.stage_source(self.phone, self.ipsw, self.output)
        verify.assert_called_once_with(self.phone.resolve(), self.ipsw.resolve())
        return result


class TimingSourceTests(TimingFixture, unittest.TestCase):

    def test_exact_two_binary_plists_and_manifest_are_staged(self):
        result = self.stage()
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["bytes"], sum(len(data) for data in self.plists.values()))
        self.assertTrue(result["manifest"]["pure_data_only"])
        for name, data in self.plists.items():
            path = self.output / timing_assets.PREFIX / name
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertFalse((self.output / timing_assets.PREFIX / "unrelated.executable").exists())

    def test_macho_or_wrong_donor_hash_is_rejected_before_output_copy(self):
        source = self.source_dir / "N104.Touch.plist"
        source.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x0c\x00\x00\x01")
        with patch.object(timing_assets, "SOURCES", self.records), patch.object(
                timing_assets, "verify_mounted_phone_os", return_value=self.provenance):
            with self.assertRaisesRegex(ValueError, "differs"):
                timing_assets.stage_source(self.phone, self.ipsw, self.output)
        self.assertFalse((self.output / timing_assets.PREFIX / "N841.Touch.plist").exists())

    def test_wrong_mounted_image_provenance_is_rejected(self):
        bad = {**self.provenance, "ipsw": "/another/firmware.ipsw"}
        with patch.object(timing_assets, "SOURCES", self.records):
            with self.assertRaisesRegex(ValueError, "provenance"):
                timing_assets.stage_source(self.phone, self.ipsw, self.output, provenance=bad)

    def test_staged_destination_symlink_is_rejected(self):
        outside = self.root / "outside.plist"
        outside.write_bytes(self.plists["N841.Touch.plist"])
        target = self.output / timing_assets.PREFIX / "N841.Touch.plist"
        target.parent.mkdir(parents=True)
        target.symlink_to(outside)
        with patch.object(timing_assets, "SOURCES", self.records), patch.object(
                timing_assets, "verify_mounted_phone_os", return_value=self.provenance):
            with self.assertRaisesRegex(ValueError, "symlink"):
                timing_assets.stage_source(self.phone, self.ipsw, self.output)
        self.assertEqual(outside.read_bytes(), self.plists["N841.Touch.plist"])

    def test_manifest_rejects_missing_or_changed_staged_data(self):
        self.stage()
        with patch.object(timing_assets, "SOURCES", self.records):
            self.assertEqual(len(timing_assets._payloads(self.output)), 2)
            (self.output / timing_assets.PREFIX / "N841.Default.plist").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "differs"):
                timing_assets._payloads(self.output)


class Remote:
    def __init__(self):
        self.commands = []
        self.files = {}
        self.mounts = "/dev/disk1s9 on /mnt9 (apfs, local, nosuid, journaled)\n"

    def run(self, command, data=None, **_):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        if command.startswith("[ -f "):
            name = command.split("[ -f ", 1)[1].split(" ]", 1)[0]
            return "PRESENT" if name in self.files else "ABSENT"
        if command.startswith("/bin/cat > "):
            self.files[command.removeprefix("/bin/cat > ")] = data
        return ""

    def run_bytes(self, command, **_):
        self.commands.append(command)
        return self.files[command.removeprefix("/bin/cat ")]


class TimingDeployTests(TimingFixture, unittest.TestCase):
    def deploy(self, remote):
        with patch.object(timing_assets, "SOURCES", self.records), patch.object(
                timing_assets, "verify_identity"), patch.object(
                timing_assets, "_layout", return_value=({"XR26-System": "/dev/disk1s9"}, {})):
            return timing_assets.deploy(remote, 123, self.output)

    def test_only_two_profiles_are_written_and_second_run_reuses(self):
        self.stage()
        remote = Remote()
        first = self.deploy(remote)
        self.assertEqual(len(first["files_written"]), 2)
        for name, data in self.plists.items():
            self.assertEqual(remote.files[f"/mnt9/{timing_assets.PREFIX}/{name}"], data)
        remote.commands.clear()
        second = self.deploy(remote)
        self.assertEqual(second["files_written"], [])
        self.assertFalse(any(command.startswith("/bin/cat > ") for command in remote.commands))

    def test_existing_different_n841_file_is_preserved(self):
        self.stage()
        remote = Remote()
        path = f"/mnt9/{timing_assets.PREFIX}/N841.Touch.plist"
        remote.files[path] = b"different"
        with self.assertRaisesRegex(ValueError, "preserved"):
            self.deploy(remote)
        self.assertEqual(remote.files[path], b"different")

    def test_readonly_or_wrong_mount_blocks_writes(self):
        self.stage()
        remote = Remote()
        remote.mounts = "/dev/disk1s9 on /mnt9 (apfs, local, nosuid, read-only)\n"
        with self.assertRaisesRegex(ValueError, "writable"):
            self.deploy(remote)
        self.assertFalse(remote.files)
