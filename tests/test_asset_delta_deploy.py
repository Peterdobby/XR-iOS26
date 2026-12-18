"""A delta deploy may write only verified data assets listed by its manifest."""
import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import asset_delta_deploy


class Remote:
    def __init__(self):
        self.mounts = "/dev/md0 on / (apfs, local, read-only)\n/dev/disk1s9 on /mnt9 (apfs, local)\n"
        self.files = {"/mnt9/System/unrelated.bin": b"unchanged"}
        self.commands = []
        self.symlink = False
        self.corrupt_readback = False

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        if command.startswith("for p in "):
            if self.symlink:
                raise RuntimeError("symlink path")
            return ""
        if command.startswith("[ -f "):
            path = command[len("[ -f "):].split(" ]", 1)[0]
            return "YES" if path in self.files else "NO"
        if command.startswith("/bin/cat > "):
            self.files[command[len("/bin/cat > "):]] = data
            return ""
        if command.startswith("/usr/sbin/mtree -e "):
            return ""
        if command.startswith(("/bin/mkdir -p ", "/usr/sbin/mtree -U ")):
            return ""
        raise AssertionError(command)

    def run_bytes(self, command, timeout=60):
        self.commands.append(command)
        if not command.startswith("/bin/cat "):
            raise AssertionError(command)
        data = self.files[command[len("/bin/cat "):]]
        return data + b"corrupt" if self.corrupt_readback else data


class DeltaDeployTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        (self.stage / "manifest.json").write_text(json.dumps({"files": []}))
        self.remote = Remote()

    def file(self, rel, data):
        path = self.stage / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        record = [rel, len(data), hashlib.sha256(data).hexdigest()]
        manifest = self.stage / "manifest.json"
        stored = json.loads(manifest.read_text())
        stored["files"].append(record)
        manifest.write_text(json.dumps(stored))
        return record

    def call(self, records, **kwargs):
        with patch.object(asset_delta_deploy, "verify_identity") as identity:
            result = asset_delta_deploy.stage(self.remote, 123, self.stage, records, **kwargs)
        identity.assert_called_once_with(self.remote, 123)
        return result

    def test_only_delta_files_are_written_and_second_run_reuses_them(self):
        records = [self.file("System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"agx data"),
                   self.file("System/Library/VideoProcessors/UB.bundle/default.metallib", b"gpu data")]
        first = self.call(records)
        self.assertEqual(first["total_files"], 2)
        self.assertEqual(first["bytes_written"], len(b"agx data") + len(b"gpu data"))
        self.assertEqual(first["files_written"], [item[0] for item in records])
        self.assertEqual(self.remote.files["/mnt9/System/unrelated.bin"], b"unchanged")
        for rel, size, digest in records:
            self.assertEqual(hashlib.sha256(self.remote.files["/mnt9/" + rel]).hexdigest(), digest)
        self.remote.commands.clear()
        second = self.call(records)
        self.assertEqual(second["bytes_written"], 0)
        self.assertEqual(second["files_reused"], [item[0] for item in records])
        self.assertFalse(any(command.startswith("/bin/cat >") for command in self.remote.commands))

    def test_invalid_local_inputs_stop_before_device_calls(self):
        record = self.file("System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"data")
        cases = [
            [["../escape", record[1], record[2]]],
            [["/absolute/path", record[1], record[2]]],
            [record, record],
            [[record[0], record[1] + 1, record[2]]],
            [[record[0], record[1], "0" * 64]],
            [["System/Library/Extensions/AGXMetalA12.bundle/other.plist", record[1], record[2]]],
        ]
        for records in cases:
            with self.subTest(records=records), self.assertRaises(ValueError):
                self.call(records)
            self.assertEqual(self.remote.commands, [])
        (self.stage / record[0]).unlink()
        (self.stage / record[0]).symlink_to(self.root / "elsewhere")
        with self.assertRaises(ValueError):
            self.call([record])
        self.assertEqual(self.remote.commands, [])

    def test_arm64_cpu_macho_is_rejected_even_with_matching_manifest_digest(self):
        cpu = struct.pack("<II", 0xFEEDFACF, 0x0100000C) + b"\0" * 56
        record = self.file("System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12", cpu)
        with self.assertRaisesRegex(ValueError, "ARM64 CPU"):
            self.call([record])
        self.assertEqual(self.remote.commands, [])

    def test_wrong_or_readonly_mount_stops_before_writes(self):
        record = self.file("System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"data")
        for mounted in ("/dev/disk1s9 on /mnt9 (apfs, local, read-only)\n",
                        "/dev/disk1s10 on /mnt9 (apfs, local)\n", ""):
            self.remote.mounts = mounted
            with self.subTest(mounted=mounted), self.assertRaisesRegex(ValueError, "writable"):
                self.call([record])
            self.remote.commands.clear()
        self.assertFalse(any(command.startswith("/bin/cat >") for command in self.remote.commands))

    def test_symlink_or_existing_mismatched_target_is_preserved(self):
        record = self.file("System/Library/Extensions/AGXMetalA12.bundle/Info.plist", b"trusted")
        self.remote.symlink = True
        with self.assertRaisesRegex(RuntimeError, "symlink"):
            self.call([record])
        self.assertFalse(any(command.startswith("/bin/cat >") for command in self.remote.commands))
        self.remote.symlink = False
        target = "/mnt9/" + record[0]
        self.remote.files[target] = b"different"
        self.remote.commands.clear()
        with self.assertRaisesRegex(ValueError, "preserved"):
            self.call([record])
        self.assertEqual(self.remote.files[target], b"different")
        self.assertFalse(any(command.startswith("/bin/cat >") for command in self.remote.commands))

    def test_preview_checks_inputs_without_device_writes(self):
        record = self.file("System/Library/VideoProcessors/UB.bundle/Info.plist", b"data")
        result = self.call([record], execute=False)
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["device_write_performed"])
        self.assertFalse(any(command.startswith("/bin/cat >") for command in self.remote.commands))

    def test_readback_mismatch_reports_failure(self):
        record = self.file("System/Library/VideoProcessors/UB.bundle/Info.plist", b"data")
        self.remote.corrupt_readback = True
        with self.assertRaisesRegex(ValueError, "readback differs"):
            self.call([record])
