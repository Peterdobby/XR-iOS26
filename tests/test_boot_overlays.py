import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import boot_overlays


class FakeRemote:
    def __init__(self):
        self.commands = []
        self.files = {}
    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return "/dev/md0 on / (apfs)"
        if command.startswith("/bin/cat > "):
            self.files[command.removeprefix("/bin/cat > ")] = data
        if command.startswith("[ -d /mnt1/usr/share/firmware/bluetooth"):
            return "NO"
        if "--sync-tree" in command:
            return "FASTCOPY_DONE copied=5 errors=0"
        return ""
    def run_bytes(self, command, timeout=60):
        return self.files[command.removeprefix("/bin/cat ")]


class BootOverlayTests(unittest.TestCase):
    def test_stage_writes_only_new_system_and_reads_back(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {}
            for name in ("mount", "usermanagerd"):
                files[name] = root / name
                files[name].write_bytes(name.encode())
            volumes = {"System": "/dev/disk1s1", "XR26-System": "/dev/disk1s9"}
            remote = FakeRemote()
            with patch.object(boot_overlays, "verify_identity"), patch.object(
                    boot_overlays, "_layout", return_value=(volumes, {})):
                result = boot_overlays.stage(remote, 123, files, execute=True)
            self.assertTrue(result["device_write_performed"])
            self.assertEqual(remote.files["/mnt9/sbin/mount"], b"mount")
            self.assertEqual(remote.files["/mnt9/usr/libexec/usermanagerd"], b"usermanagerd")
            self.assertTrue(any("C-4357__s-B1" in command and "--sync-tree" in command
                                for command in remote.commands))
            self.assertFalse(any("/mnt1/" in command and "cat >" in command for command in remote.commands))

    def test_wrong_system_layout_blocks_before_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {name: root / name for name in ("mount", "usermanagerd")}
            for path in files.values():path.write_bytes(b"binary")
            remote = FakeRemote()
            with patch.object(boot_overlays, "verify_identity"), patch.object(
                    boot_overlays, "_layout", return_value=({"System": "/dev/disk1s1"}, {})):
                with self.assertRaisesRegex(ValueError, "位置不符"):
                    boot_overlays.stage(remote, 123, files, execute=True)
            self.assertEqual(remote.commands, [])


if __name__ == "__main__":
    unittest.main()
