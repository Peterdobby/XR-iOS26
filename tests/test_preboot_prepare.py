import json
import subprocess
import unittest
from unittest.mock import patch

from xr26_inspector import preboot_prepare, system_deploy


class FakeRemote:
    def __init__(self):
        self.commands = []
        self.markers = {
            "/mnt9": json.dumps({"volume": "XR26-System", "state": "complete", "sha384": "a" * 96}),
            "/mnt10": json.dumps({"volume": "XR26-SysOS", "state": "complete", "sha384": "b" * 96}),
            "/mnt1": json.dumps({"volume": "XR26-AppOS", "state": "complete", "sha384": "c" * 96}),
        }
        self.preboot_marker = ""
        self.mounts = "/dev/md0 on / (apfs, local, read-only)\n"

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        if command.startswith("/bin/mkdir -p /tmp") or command == "/bin/mkdir -p /mnt1":
            raise RuntimeError("mkdir: Read-only file system")
        if "cat /mnt11/.xr26-preboot-state.json" in command:
            return self.preboot_marker
        if "cat > /mnt11/.xr26-preboot-state.json" in command:
            self.preboot_marker = data.decode()
            return ""
        for mount, marker in self.markers.items():
            if f"cat {mount}/.xr26-install-state.json" in command:
                return marker
        if "--sync-tree /mnt1 /mnt11/Cryptexes/App" in command:
            return "FASTCOPY_DONE copied=1099 errors=0"
        return ""


class PrebootPrepareTests(unittest.TestCase):
    def test_systemos_copy_shell_script_parses(self):
        captured = []
        class Capture:
            def run(self, command, **_):
                captured.append(command)
                return "XR26_SYSOS_COPY_OK"
        preboot_prepare._copy_sysos(Capture())
        subprocess.run(["sh", "-n", "-c", captured[0]], check=True)

    def test_preboot_stage_uses_verified_sources_and_unmounts(self):
        remote = FakeRemote()
        volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
        with patch.object(preboot_prepare, "verify_identity"), patch.object(
                preboot_prepare, "_layout", return_value=(volumes, {})), patch.object(
                preboot_prepare, "_copy_sysos") as copy_sysos:
            result = preboot_prepare.prepare(remote, 123, execute=True)
        self.assertTrue(result["preboot_ready"])
        copy_sysos.assert_called_once()
        self.assertTrue(any("mount_apfs /dev/disk1s6 /mnt11" in command for command in remote.commands))
        self.assertTrue(any("fsck_apfs -q -y /dev/disk1s6" in command for command in remote.commands))
        self.assertTrue(any("--umount /mnt11" in command for command in remote.commands))

    def test_missing_source_marker_stops_before_preboot_copy(self):
        remote = FakeRemote()
        remote.markers["/mnt10"] = ""
        volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
        with patch.object(preboot_prepare, "verify_identity"), patch.object(
                preboot_prepare, "_layout", return_value=(volumes, {})), patch.object(
                preboot_prepare, "_copy_sysos") as copy_sysos:
            with self.assertRaisesRegex(ValueError, "安装标记"):
                preboot_prepare.prepare(remote, 123, execute=True)
        copy_sysos.assert_not_called()
        self.assertFalse(any("Cryptexes/App" in command and "--sync-tree" in command for command in remote.commands))

    def test_readonly_ramdisk_root_uses_existing_appos_mountpoint(self):
        remote = FakeRemote()
        volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
        with patch.object(preboot_prepare, "verify_identity"), patch.object(
                preboot_prepare, "_layout", return_value=(volumes, {})), patch.object(
                preboot_prepare, "_copy_sysos"):
            result = preboot_prepare.prepare(remote, 123, execute=True)
        self.assertTrue(result["preboot_ready"])
        self.assertTrue(any("mount_apfs -o ro /dev/disk1s11 /mnt1" in command for command in remote.commands))
        self.assertTrue(any("--sync-tree /mnt1 /mnt11/Cryptexes/App" in command for command in remote.commands))
        self.assertFalse(any("/tmp/xr26_app" in command for command in remote.commands))
        self.assertNotIn("/bin/mkdir -p /mnt1", remote.commands)

    def test_occupied_appos_mountpoint_stops_before_any_mount_or_copy(self):
        remote = FakeRemote()
        remote.mounts += "/dev/disk5s1 on /mnt1 (apfs, local, read-only)\n"
        volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
        with patch.object(preboot_prepare, "verify_identity"), patch.object(
                preboot_prepare, "_layout", return_value=(volumes, {})), patch.object(
                preboot_prepare, "_copy_sysos") as copy_sysos:
            with self.assertRaises(ValueError) as raised:
                preboot_prepare.prepare(remote, 123, execute=True)
        self.assertIn("/mnt1", str(raised.exception))
        copy_sysos.assert_not_called()
        self.assertFalse(any(command.startswith("/sbin/mount_apfs") or "--sync-tree" in command
                             for command in remote.commands))

    def test_completed_preboot_is_reused_without_cryptex_copies(self):
        remote = FakeRemote()
        remote.preboot_marker = json.dumps({"system_sha384": "a" * 96,
            "sysos_sha384": "b" * 96, "appos_sha384": "c" * 96, "state": "complete"})
        original_marker = remote.preboot_marker
        volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
        with patch.object(preboot_prepare, "verify_identity"), patch.object(
                preboot_prepare, "_layout", return_value=(volumes, {})), patch.object(
                preboot_prepare, "_copy_sysos") as copy_sysos:
            result = preboot_prepare.prepare(remote, 123, execute=True)
        self.assertTrue(result["preboot_ready"])
        self.assertTrue(result["reused"])
        self.assertEqual(remote.preboot_marker, original_marker)
        copy_sysos.assert_not_called()
        self.assertFalse(any("--sync-tree" in command for command in remote.commands))


if __name__ == "__main__":
    unittest.main()
