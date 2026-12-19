import json
import unittest
from unittest.mock import patch

from xr26_inspector import data_prepare, system_deploy


class FakeRemote:
    def __init__(self):
        self.commands = []
        self.marker = ""
        self.directories = set()
        self.symlinks = set()
        self.system_marker = json.dumps({"volume": "XR26-System", "state": "complete", "sha384": "a" * 96})

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return "/dev/md0 on / (apfs)"
        if command.startswith("[ -L ") and "echo LINK || echo CLEAR" in command:
            target = command.split()[2]
            return "LINK\n" if target in self.symlinks else "CLEAR\n"
        if command.startswith("[ -d ") and "echo PRESENT || echo ABSENT" in command:
            target = command.split()[2]
            return "PRESENT\n" if target in self.directories else "ABSENT\n"
        if command.startswith("/bin/mkdir -p /mnt10/"):
            self.directories.add(command.removeprefix("/bin/mkdir -p "))
            return ""
        if "cat /mnt9/.xr26-install-state.json" in command:
            return self.system_marker
        if "cat /mnt10/.xr26-data-state.json" in command:
            return self.marker
        if "cat > /mnt10/.xr26-data-state.json" in command:
            self.marker = data.decode()
            return ""
        if command.startswith("if [ -d /mnt9/private/var_template"):
            return "var_template\n"
        if "--sync-tree" in command:
            return "FASTCOPY_DONE copied=5807 errors=0"
        return ""


class DataPrepareTests(unittest.TestCase):
    def test_first_stage_creates_and_seeds_unencrypted_data(self):
        remote = FakeRemote()
        base = {**{name: path for name, path in system_deploy.EXPECTED_DEVICES.items()},
                "System": "/dev/disk1s1", "Data": "/dev/disk1s2"}
        complete = {**base, "XR26-Data": "/dev/disk1s12"}
        roles_before = {"Data": {"role": 0x40, "unencrypted": False}}
        roles_after = {**roles_before, "XR26-Data": {"role": 0x20, "unencrypted": True}}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", side_effect=[(base, {}), (complete, {})]), patch.object(
                data_prepare, "_roles", side_effect=[roles_before, roles_after]) as roles:
            result = data_prepare.prepare(remote, 123, execute=True)
        self.assertEqual(roles.call_count, 2)
        self.assertTrue(result["data_seeded"])
        self.assertTrue(any("newfs_apfs -A -R i" in command for command in remote.commands))
        self.assertTrue(any("--sync-tree /mnt9/private/var_template /mnt10" in command for command in remote.commands))
        self.assertTrue(any("fsck_apfs -q -y /dev/disk1s12" in command for command in remote.commands))

    def test_read_only_preflight_does_not_create_data(self):
        remote = FakeRemote()
        volumes = {**system_deploy.EXPECTED_DEVICES, "Data": "/dev/disk1s2"}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", return_value=(volumes, {})), patch.object(
                data_prepare, "_roles", return_value={"Data": {"role": 0x40, "unencrypted": False}}):
            result = data_prepare.prepare(remote, 123)
        self.assertFalse(result["device_write_performed"])
        self.assertFalse(any("newfs" in command for command in remote.commands))

    def test_existing_complete_data_is_reused_without_format_or_copy(self):
        remote = FakeRemote()
        remote.marker = json.dumps({"source_sha384": "a" * 96, "state": "complete"})
        remote.directories = {"/mnt10/" + rel for rel, *_ in data_prepare.BOOTSTRAP_DIRECTORIES}
        original_marker = remote.marker
        volumes = {**system_deploy.EXPECTED_DEVICES, "Data": "/dev/disk1s2",
                   "XR26-Data": "/dev/disk1s12"}
        roles = {"Data": {"role": 0x40, "unencrypted": False},
                 "XR26-Data": {"role": 0x20, "unencrypted": True}}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", return_value=(volumes, {})), patch.object(
                data_prepare, "_roles", return_value=roles) as read_roles:
            result = data_prepare.prepare(remote, 123, execute=True)
        self.assertTrue(result["reused"])
        self.assertTrue(result["data_seeded"])
        self.assertFalse(result["device_write_performed"])
        self.assertEqual(remote.marker, original_marker)
        read_roles.assert_called_once_with(remote)
        self.assertFalse(any("newfs_apfs" in command or "--sync-tree" in command
                             for command in remote.commands))

    def test_existing_complete_data_repairs_missing_bootstrap_directories(self):
        remote = FakeRemote()
        remote.marker = json.dumps({"source_sha384": "a" * 96, "state": "complete"})
        original_marker = remote.marker
        volumes = {**system_deploy.EXPECTED_DEVICES, "Data": "/dev/disk1s2",
                   "XR26-Data": "/dev/disk1s12"}
        roles = {"Data": {"role": 0x40, "unencrypted": False},
                 "XR26-Data": {"role": 0x20, "unencrypted": True}}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", return_value=(volumes, {})), patch.object(
                data_prepare, "_roles", return_value=roles):
            result = data_prepare.prepare(remote, 123, execute=True)
        self.assertTrue(result["reused"])
        self.assertTrue(result["device_write_performed"])
        self.assertEqual(set(result["data_bootstrap_layout"]["changed"]),
                         {rel for rel, *_ in data_prepare.BOOTSTRAP_DIRECTORIES})
        self.assertEqual(remote.marker, original_marker)
        self.assertFalse(any("newfs_apfs" in command or "--sync-tree" in command
                             for command in remote.commands))

    def test_existing_complete_data_with_different_source_hash_stops_without_format_or_copy(self):
        remote = FakeRemote()
        remote.marker = json.dumps({"source_sha384": "b" * 96, "state": "complete"})
        original_marker = remote.marker
        volumes = {**system_deploy.EXPECTED_DEVICES, "Data": "/dev/disk1s2",
                   "XR26-Data": "/dev/disk1s12"}
        roles = {"Data": {"role": 0x40, "unencrypted": False},
                 "XR26-Data": {"role": 0x20, "unencrypted": True}}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", return_value=(volumes, {})), patch.object(
                data_prepare, "_roles", return_value=roles):
            with self.assertRaisesRegex(ValueError, "不匹配的断点标记"):
                data_prepare.prepare(remote, 123, execute=True)
        self.assertEqual(remote.marker, original_marker)
        self.assertFalse(any("newfs_apfs" in command or "--sync-tree" in command
                             for command in remote.commands))

    def test_missing_system_marker_blocks_before_creating_volume(self):
        remote = FakeRemote()
        remote.system_marker = ""
        volumes = {**system_deploy.EXPECTED_DEVICES, "Data": "/dev/disk1s2"}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", return_value=(volumes, {})), patch.object(
                data_prepare, "_roles", return_value={"Data": {"role": 0x40, "unencrypted": False}}):
            with self.assertRaisesRegex(ValueError, "已完成标记"):
                data_prepare.prepare(remote, 123, execute=True)
        self.assertFalse(any("newfs" in command for command in remote.commands))


if __name__ == "__main__":
    unittest.main()
