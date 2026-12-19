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
        self.root_metadata_matches = True
        self.root_metadata_repair_fails = False
        self.system_marker = json.dumps({"volume": "XR26-System", "state": "complete", "sha384": "a" * 96})

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command == "/sbin/mount":
            return "/dev/md0 on / (apfs)"
        if command == '/usr/sbin/mtree -e -p /mnt10 || [ "$?" -eq 2 ]':
            if data == data_prepare.DATA_ROOT_SPEC:
                return "" if self.root_metadata_matches else ". uid=0 gid=0 mode=0700\n"
            return ""
        if command == "/usr/sbin/mtree -U -e -p /mnt10 >/dev/null":
            if data == data_prepare.DATA_ROOT_SPEC and not self.root_metadata_repair_fails:
                self.root_metadata_matches = True
            return ""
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
        # fastcopy can report zero copy errors while its final root chown/chmod
        # silently fails, so preparation must check the mounted root itself.
        remote.root_metadata_matches = False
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
        self.assertTrue(result["data_bootstrap_layout"]["root_metadata_changed"])
        self.assertTrue(any("newfs_apfs -A -R i" in command for command in remote.commands))
        self.assertTrue(any("--sync-tree /mnt9/private/var_template /mnt10" in command for command in remote.commands))
        self.assertLess(next(i for i, command in enumerate(remote.commands) if "--sync-tree" in command),
                        remote.commands.index('/usr/sbin/mtree -e -p /mnt10 || [ "$?" -eq 2 ]'))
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
        self.assertFalse(result["data_bootstrap_layout"]["root_metadata_changed"])
        self.assertEqual(remote.marker, original_marker)
        read_roles.assert_called_once_with(remote)
        self.assertFalse(any("newfs_apfs" in command or "--sync-tree" in command
                             for command in remote.commands))

    def test_existing_complete_data_repairs_only_wrong_root_metadata(self):
        remote = FakeRemote()
        remote.marker = json.dumps({"source_sha384": "a" * 96, "state": "complete"})
        remote.directories = {"/mnt10/" + rel for rel, *_ in data_prepare.BOOTSTRAP_DIRECTORIES}
        remote.root_metadata_matches = False
        volumes = {**system_deploy.EXPECTED_DEVICES, "Data": "/dev/disk1s2",
                   "XR26-Data": "/dev/disk1s12"}
        roles = {"Data": {"role": 0x40, "unencrypted": False},
                 "XR26-Data": {"role": 0x20, "unencrypted": True}}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", return_value=(volumes, {})), patch.object(
                data_prepare, "_roles", return_value=roles):
            result = data_prepare.prepare(remote, 123, execute=True)
            remote.commands.clear()
            second = data_prepare.prepare(remote, 123, execute=True)
        self.assertTrue(result["reused"])
        self.assertTrue(result["device_write_performed"])
        self.assertTrue(result["data_bootstrap_layout"]["root_metadata_changed"])
        self.assertFalse(second["device_write_performed"])
        self.assertFalse(any("mtree -U -e -p /mnt10" in command for command in remote.commands))
        self.assertFalse(any("newfs_apfs" in command or "--sync-tree" in command
                             for command in remote.commands))

    def test_existing_layout_repair_corrects_root_on_post_swap_roles(self):
        remote = FakeRemote()
        remote.directories = {"/mnt10/" + rel for rel, *_ in data_prepare.BOOTSTRAP_DIRECTORIES}
        remote.root_metadata_matches = False
        volumes = {"Data": "/dev/disk1s2", "XR26-Data": "/dev/disk1s12"}
        roles = {"Data": {"role": 0, "unencrypted": False},
                 "XR26-Data": {"role": 0x40, "unencrypted": True}}
        with patch.object(data_prepare, "verify_identity"), patch.object(
                data_prepare, "_layout", return_value=(volumes, {})), patch.object(
                data_prepare, "_roles", return_value=roles):
            result = data_prepare.repair_existing_layout(remote, 123, execute=True)
        self.assertTrue(result["device_write_performed"])
        self.assertTrue(result["data_bootstrap_layout"]["root_metadata_changed"])
        self.assertFalse(any("newfs_apfs" in command or "--sync-tree" in command
                             for command in remote.commands))

    def test_root_metadata_repair_requires_verified_readback(self):
        remote = FakeRemote()
        remote.root_metadata_matches = False
        remote.root_metadata_repair_fails = True
        with self.assertRaisesRegex(ValueError, "root metadata differs"):
            data_prepare._ensure_data_root_metadata(remote)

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
        remote.root_metadata_matches = False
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
        self.assertFalse(any("mtree -U -e -p /mnt10" in command for command in remote.commands))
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
