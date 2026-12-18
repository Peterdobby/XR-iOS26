"""The V56 service profile preserves unrelated launchd decisions."""
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import service_state


def plist(value, *, binary=False):
    return plistlib.dumps(value, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)


class Remote:
    def __init__(self):
        self.commands = []
        self.mounts = "/dev/md0 on / (apfs, read-only)\n/dev/disk1s12 on /mnt10 (apfs, local)\n"
        self.symlinks = set()
        self.files = {
            service_state.DIRECTORY + "/disabled.plist": plist({
                "com.apple.cameracaptured": True,
                "com.apple.applecamerad": True,
                "com.apple.dietapplecamerad": True,
                "unrelated.enabled": False,
                "unrelated.disabled": True,
            }, binary=True)
        }

    def run(self, command, data=None, **_):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        if command == f"[ -d {service_state.DIRECTORY} ] && [ ! -L {service_state.DIRECTORY} ]":
            if service_state.DIRECTORY in self.symlinks:
                raise RuntimeError("symlinked directory")
            return ""
        if command.startswith("if [ -L "):
            target = command.split("if [ -L ", 1)[1].split(" ]", 1)[0]
            return ("LINK" if target in self.symlinks else
                    "PRESENT" if target in self.files else "ABSENT")
        if command.startswith("/usr/sbin/mtree -U -e -p "):
            return ""
        if command.startswith("/bin/cat > "):
            self.files[command.removeprefix("/bin/cat > ")] = data
            return ""
        raise AssertionError(command)

    def run_bytes(self, command, **_):
        self.commands.append(command)
        if command.startswith("/bin/cat "):
            return self.files[command.removeprefix("/bin/cat ")]
        raise AssertionError(command)


class ServiceStateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.backups = Path(directory.name) / "private-launchd"
        self.remote = Remote()
        self.volumes = {"XR26-Data": "/dev/disk1s12", "Data": "/dev/disk1s2"}

    def reconcile(self, *, execute=True):
        with patch.object(service_state, "verify_identity"), patch.object(
                service_state, "_layout", return_value=(self.volumes, {})):
            return service_state.reconcile(self.remote, 123, self.backups,
                                           execute=execute)

    def test_camera_on_profile_preserves_unrelated_values_and_backs_up_both_sources(self):
        system = service_state.DIRECTORY + "/disabled.plist"
        user = service_state.DIRECTORY + "/disabled.501.plist"
        self.remote.files[user] = plist({"other.user.disabled": True,
                                         "com.apple.cameracaptured": True})
        originals = dict(self.remote.files)
        result = self.reconcile()
        self.assertTrue(result["device_write_performed"])
        for target in (system, user):
            actual = plistlib.loads(self.remote.files[target])
            self.assertFalse(any(name in actual for name in service_state.CAMERA_SERVICES))
            self.assertTrue(all(actual[name] is True for name in service_state.DISABLED_SERVICES))
        system_data = plistlib.loads(self.remote.files[system])
        self.assertIs(system_data["unrelated.enabled"], False)
        self.assertIs(system_data["unrelated.disabled"], True)
        self.assertIs(plistlib.loads(self.remote.files[user])["other.user.disabled"], True)
        self.assertTrue(self.remote.files[system].startswith(b"bplist00"))
        self.assertEqual((self.backups / "disabled.plist.before").read_bytes(), originals[system])
        self.assertEqual((self.backups / "disabled.501.plist.before").read_bytes(), originals[user])
        self.assertEqual(self.backups.stat().st_mode & 0o777, 0o700)
        writes = [command for command in self.remote.commands if command.startswith("/bin/cat > ")]
        self.assertEqual(len(writes), 2)
        backup_read_positions = [self.remote.commands.index(f"/bin/cat {target}") for target in (system, user)]
        self.assertLess(max(backup_read_positions), self.remote.commands.index(writes[0]))

    def test_missing_user_file_creates_only_two_required_entries(self):
        result = self.reconcile()
        self.assertTrue(result["device_write_performed"])
        user = plistlib.loads(self.remote.files[service_state.DIRECTORY + "/disabled.501.plist"])
        self.assertEqual(user, dict.fromkeys(service_state.DISABLED_SERVICES, True))
        self.assertTrue((self.backups / "disabled.501.plist.before.absent").is_file())

    def test_repeat_is_idempotent_and_does_not_overwrite_first_backup(self):
        self.reconcile()
        first = (self.backups / "disabled.plist.before").read_bytes()
        self.remote.commands.clear()
        second = self.reconcile()
        self.assertFalse(second["device_write_performed"])
        self.assertFalse(any(command.startswith("/bin/cat > ") for command in self.remote.commands))
        self.assertEqual((self.backups / "disabled.plist.before").read_bytes(), first)

    def test_plan_never_writes_or_saves_private_backups(self):
        result = self.reconcile(execute=False)
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["device_write_performed"])
        self.assertFalse(self.backups.exists())
        self.assertFalse(any(command.startswith("/bin/cat > ") for command in self.remote.commands))

    def test_wrong_mount_or_symlink_stops_before_backup_and_write(self):
        self.remote.mounts = "/dev/disk1s12 on /mnt10 (apfs, local, nosuid, read-only)\n"
        with self.assertRaisesRegex(ValueError, "writable"):
            self.reconcile()
        self.assertFalse(self.backups.exists())
        self.remote.mounts = "/dev/disk1s12 on /mnt10 (apfs, local)\n"
        self.remote.symlinks = {service_state.DIRECTORY + "/disabled.plist"}
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.reconcile()
        self.assertFalse(self.backups.exists())

    def test_changed_source_after_first_backup_is_preserved(self):
        self.reconcile()
        system = service_state.DIRECTORY + "/disabled.plist"
        self.remote.files[system] = plist({"new.external.decision": True,
                                           "com.apple.cameracaptured": True})
        original = self.remote.files[system]
        with self.assertRaisesRegex(ValueError, "changed since"):
            self.reconcile()
        self.assertEqual(self.remote.files[system], original)
