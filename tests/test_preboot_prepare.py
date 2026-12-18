import json
from pathlib import Path
import platform
import re
import shlex
import subprocess
import tempfile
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
        if "--sync-tree /mnt10 /mnt11/Cryptexes/OS" in command:
            return "FASTCOPY_DONE copied=2000 errors=0"
        return ""


class PrebootPrepareTests(unittest.TestCase):
    def test_systemos_copy_includes_the_entire_cache_tree(self):
        captured = []
        class Capture:
            def run(self, command, **_):
                captured.append(command)
                return "FASTCOPY_DONE errors=0"
        preboot_prepare._copy_sysos(Capture())
        self.assertEqual(captured, ["/usr/local/bin/xr26_fastcopy --sync-tree /mnt10 /mnt11/Cryptexes/OS"])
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
            "sysos_sha384": "b" * 96, "appos_sha384": "c" * 96, "state": "complete",
            "layout_version": preboot_prepare.PREBOOT_LAYOUT_VERSION})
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

    def test_matching_legacy_markers_upgrade_without_repeating_original_backups(self):
        for state in ("complete", "in_progress"):
            with self.subTest(state=state):
                remote = FakeRemote()
                remote.preboot_marker = json.dumps({"system_sha384": "a" * 96,
                    "sysos_sha384": "b" * 96, "appos_sha384": "c" * 96, "state": state})
                volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
                with patch.object(preboot_prepare, "verify_identity"), patch.object(
                        preboot_prepare, "_layout", return_value=(volumes, {})):
                    result = preboot_prepare.prepare(remote, 123, execute=True)
                self.assertTrue(result["preboot_ready"])
                self.assertFalse(result["reused"])
                marker = json.loads(remote.preboot_marker)
                self.assertEqual(marker["layout_version"], preboot_prepare.PREBOOT_LAYOUT_VERSION)
                self.assertEqual(marker["state"], "complete")
                self.assertFalse(any(command.startswith("for p in /mnt11/Cryptexes/OS ") for command in remote.commands))
                migrate = next(index for index, command in enumerate(remote.commands)
                               if command.startswith("if [ -L " + preboot_prepare.CACHE_DIRECTORY))
                in_progress = next(index for index, command in enumerate(remote.commands)
                                   if command.startswith("/bin/cat > /mnt11/.xr26-preboot-state.json"))
                self.assertLess(migrate, in_progress)
                self.assertFalse(any("/bin/ln -s /System/Library/Caches" in command for command in remote.commands))

    def test_missing_physical_cache_never_sets_complete_v2_marker(self):
        remote = FakeRemote()
        original_run = remote.run
        def run(command, *args, **kwargs):
            if command.startswith("[ -d " + preboot_prepare.CACHE_DIRECTORY):
                raise RuntimeError("physical shared cache is missing")
            return original_run(command, *args, **kwargs)
        remote.run = run
        volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
        with patch.object(preboot_prepare, "verify_identity"), patch.object(
                preboot_prepare, "_layout", return_value=(volumes, {})):
            with self.assertRaisesRegex(RuntimeError, "physical shared cache"):
                preboot_prepare.prepare(remote, 123, execute=True)
        self.assertEqual(json.loads(remote.preboot_marker)["state"], "in_progress")

    def test_legacy_marker_with_different_source_does_not_migrate_or_copy(self):
        remote = FakeRemote()
        remote.preboot_marker = json.dumps({"system_sha384": "d" * 96,
            "sysos_sha384": "b" * 96, "appos_sha384": "c" * 96, "state": "complete"})
        original = remote.preboot_marker
        volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
        with patch.object(preboot_prepare, "verify_identity"), patch.object(
                preboot_prepare, "_layout", return_value=(volumes, {})):
            with self.assertRaisesRegex(ValueError, "不匹配的断点标记"):
                preboot_prepare.prepare(remote, 123, execute=True)
        self.assertEqual(remote.preboot_marker, original)
        self.assertFalse(any("--sync-tree" in command or command.startswith("if [ -L " + preboot_prepare.CACHE_DIRECTORY)
                             or command.startswith("/bin/cat > /mnt11/.xr26-preboot-state.json")
                             for command in remote.commands))


@unittest.skipUnless(platform.system() == "Darwin", "native fastcopy fixture requires macOS")
class PrebootCacheFilesystemTests(unittest.TestCase):
    def test_legacy_cycle_is_replaced_by_physical_cache_and_second_run_reuses_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = {name: root / name[1:] for name in ("/mnt1", "/mnt9", "/mnt10", "/mnt11")}
            for path in paths.values():
                path.mkdir()
            system, sysos, preboot = paths["/mnt9"], paths["/mnt10"], paths["/mnt11"]
            source_caches = sysos / "System/Library/Caches"
            source_dyld = source_caches / "com.apple.dyld"
            source_dyld.mkdir(parents=True)
            payload = b"own test cache payload"
            (source_dyld / "dyld_shared_cache_arm64e").write_bytes(payload)
            (sysos / "System/Library/PrivateFrameworks").mkdir()
            (sysos / "System/DriverKit").mkdir()
            (paths["/mnt1"] / "test-app-data").write_bytes(b"own app fixture")
            physical_caches = preboot / "Cryptexes/OS/System/Library/Caches"
            physical_caches.parent.mkdir(parents=True)
            system_caches = system / "System/Library/Caches"
            system_caches.mkdir(parents=True)
            physical_caches.symlink_to(system_caches, target_is_directory=True)
            (system_caches / "com.apple.dyld").symlink_to(physical_caches / "com.apple.dyld", target_is_directory=True)
            with self.assertRaises(OSError):
                (system_caches / "com.apple.dyld/dyld_shared_cache_arm64e").stat()
            original_backup = preboot / "Cryptexes/OS.before-xr26"
            original_backup.mkdir()
            (original_backup / "keep-original").write_bytes(b"preserve")
            source_markers = {"/mnt9": ("XR26-System", "a"), "/mnt10": ("XR26-SysOS", "b"),
                              "/mnt1": ("XR26-AppOS", "c")}
            for mount, (volume, letter) in source_markers.items():
                (paths[mount] / ".xr26-install-state.json").write_text(json.dumps(
                    {"volume": volume, "state": "complete", "sha384": letter * 96}))
            state_path = preboot / ".xr26-preboot-state.json"
            state_path.write_text(json.dumps({"system_sha384": "a" * 96, "sysos_sha384": "b" * 96,
                                             "appos_sha384": "c" * 96, "state": "complete"}))
            executable = root / "fastcopy"
            source = Path(__file__).resolve().parents[1] / "src/xr26_inspector/device/xr26_fastcopy.c"
            subprocess.run(["clang", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(executable)], check=True)
            commands = []
            class FilesystemRemote:
                def run(self, command, data=None, timeout=60):
                    commands.append(command)
                    if command == "/sbin/mount":
                        return "/dev/md0 on / (apfs, local, read-only)\n"
                    if command.startswith(("/sbin/mount_apfs ", "/sbin/fsck_apfs ",
                                           "/usr/local/bin/xr26_fastcopy --umount ")):
                        return ""
                    command = command.replace("/usr/local/bin/xr26_fastcopy", shlex.quote(str(executable)))
                    mapped = {**paths, "/private/preboot": preboot}
                    command = re.sub(r"/(?:mnt(?:10|11|1|9)|private/preboot)(?=/|\s|$)",
                                     lambda match: shlex.quote(str(mapped[match.group(0)])), command)
                    result = subprocess.run(["/bin/sh", "-c", command], input=data, capture_output=True, timeout=timeout)
                    if result.returncode:
                        raise RuntimeError(result.stderr.decode(errors="replace") or command)
                    return result.stdout.decode(errors="replace")
            remote = FilesystemRemote()
            volumes = {**system_deploy.EXPECTED_DEVICES, "Preboot": "/dev/disk1s6"}
            with patch.object(preboot_prepare, "verify_identity"), patch.object(
                    preboot_prepare, "_layout", return_value=(volumes, {})):
                repaired = preboot_prepare.prepare(remote, 123, execute=True)
                self.assertTrue(repaired["preboot_ready"])
                self.assertFalse(physical_caches.is_symlink())
                self.assertTrue(physical_caches.is_dir())
                self.assertEqual((system_caches / "com.apple.dyld/dyld_shared_cache_arm64e").read_bytes(), payload)
                self.assertTrue(Path(str(physical_caches) + ".before-xr26-cache-link").is_symlink())
                self.assertEqual((original_backup / "keep-original").read_bytes(), b"preserve")
                self.assertEqual(json.loads(state_path.read_text())["layout_version"], preboot_prepare.PREBOOT_LAYOUT_VERSION)
                commands.clear()
                reused = preboot_prepare.prepare(remote, 123, execute=True)
                self.assertTrue(reused["reused"])
                self.assertFalse(any("--sync-tree" in command for command in commands))


if __name__ == "__main__":
    unittest.main()
