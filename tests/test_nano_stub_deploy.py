"""Guarded, resumable deployment of the two V53 Nano framework shims."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import nano_stub_deploy as deploy

BRIDGE = b"signed bridge shim"
BACKUP = b"signed nano backup shim"
SOURCES = {
    "BridgeReporting": (BRIDGE, hashlib.sha256(BRIDGE).hexdigest()),
    "NanoBackup": (BACKUP, hashlib.sha256(BACKUP).hexdigest()),
}
ECID = 0x0123456789ABCDEF


def target(name: str) -> str:
    return f"{deploy.BASE}/{name}.framework/{name}"


class FakeRemote:
    def __init__(self, files: dict[str, bytes] | None = None,
                 directories: set[str] | None = None,
                 symlinks: set[str] | None = None):
        self.files = dict(files or {})
        self.directories = set(directories or ())
        self.symlinks = set(symlinks or ())
        self.writes: list[str] = []

    def run(self, command: str, data: bytes | None = None, timeout: int = 60) -> str:
        if command.startswith("if [ -L ") and command.endswith("fi"):
            path = command.split("[ -L ", 1)[1].split(" ]", 1)[0]
            if path in self.symlinks:
                return "LINK\n"
            if path in self.files:
                return "FILE\n"
            if path in self.directories:
                return "DIR\n"
            return "ABSENT\n"
        if command.startswith("/bin/mkdir -p "):
            self.directories.add(command.removeprefix("/bin/mkdir -p "))
            return ""
        if command.startswith("/bin/cat > "):
            path = command.removeprefix("/bin/cat > ")
            self.files[path] = data if data is not None else b""
            self.writes.append(path)
            return ""
        if command.startswith("/bin/mv "):
            _, source, destination = command.split()
            self.files[destination] = self.files.pop(source)
            self.writes.append(destination)
            return ""
        raise AssertionError(f"Unexpected remote command: {command}")

    def run_bytes(self, command: str, timeout: int = 60) -> bytes:
        if not command.startswith("/bin/cat "):
            raise AssertionError(command)
        return self.files[command.removeprefix("/bin/cat ")]


class NanoStubDeployTests(unittest.TestCase):
    def setUp(self):
        self.sources = patch.object(deploy, "_sources", return_value=SOURCES)
        self.live = patch.object(deploy, "_live_preboot")
        self.metadata = patch.object(deploy, "_metadata", return_value=False)
        for item in (self.sources, self.live, self.metadata):
            item.start()
            self.addCleanup(item.stop)
        self.stubs = {name: Path("/unused") / name for name in deploy.NAMES}
        self.tc = Path("/unused/RestoreTrustCache.bin")

    def stage(self, remote: FakeRemote, *, execute: bool = True) -> dict:
        return deploy.stage(remote, ECID, self.stubs, self.tc, execute=execute)

    def test_clean_stage_writes_both_binaries_and_reads_back(self):
        remote = FakeRemote()
        result = self.stage(remote)
        self.assertEqual(result["files_written"], list(deploy.NAMES))
        self.assertTrue(result["device_write_performed"])
        for name in deploy.NAMES:
            self.assertIn(f"{deploy.BASE}/{name}.framework", remote.directories)
            self.assertEqual(remote.files[target(name)], SOURCES[name][0])
        self.assertEqual(len(remote.writes), 4)

    def test_matching_files_are_reused_without_write(self):
        remote = FakeRemote({target(name): SOURCES[name][0] for name in deploy.NAMES},
                            {f"{deploy.BASE}/{name}.framework" for name in deploy.NAMES})
        result = self.stage(remote)
        self.assertEqual(result["files_reused"], list(deploy.NAMES))
        self.assertFalse(result["device_write_performed"])
        self.assertFalse(remote.writes)

    def test_known_uuidless_files_are_backed_up_then_replaced(self):
        old = {name: ("old " + name).encode() for name in deploy.NAMES}
        hashes = {name: hashlib.sha256(data).hexdigest() for name, data in old.items()}
        remote = FakeRemote({target(name): old[name] for name in deploy.NAMES},
                            {f"{deploy.BASE}/{name}.framework" for name in deploy.NAMES})
        with patch.dict(deploy.LEGACY_NO_UUID_SHA256, hashes):
            first = self.stage(remote)
            second = self.stage(remote)
        for name in deploy.NAMES:
            self.assertEqual(remote.files[target(name)], SOURCES[name][0])
            self.assertEqual(remote.files[target(name) + ".xr26-no-uuid"], old[name])
        self.assertTrue(first["device_write_performed"])
        self.assertFalse(second["device_write_performed"])
        self.assertEqual(second["files_reused"], list(deploy.NAMES))

    def test_dry_run_reports_missing_files_without_write(self):
        remote = FakeRemote()
        result = self.stage(remote, execute=False)
        self.assertEqual(result["files_missing"], list(deploy.NAMES))
        self.assertFalse(result["device_write_performed"])
        self.assertFalse(remote.writes)

    def test_unknown_second_target_aborts_before_first_write(self):
        remote = FakeRemote({target("NanoBackup"): b"unknown"},
                            {f"{deploy.BASE}/NanoBackup.framework"})
        with self.assertRaisesRegex(ValueError, "Existing Nano framework differs"):
            self.stage(remote)
        self.assertFalse(remote.writes)
        self.assertNotIn(target("BridgeReporting"), remote.files)

    def test_symlink_or_unknown_interrupted_stage_is_preserved(self):
        bad_link = f"{deploy.BASE}/BridgeReporting.framework"
        remote = FakeRemote(symlinks={bad_link})
        with self.assertRaisesRegex(ValueError, "not a directory"):
            self.stage(remote)
        self.assertFalse(remote.writes)

        interrupted = FakeRemote({target("BridgeReporting") + ".xr26-staging": b"unknown"})
        with self.assertRaisesRegex(ValueError, "Unknown Nano framework staging"):
            self.stage(interrupted)
        self.assertFalse(interrupted.writes)

    def test_matching_interrupted_stage_resumes(self):
        interrupted = FakeRemote(
            {target("BridgeReporting") + ".xr26-staging": BRIDGE},
            {f"{deploy.BASE}/BridgeReporting.framework"})
        result = self.stage(interrupted)
        self.assertEqual(result["files_written"], list(deploy.NAMES))
        self.assertEqual(interrupted.files[target("BridgeReporting")], BRIDGE)


class NanoSourceChecks(unittest.TestCase):
    def test_wrong_install_name_is_rejected_before_device_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stubs = {}
            for name in deploy.NAMES:
                path = root / name
                path.write_bytes(SOURCES[name][0])
                stubs[name] = path
            tc = root / "RestoreTrustCache.bin"
            tc.write_bytes(b"fixture")
            def output(args, **_):
                if args[0] == "codesign":
                    return f"Identifier=org.xr26.compat.{Path(args[-1]).name}\n"
                if args[0] == "lipo":
                    return "arm64e\n"
                return f"{args[-1]}:\n/wrong/install/name\n"
            with patch.object(deploy.subprocess, "run"), patch.object(
                    deploy.subprocess, "check_output", side_effect=output), patch.object(
                    deploy, "missing_cdhashes", return_value=[]):
                with self.assertRaisesRegex(ValueError, "install name differs"):
                    deploy._sources(stubs, tc)

    def test_missing_uuid_is_rejected_before_device_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stubs = {}
            for name in deploy.NAMES:
                path = root / name
                path.write_bytes(SOURCES[name][0])
                stubs[name] = path
            tc = root / "RestoreTrustCache.bin"
            tc.write_bytes(b"fixture")

            def output(args, **_):
                name = Path(args[-1]).name
                if args[0] == "codesign":
                    return f"Identifier=org.xr26.compat.{name}\n"
                if args[0] == "lipo":
                    return "arm64e\n"
                if args[0] == "otool" and "-l" in args:
                    return "Load command 1\n      cmd LC_ID_DYLIB\n"
                return f"{name}:\n/System/Library/PrivateFrameworks/{name}.framework/{name}\n"

            with patch.object(deploy.subprocess, "run"), patch.object(
                    deploy.subprocess, "check_output", side_effect=output), patch.object(
                    deploy, "missing_cdhashes", return_value=[]):
                with self.assertRaisesRegex(ValueError, "LC_UUID"):
                    deploy._sources(stubs, tc)


if __name__ == "__main__":
    unittest.main()
