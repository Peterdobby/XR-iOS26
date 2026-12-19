"""Guards and interrupted-run behavior for the temporary mount wrapper."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import mount_bootstrap_deploy as deploy


NORMAL = b"signed normal XR26 mount"
BOOTSTRAP = b"signed bootstrap XR26 mount"
NORMAL_HASH = hashlib.sha256(NORMAL).hexdigest()
BOOT_HASH = hashlib.sha256(BOOTSTRAP).hexdigest()
ECID = 0x0123456789ABCDEF


class FakeRemote:
    def __init__(self, files: dict[str, bytes]):
        self.files = dict(files)
        self.writes: list[str] = []

    def run(self, command: str, data: bytes | None = None, timeout: int = 60) -> str:
        if command.startswith("[ -f ") and command.endswith(" ] && echo YES || echo NO"):
            path = command[len("[ -f "):-len(" ] && echo YES || echo NO")]
            return "YES\n" if path in self.files else "NO\n"
        if command.startswith("/bin/cat > "):
            path = command[len("/bin/cat > "):]
            self.files[path] = data if data is not None else b""
            self.writes.append(path)
            return ""
        if command.startswith("/bin/mv "):
            _, source, target = command.split()
            self.files[target] = self.files.pop(source)
            self.writes.append(target)
            return ""
        if command.startswith("[ ! -L ") and command.endswith(" ]"):
            return ""
        raise AssertionError(f"Unexpected remote command: {command}")

    def run_bytes(self, command: str, timeout: int = 60) -> bytes:
        if not command.startswith("/bin/cat "):
            raise AssertionError(command)
        return self.files[command[len("/bin/cat "):]]


class MountBootstrapDeployTests(unittest.TestCase):
    def setUp(self):
        self.stub = Path("/tmp/bootstrap-mount")
        self.normal = Path("/tmp/normal-mount")
        self.tc = Path("/tmp/RestoreTrustCache.bin")
        self.sources = patch.object(deploy, "_sources",
                                    return_value=(BOOTSTRAP, BOOT_HASH, NORMAL, NORMAL_HASH))
        self.live = patch.object(deploy, "_live_system")
        self.metadata = patch.object(deploy, "_metadata", return_value=False)
        self.signed = patch.object(deploy, "_signed", return_value=(NORMAL, NORMAL_HASH))
        for item in (self.sources, self.live, self.metadata, self.signed):
            item.start()
            self.addCleanup(item.stop)

    def test_stage_preserves_normal_wrapper_and_replaces_atomically(self):
        remote = FakeRemote({deploy.TARGET: NORMAL})
        result = deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                              expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.files[deploy.BACKUP], NORMAL)
        self.assertEqual(remote.files[deploy.TARGET], BOOTSTRAP)
        self.assertEqual(result["files_written"], ["sbin/mount.xr26-normal", "sbin/mount"])
        self.assertEqual(remote.writes, [deploy.BACKUP_STAGE, deploy.BACKUP,
                                         deploy.TARGET_STAGE, deploy.TARGET])

    def test_stage_is_idempotent(self):
        remote = FakeRemote({deploy.TARGET: BOOTSTRAP, deploy.BACKUP: NORMAL})
        result = deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                              expected_normal_sha256=NORMAL_HASH)
        self.assertFalse(result["device_write_performed"])
        self.assertEqual(remote.writes, [])

    def test_unknown_target_is_preserved(self):
        remote = FakeRemote({deploy.TARGET: b"unexpected"})
        with self.assertRaisesRegex(ValueError, "differs from both"):
            deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                         expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.writes, [])

    def test_unknown_backup_is_preserved(self):
        remote = FakeRemote({deploy.TARGET: NORMAL, deploy.BACKUP: b"unexpected"})
        with self.assertRaisesRegex(ValueError, "backup differs"):
            deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                         expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.writes, [])

    def test_bootstrap_without_backup_is_rejected(self):
        remote = FakeRemote({deploy.TARGET: BOOTSTRAP})
        with self.assertRaisesRegex(ValueError, "without a verified normal backup"):
            deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                         expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.writes, [])

    def test_interrupted_known_backup_staging_can_resume(self):
        remote = FakeRemote({deploy.TARGET: NORMAL, deploy.BACKUP_STAGE: NORMAL})
        deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                     expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.files[deploy.BACKUP], NORMAL)
        self.assertEqual(remote.files[deploy.TARGET], BOOTSTRAP)

    def test_interrupted_unknown_staging_is_preserved(self):
        remote = FakeRemote({deploy.TARGET: NORMAL, deploy.BACKUP_STAGE: b"unknown"})
        with self.assertRaisesRegex(ValueError, "Unknown interrupted"):
            deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                         expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.files[deploy.TARGET], NORMAL)
        self.assertNotIn(deploy.BACKUP, remote.files)

    def test_target_change_before_rename_is_rejected(self):
        class RacingRemote(FakeRemote):
            def run(self, command, data=None, timeout=60):
                result = super().run(command, data, timeout)
                if command == f"/bin/cat > {deploy.TARGET_STAGE}":
                    self.files[deploy.TARGET] = b"changed during staging"
                return result

        remote = RacingRemote({deploy.TARGET: NORMAL})
        with self.assertRaisesRegex(ValueError, "changed before rename"):
            deploy.stage(remote, ECID, self.stub, self.normal, self.tc,
                         expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.files[deploy.TARGET], b"changed during staging")
        self.assertEqual(remote.files[deploy.BACKUP], NORMAL)

    def test_restore_is_atomic_and_idempotent(self):
        remote = FakeRemote({deploy.TARGET: BOOTSTRAP, deploy.BACKUP: NORMAL})
        first = deploy.restore_normal(remote, ECID, self.normal, BOOT_HASH,
                                      expected_normal_sha256=NORMAL_HASH)
        second = deploy.restore_normal(remote, ECID, self.normal, BOOT_HASH,
                                       expected_normal_sha256=NORMAL_HASH)
        self.assertTrue(first["device_write_performed"])
        self.assertFalse(second["device_write_performed"])
        self.assertEqual(remote.files[deploy.TARGET], NORMAL)
        self.assertEqual(remote.files[deploy.BACKUP], NORMAL)

    def test_restore_rejects_missing_backup(self):
        remote = FakeRemote({deploy.TARGET: BOOTSTRAP})
        with self.assertRaises(FileNotFoundError):
            deploy.restore_normal(remote, ECID, self.normal, BOOT_HASH,
                                  expected_normal_sha256=NORMAL_HASH)
        self.assertEqual(remote.writes, [])

    def test_live_system_rejects_other_internal_mount(self):
        self.live.stop()
        class MountRemote:
            def run(self, command: str):
                if command == "/sbin/mount":
                    return ("/dev/disk1s9 on /mnt9 (apfs, local, journaled)\n"
                            "/dev/disk1s12 on /mnt10 (apfs, local, journaled)\n")
                raise AssertionError(command)
        with patch.object(deploy, "verify_identity"), patch.object(
                deploy, "_layout", return_value=({"XR26-System": deploy.DEVICE}, {})):
            with self.assertRaisesRegex(ValueError, "sole internal volume"):
                deploy._live_system(MountRemote(), ECID)

    def test_source_rejects_missing_trustcache_hash(self):
        for item in (self.sources, self.live, self.metadata, self.signed):
            item.stop()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bootstrap, normal, tc = (root / name for name in ("bootstrap", "normal", "tc"))
            bootstrap.write_bytes(BOOTSTRAP)
            normal.write_bytes(NORMAL)
            tc.write_bytes(b"tc")
            with patch.object(deploy, "_signed", side_effect=[(BOOTSTRAP, BOOT_HASH),
                                                                (NORMAL, NORMAL_HASH)]), patch.object(
                    deploy, "missing_cdhashes", return_value=["mount_bootstrap"]):
                with self.assertRaisesRegex(ValueError, "TrustCache lacks"):
                    deploy._sources(bootstrap, normal, tc, NORMAL_HASH)

    def test_local_normal_hash_must_match_reviewed_build(self):
        self.sources.stop()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bootstrap, normal, tc = (root / name for name in ("bootstrap", "normal", "tc"))
            bootstrap.write_bytes(BOOTSTRAP)
            normal.write_bytes(NORMAL)
            tc.write_bytes(b"tc")
            with patch.object(deploy, "_signed", side_effect=[(BOOTSTRAP, BOOT_HASH),
                                                                (NORMAL, NORMAL_HASH)]):
                with self.assertRaisesRegex(ValueError, "reviewed build record"):
                    deploy._sources(bootstrap, normal, tc, BOOT_HASH)
