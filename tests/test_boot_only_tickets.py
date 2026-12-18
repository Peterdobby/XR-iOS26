"""Fresh tickets on boot-only commands must precede transport, never installation."""
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

from xr26_inspector import cli
from xr26_inspector.config import save


class BootOnlyTicketTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.workspace = self.root / "xr26-inspector"
        self.config = {"workspace": str(self.root),
                       **{role: str(self.root / f"{role}.ipsw") for role in ("xr", "ipad", "phone")}}
        self.config_file = self.root / "config.json"
        save(self.config_file, self.config)
        self.ticket = self.root / "current.im4m"
        self.ticket.write_bytes(b"own current ticket fixture")
        self.tools = {}
        for name in ("irecovery", "tsschecker", "img4", "loader"):
            tool = self.root / name
            tool.write_bytes(b"own tool fixture")
            self.tools[name] = tool
        self.sources = {}
        for role in ("maintenance", "disk"):
            source = self.root / f"source-{role}"
            source.mkdir()
            self.sources[role] = source
        self.manifest({"source_bootchain": {f"{role}_raw": str(source)
                                            for role, source in self.sources.items()}})

    def manifest(self, value):
        save(self.workspace / "make-custom.json", value)

    def candidate(self, role):
        return self.workspace / ("maintenance-candidate-v12o" if role == "maintenance" else "boot-candidate-v59")

    def run_cli(self, role, flags, *, fetch_error=None, finalize_error=None):
        order = []
        def fetched(*_, **__):
            order.append("fetch")
            if fetch_error:
                raise fetch_error
            return {"ticket": str(self.ticket)}
        def packaged(*_, **__):
            order.append("package")
            if finalize_error:
                raise finalize_error
            return {}
        def transported(name):
            def run(*_, **__):
                order.append(f"boot-{name}")
                return {"boot_result": "unknown"}
            return run
        mocks = {"fetch": Mock(side_effect=fetched), "raw": Mock(side_effect=packaged),
                 "legacy": Mock(side_effect=packaged),
                 **{name: Mock(side_effect=transported(name)) for name in ("maintenance", "disk")}}
        arguments = [f"boot-{role}-candidate", "--irecovery-tool", str(self.tools["irecovery"]),
                     "--tsschecker", str(self.tools["tsschecker"]), "--img4-tool", str(self.tools["img4"]),
                     "--loader", str(self.tools["loader"]), *flags]
        with ExitStack() as stack:
            stack.enter_context(patch.object(cli, "CONFIG", self.config_file))
            stack.enter_context(patch("builtins.print"))
            stack.enter_context(patch.object(cli, "logging"))
            stack.enter_context(patch.object(cli.ticket_fetch, "fetch", mocks["fetch"]))
            stack.enter_context(patch.object(cli.bootchain_build, "finalize_source_bundle", mocks["raw"]))
            stack.enter_context(patch.object(cli.ticketed_candidate, "finalize_with_ticket", mocks["legacy"]))
            stack.enter_context(patch.object(cli.boot_transport, "boot_maintenance", mocks["maintenance"]))
            stack.enter_context(patch.object(cli.boot_transport, "boot_disk", mocks["disk"]))
            # Boot-only commands must never enter an install or firmware build.
            stack.enter_context(patch.object(cli.workflow, "flash", side_effect=AssertionError("No installation")))
            stack.enter_context(patch.object(cli.workflow, "make_custom", side_effect=AssertionError("No firmware rebuild")))
            result = cli.main(arguments)
        return result, order, mocks

    def test_each_boot_only_role_fetches_and_retickets_raw_source_before_transport(self):
        for role in ("maintenance", "disk"):
            with self.subTest(role=role):
                result, order, mocks = self.run_cli(role, ["--execute", "--fetch-ticket"])
                self.assertEqual(result, 0)
                self.assertEqual(order, ["fetch", "package", f"boot-{role}"])
                mocks["fetch"].assert_called_once_with(self.config, self.tools["irecovery"],
                    self.tools["tsschecker"], self.workspace / "private-tickets")
                mocks["raw"].assert_called_once_with(self.sources[role], self.candidate(role),
                    self.ticket, self.tools["img4"], role=role)
                mocks["legacy"].assert_not_called()
                self.assertTrue(mocks[role].call_args.kwargs["execute"])
                self.assertIsNone(mocks[role].call_args.kwargs["serial"])
                other = "disk" if role == "maintenance" else "maintenance"
                mocks[other].assert_not_called()

    def test_legacy_source_fallback_allows_current_nonce_repackaging_for_both_roles(self):
        self.manifest({"source_bundles": {role: str(source) for role, source in self.sources.items()}})
        for role in ("maintenance", "disk"):
            with self.subTest(role=role):
                result, order, mocks = self.run_cli(role, ["--execute", "--fetch-ticket"])
                self.assertEqual(result, 0)
                self.assertEqual(order, ["fetch", "package", f"boot-{role}"])
                mocks["legacy"].assert_called_once_with(self.sources[role], self.candidate(role),
                    self.ticket, self.tools["img4"], allow_fresh=True)
                mocks["raw"].assert_not_called()

    def test_no_execute_does_not_fetch_or_repackage_even_when_requested(self):
        for role in ("maintenance", "disk"):
            with self.subTest(role=role):
                result, order, mocks = self.run_cli(role, ["--fetch-ticket"])
                self.assertEqual(result, 0)
                self.assertEqual(order, [f"boot-{role}"])
                self.assertFalse(mocks[role].call_args.kwargs["execute"])
                for name in ("fetch", "raw", "legacy"):
                    mocks[name].assert_not_called()

    def test_execute_without_fetch_preserves_existing_ticket_behavior(self):
        for role in ("maintenance", "disk"):
            with self.subTest(role=role):
                result, order, mocks = self.run_cli(role, ["--execute"])
                self.assertEqual(result, 0)
                self.assertEqual(order, [f"boot-{role}"])
                mocks["fetch"].assert_not_called()

    def test_serial_capture_arguments_are_preserved_after_ticket_refresh(self):
        serial = self.root / "serial-device"
        for role in ("maintenance", "disk"):
            with self.subTest(role=role):
                result, _, mocks = self.run_cli(role, ["--execute", "--fetch-ticket",
                                                     "--capture-serial", "--serial", str(serial)])
                self.assertEqual(result, 0)
                self.assertEqual(mocks[role].call_args.kwargs["serial"], serial)
                self.assertEqual(mocks[role].call_args.kwargs["log_dir"], self.workspace / "logs" / role)

    def test_missing_source_record_fails_before_fetch_or_boot(self):
        self.manifest({})
        result, order, mocks = self.run_cli("maintenance", ["--execute", "--fetch-ticket"])
        self.assertEqual(result, 1)
        self.assertEqual(order, [])
        mocks["fetch"].assert_not_called()
        mocks["maintenance"].assert_not_called()

    def test_ticket_failure_stops_before_repackaging_and_transport(self):
        result, order, mocks = self.run_cli("disk", ["--execute", "--fetch-ticket"],
                                            fetch_error=RuntimeError("TSS test failure"))
        self.assertEqual(result, 1)
        self.assertEqual(order, ["fetch"])
        mocks["raw"].assert_not_called()
        mocks["disk"].assert_not_called()

    def test_repackaging_failure_stops_before_transport(self):
        result, order, mocks = self.run_cli("maintenance", ["--execute", "--fetch-ticket"],
                                            finalize_error=RuntimeError("IMG4 test failure"))
        self.assertEqual(result, 1)
        self.assertEqual(order, ["fetch", "package"])
        mocks["maintenance"].assert_not_called()

    def test_disk_boot_rejects_source_candidate_trustcache_mismatch(self):
        source = self.workspace / "source-disk-bundle"
        source.mkdir()
        (source / "RestoreTrustCache.bin").write_bytes(b"refreshed trust cache")
        candidate = self.candidate("disk")
        candidate.mkdir()
        (candidate / "RestoreTrustCache.bin").write_bytes(b"old trust cache")
        save(candidate / "candidate.json", {"source_bundle": str(source.resolve())})
        result, order, mocks = self.run_cli("disk", ["--execute"])
        self.assertEqual(result, 1)
        self.assertEqual(order, [])
        mocks["disk"].assert_not_called()
