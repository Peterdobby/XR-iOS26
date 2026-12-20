"""Runtime transport reports must not become immutable boot payloads."""
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import boot, boot_transport, bootchain_build, ticketed_candidate
from xr26_inspector.config import load, save


def record(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


class TransportReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.counter = 0

    def folder(self, label):
        self.counter += 1
        folder = self.root / f"{label}-{self.counter}"
        folder.mkdir()
        return folder

    def candidate(self, role):
        folder = self.folder(role)
        (folder / "ticketed").mkdir()
        raw, old_report = b"ibss", b"old runtime report"
        (folder / "iBSS.raw").write_bytes(raw)
        (folder / "transport-result.json").write_bytes(old_report)
        save(folder / "candidate.json", {"boot_package_created": False,
            "offline_payload_verified": True,
            "files": {"iBSS.raw": record(raw), "transport-result.json": record(old_report)}})
        sequence = boot_transport.MAINTENANCE_SEQUENCE if role == "maintenance" else boot_transport.DISK_SEQUENCE
        files = {}
        for name in {name for name, _ in sequence} | {"iBEC.img4"}:
            data = name.encode()
            (folder / "ticketed" / name).write_bytes(data)
            files[name] = record(data)
        save(folder / "ticketed/packaging.json", {"files": files,
            "final_containers_offline_verified": True, "same_ticket_as_source": True,
            "target": {"CHIP": 0x8020, "BORD": 0x0C, "ECID": 123},
            "apnonce_sha256": "a" * 64, "ticket_sha256": "b" * 64, "boot_profile": "surreal-a12"})
        return folder

    def generic_bundle(self):
        folder = self.folder("bundle")
        (folder / "boot.sh").write_text("#!/bin/sh\n")
        payload = b"raw payload"
        important = b'{"payload-setting": true}'
        old_report = b"old report"
        for name, data in (("iBSS.raw", payload), ("important.json", important),
                           ("transport-result.json", old_report)):
            (folder / name).write_bytes(data)
        save(folder / "readback.json", {"offline_verified": True, "files": {
            "iBSS.raw": record(payload), "important.json": record(important),
            "transport-result.json": record(old_report)}})
        return folder

    def test_record_collection_ignores_runtime_report_but_keeps_other_json_payloads(self):
        folder = self.generic_bundle()
        save(folder / "candidate.json", {})
        files = bootchain_build._records(folder)
        self.assertEqual(set(files), {"iBSS.raw", "important.json"})

    def test_maintenance_and_disk_accept_changed_or_missing_legacy_runtime_report(self):
        self.assertIn(("AOP.img4", "firmware"), boot_transport.DISK_SEQUENCE)
        self.assertLess(
            boot_transport.DISK_SEQUENCE.index(("AOP.img4", "firmware")),
            boot_transport.DISK_SEQUENCE.index(("DeviceTree.img4", "devicetree")))
        self.assertIn(("AOP.img4", "AOP.im4p", "aopf"), bootchain_build.DISK_CONTAINERS)
        source_files = bootchain_build._source_files(self.root, "disk")
        self.assertEqual(source_files["AOP.bin"], self.root / "stock-boot-inputs/xr/AOP.raw")
        self.assertEqual(ticketed_candidate.RAW_PAYLOADS["AOP.img4"], "AOP.bin")
        for role, validate in (("maintenance", boot_transport.validate_maintenance),
                               ("disk", boot_transport.validate_disk)):
            for hash_payloads in (True, False):
                for missing in (False, True):
                    with self.subTest(role=role, hash_payloads=hash_payloads, missing=missing):
                        folder = self.candidate(role)
                        report = folder / "transport-result.json"
                        if missing:
                            report.unlink()
                        else:
                            report.write_bytes(b"a much longer and freshly rewritten runtime report")
                        proof = validate(folder, hash_payloads=hash_payloads)
                        self.assertTrue(proof["offline_verified"])
                        self.assertEqual(proof["payload_hashes_checked"], hash_payloads)

    def test_actual_ibss_corruption_still_fails_both_transport_validators(self):
        for role, validate in (("maintenance", boot_transport.validate_maintenance),
                               ("disk", boot_transport.validate_disk)):
            for hash_payloads in (True, False):
                with self.subTest(role=role, hash_payloads=hash_payloads):
                    folder = self.candidate(role)
                    (folder / "transport-result.json").unlink()
                    (folder / "iBSS.raw").write_bytes(b"IBSS" if hash_payloads else b"wrong size")
                    with self.assertRaisesRegex(ValueError, "iBSS.raw"):
                        validate(folder, hash_payloads=hash_payloads)

    def test_signed_img4_corruption_still_fails_both_transport_validators(self):
        for role, validate in (("maintenance", boot_transport.validate_maintenance),
                               ("disk", boot_transport.validate_disk)):
            for hash_payloads in (True, False):
                with self.subTest(role=role, hash_payloads=hash_payloads):
                    folder = self.candidate(role)
                    (folder / "transport-result.json").unlink()
                    signed = folder / "ticketed/RestoreTrustCache.img4"
                    data = signed.read_bytes()
                    signed.write_bytes(bytes([data[0] ^ 1]) + data[1:] if hash_payloads else data + b"extra")
                    with self.assertRaisesRegex(ValueError, "RestoreTrustCache.img4"):
                        validate(folder, hash_payloads=hash_payloads)

    def test_generic_bundle_ignores_only_exact_runtime_report_name(self):
        for missing in (False, True):
            with self.subTest(missing=missing):
                folder = self.generic_bundle()
                if missing:
                    (folder / "transport-result.json").unlink()
                else:
                    (folder / "transport-result.json").write_bytes(b"new report with different size")
                self.assertEqual(boot.validate_bundle(folder), folder / "boot.sh")
                (folder / "important.json").write_bytes(b"changed important JSON payload")
                with self.assertRaisesRegex(ValueError, "important.json"):
                    boot.validate_bundle(folder)

    def test_generic_bundle_still_rejects_nested_report_paths(self):
        folder = self.generic_bundle()
        metadata = load(folder / "readback.json")
        metadata["files"]["../transport-result.json"] = record(b"outside")
        save(folder / "readback.json", metadata)
        with self.assertRaisesRegex(ValueError, "文件名无效"):
            boot.validate_bundle(folder)

    def fake_img4(self, ticket):
        def run(command, **_):
            source = Path(command[command.index("-i") + 1])
            if "-m" in command:
                Path(command[command.index("-m") + 1]).write_bytes(ticket.read_bytes())
            elif "-M" in command:
                Path(command[command.index("-o") + 1]).write_bytes(b"IM4G:" + source.read_bytes())
            else:
                data = source.read_bytes()
                Path(command[command.index("-o") + 1]).write_bytes(data[5:] if data.startswith(b"IM4G:") else data)
            return subprocess.CompletedProcess(command, 0)
        return run

    def test_refinalizing_reused_output_preserves_report_without_recording_it(self):
        for role, containers in (("maintenance", bootchain_build.MAINTENANCE_CONTAINERS),
                                 ("disk", bootchain_build.DISK_CONTAINERS)):
            with self.subTest(role=role):
                source, output = self.folder("source"), self.folder("output")
                (source / "iBSS.raw").write_bytes(b"ibss")
                for _, input_name, _ in containers:
                    (source / input_name).write_bytes(b"payload:" + input_name.encode())
                bootchain_build._write_bundle(source, "test source", {"boot_mode": role})
                # These are generated after the immutable source report and a
                # previous boot, respectively. Neither should be copied/listed.
                (source / "transport-result.json").write_bytes(b"source runtime report")
                old_report = b"previous output runtime report"
                (output / "transport-result.json").write_bytes(old_report)
                ticket, img4 = self.root / "ticket.im4m", self.root / "img4"
                ticket.write_bytes(b"own test ticket")
                img4.write_bytes(b"own test tool")
                info = {"CHIP": 0x8020, "BORD": 0x0C, "ECID": 123, "apnonce_sha256": "a" * 64}
                with patch.object(bootchain_build, "inspect_ticket", return_value=info), patch.object(
                        bootchain_build.subprocess, "run", side_effect=self.fake_img4(ticket)):
                    bootchain_build.finalize_source_bundle(source, output, ticket, img4, role=role)
                self.assertEqual((output / "transport-result.json").read_bytes(), old_report)
                self.assertFalse((output / "boot.sh").exists())
                for report_name in ("candidate.json", "readback.json"):
                    files = load(output / report_name)["files"]
                    self.assertNotIn("transport-result.json", files)
                    self.assertIn("iBSS.raw", files)
                validate = boot_transport.validate_maintenance if role == "maintenance" else boot_transport.validate_disk
                self.assertTrue(validate(output)["offline_verified"])

    def test_legacy_ticket_finalization_accepts_changed_runtime_report(self):
        source, candidate = self.folder("legacy-source"), self.folder("legacy-candidate")
        (source / "ticketed").mkdir()
        (source / "boot.sh").write_text("#!/bin/sh\n")
        payload = b"own trustcache fixture"
        (source / "RestoreTrustCache.bin").write_bytes(payload)
        signed = b"IM4G:" + payload
        (source / "ticketed/RestoreTrustCache.img4").write_bytes(signed)
        save(source / "readback.json", {"offline_verified": True,
            "files": {"RestoreTrustCache.bin": record(payload)}})
        ticket, img4 = self.root / "legacy-ticket.im4m", self.root / "legacy-img4"
        ticket.write_bytes(b"own legacy ticket")
        img4.write_bytes(b"own legacy tool")
        info = {"CHIP": 0x8020, "BORD": 0x0C, "ECID": 123, "apnonce_sha256": "a" * 64}
        save(source / "ticketed/packaging.json", {"ticket_sha256": record(ticket.read_bytes())["sha256"],
            "target": {key: info[key] for key in ("CHIP", "BORD", "ECID")}, "boot_profile": "surreal-a12",
            "files": {"RestoreTrustCache.img4": {**record(signed), "type": "rtsc",
                                                       "payload_sha256": record(payload)["sha256"]}}})
        (candidate / "RestoreTrustCache.bin").write_bytes(payload)
        old_report = b"old report"
        (candidate / "transport-result.json").write_bytes(b"new and longer runtime report")
        save(candidate / "candidate.json", {"boot_package_created": False, "offline_payload_verified": True,
            "files": {"RestoreTrustCache.bin": record(payload), "transport-result.json": record(old_report)}})
        with patch.object(ticketed_candidate, "inspect_ticket", return_value=info), patch.object(
                ticketed_candidate.subprocess, "run", side_effect=self.fake_img4(ticket)):
            result = ticketed_candidate.finalize_with_ticket(source, candidate, ticket, img4)
        self.assertTrue(result["final_containers_offline_verified"])
        self.assertTrue(result["same_ticket_as_source"])


if __name__ == "__main__":
    unittest.main()
