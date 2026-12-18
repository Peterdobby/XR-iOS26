"""Metal bundles need their data metadata without admitting ARM64 CPU code."""
import hashlib
import json
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import asset_stage


class GPUAssetStageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "official-ipad-root"
        self.output = self.root / "staged"
        self.source.mkdir()

    def put(self, rel: str, data: bytes = b"data") -> None:
        path = self.source / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def test_complete_allowlisted_metal_bundles_keep_data_and_reject_cpu_code(self):
        agx = "System/Library/Extensions/AGXMetalA12.bundle/"
        ub = "System/Library/VideoProcessors/UB.bundle/"
        wanted = {
            agx + "Info.plist": b"AGX info",
            agx + "_CodeSignature/CodeResources": b"AGX resource signature",
            agx + "metal_rt.metallib": b"Metal shader library",
            agx + "AGXMetalStatisticsExternalA12-counters.plist": b"counter metadata",
            agx + "ds.g11p": b"GPU archive",
            ub + "Info.plist": b"UB info",
            ub + "_CodeSignature/CodeResources": b"UB resource signature",
            ub + "default.metallib": b"UB shader library",
            ub + "binaryArchive.g11p": b"UB archive",
            "System/Library/ImagingNetworks/model.H11.bin": b"A12 ML data",
            "System/Library/VideoProcessors/Other.bundle/other.g11p": b"other GPU data",
        }
        for rel, data in wanted.items():
            self.put(rel, data)
        arm64 = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C) + b"\0" * 32
        self.put(agx + "AGXMetalA12", arm64)
        self.put(ub + "UB", arm64)
        self.put("System/Library/VideoProcessors/Other.bundle/Info.plist", b"unrelated metadata")
        self.put("System/Library/VideoProcessors/Other.bundle/CPU.H11", arm64)
        with patch.object(asset_stage, "verify_mounted_image", return_value={"verified": True}) as provenance:
            result = asset_stage.stage_h11_assets(self.source, self.output,
                                                   ipsw_path=self.root / "official-ipad.ipsw")
        provenance.assert_called_once_with(self.source, self.root / "official-ipad.ipsw",
                                           ("OS", "Cryptex1,SystemOS"))
        manifest = json.loads((self.output / "manifest.json").read_text())
        records = {rel: (size, digest) for rel, size, digest in manifest["files"]}
        self.assertEqual(set(records), set(wanted))
        self.assertEqual(result["count"], len(wanted))
        self.assertEqual(result["total_bytes"], sum(map(len, wanted.values())))
        self.assertEqual(manifest["image_provenance"], {"verified": True})
        for rel, data in wanted.items():
            self.assertEqual((self.output / rel).read_bytes(), data)
            self.assertEqual(records[rel], (len(data), hashlib.sha256(data).hexdigest()))
        for rel in (agx + "AGXMetalA12", ub + "UB",
                    "System/Library/VideoProcessors/Other.bundle/Info.plist",
                    "System/Library/VideoProcessors/Other.bundle/CPU.H11"):
            self.assertFalse((self.output / rel).exists())

    def test_bundle_allowlist_does_not_override_explicit_exclusion(self):
        rel = "System/Library/Extensions/AGXMetalA12.bundle/Info.plist"
        self.put(rel, b"official metadata")
        result = asset_stage.stage_h11_assets(self.source, self.output, exclude_rels={rel})
        self.assertEqual(result["count"], 0)
        self.assertFalse((self.output / rel).exists())

    def test_delta_adds_only_missing_bundle_data_using_saved_official_provenance(self):
        agx = "System/Library/Extensions/AGXMetalA12.bundle/"
        ub = "System/Library/VideoProcessors/UB.bundle/"
        self.put(agx + "ds.g11p", b"old GPU archive")
        self.put(ub + "binaryArchive.g11p", b"old video archive")
        self.put("System/Library/ImagingNetworks/model.H11.bin", b"old ML model")
        image = self.root / "image" / "official.dmg"
        image.parent.mkdir()
        image.write_bytes(b"own fixture for a previously verified official image")
        ipsw = self.root / "official.ipsw"
        ipsw.write_bytes(b"own fixture IPSW")
        prior = {"mount_root": str(self.source.resolve()), "image": str(image.resolve()),
                 "image_sha384": "a" * 96, "ipsw": str(ipsw.resolve()),
                 "component": "OS", "manifest_sha384_verified": True,
                 "image_bytes": image.stat().st_size}
        (image.parent / "extraction.json").write_text(json.dumps({
            "image": str(image.resolve()), "ipsw": str(ipsw.resolve()),
            "sha384": prior["image_sha384"], "manifest_sha384_verified": True}))
        info = plistlib.dumps({"images": [{"image-path": str(image.resolve()),
            "system-entities": [{"mount-point": str(self.source.resolve())}]}]})
        with patch.object(asset_stage.subprocess, "check_output", return_value=info), patch.object(
                asset_stage, "verify_mounted_image", side_effect=AssertionError("No full image rehash")):
            first = asset_stage.stage_h11_assets(self.source, self.output, ipsw_path=ipsw,
                                                   verified_provenance=prior)
            self.assertEqual(first["count"], 3)
            saved_provenance = json.loads((self.output / "manifest.json").read_text())["image_provenance"]
            old_files = {str(path.relative_to(self.output)): (path.stat().st_mtime_ns, path.read_bytes())
                         for path in self.output.rglob("*") if path.is_file() and path.name != "manifest.json"}
            additions = {agx + "Info.plist": b"AGX metadata",
                         agx + "_CodeSignature/CodeResources": b"AGX signature",
                         agx + "metal_rt.metallib": b"AGX shaders",
                         ub + "Info.plist": b"UB metadata",
                         ub + "_CodeSignature/CodeResources": b"UB signature",
                         ub + "default.metallib": b"UB shaders"}
            for rel, data in additions.items():
                self.put(rel, data)
            arm64 = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C) + b"\0" * 32
            self.put(agx + "AGXMetalA12", arm64)
            self.put("System/Library/VideoProcessors/Other.bundle/Info.plist", b"not allowlisted")
            result = asset_stage.stage_metal_bundle_delta(self.source, self.output, ipsw,
                                                            verified_provenance=saved_provenance)
            self.assertEqual(result["new_count"], len(additions))
            self.assertEqual(result["new_bytes"], sum(map(len, additions.values())))
            self.assertEqual({row[0] for row in result["new_files"]}, set(additions))
            self.assertEqual(result["total_count"], len(old_files) + len(additions))
            for rel, (mtime_ns, data) in old_files.items():
                self.assertEqual((self.output / rel).stat().st_mtime_ns, mtime_ns)
                self.assertEqual((self.output / rel).read_bytes(), data)
            manifest = json.loads((self.output / "manifest.json").read_text())
            self.assertEqual(manifest["total_bytes"], sum(row[1] for row in manifest["files"]))
            self.assertFalse((self.output / (agx + "AGXMetalA12")).exists())
            self.assertFalse((self.output / "System/Library/VideoProcessors/Other.bundle/Info.plist").exists())
            repeat = asset_stage.stage_metal_bundle_delta(self.source, self.output, ipsw,
                verified_provenance=manifest["image_provenance"])
            self.assertEqual(repeat["new_count"], 0)

    def test_delta_rejects_changed_existing_staged_asset(self):
        agx = "System/Library/Extensions/AGXMetalA12.bundle/"
        self.put(agx + "ds.g11p", b"source")
        self.put("System/Library/VideoProcessors/UB.bundle/binaryArchive.g11p", b"source")
        self.put(agx + "Info.plist", b"new asset")
        self.output.mkdir()
        staged = self.output / (agx + "ds.g11p")
        staged.parent.mkdir(parents=True)
        staged.write_bytes(b"wrong size")
        (self.output / "manifest.json").write_text(json.dumps({
            "files": [[agx + "ds.g11p", 6, hashlib.sha256(b"source").hexdigest()]],
            "total_bytes": 6, "image_provenance": {"manifest_sha384_verified": True}}))
        with self.assertRaisesRegex(ValueError, "missing or changed"):
            asset_stage.stage_metal_bundle_delta(self.source, self.output, self.root / "missing.ipsw")


if __name__ == "__main__":
    unittest.main()
