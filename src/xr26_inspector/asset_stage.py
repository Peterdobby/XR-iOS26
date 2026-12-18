"""Stage A12 (H11 / g11p) GPU, Metal, ImagingNetworks, and AppleDepth data assets."""
from __future__ import annotations

import json
import hashlib
import os
import plistlib
import shutil
import struct
import subprocess
from pathlib import Path

from .image_provenance import verify_mounted_image

DEFAULT_SUBPATHS = (
    "System/Library/ImagingNetworks",
    "System/Library/Frameworks/Vision.framework",
    "System/Library/VideoProcessors",
    "System/Library/Extensions/AGXMetalA12.bundle",
    "System/Library/Pearl/DCNKernels/DCNKernels_H11_iPad.bin",
    "System/Library/PrivateFrameworks/AppleDepth.framework/MLModels/ARCylon-H11",
    "System/Library/PrivateFrameworks/AppleDepth.framework/MLModels/CVM4-H11",
    "System/Library/PrivateFrameworks/CMImaging.framework",
    "System/Library/PrivateFrameworks/AppleCVA.framework",
    "System/Library/PrivateFrameworks/AppleCVAPhoto.framework",
    "System/Library/PrivateFrameworks/Portrait.framework",
    "System/Library/PrivateFrameworks/Quagga.framework",
    "System/Library/PrivateFrameworks/ANSTKit.framework",
    "System/Library/PrivateFrameworks/CoreSceneUnderstanding.framework",
    "System/Library/PrivateFrameworks/DeepVideoProcessingCore.framework",
    "System/Library/PrivateFrameworks/FRC.framework",
    "System/Library/PrivateFrameworks/MediaAnalysis.framework",
    "System/Library/PrivateFrameworks/TextRecognition.framework",
    "System/Library/PrivateFrameworks/VisionCore.framework",
    "System/Library/PrivateFrameworks/VideoProcessing.framework",
)

# The earlier live Metal route installed these entire signed data bundles.
# Their executable images are in the A12 dyld cache; a standalone ARM64 CPU
# Mach-O is still rejected below if a source IPSW adds one.
COMPLETE_DATA_BUNDLES = (
    "System/Library/Extensions/AGXMetalA12.bundle",
    "System/Library/VideoProcessors/UB.bundle",
)


def is_arm64_cpu_macho(path: Path) -> bool:
    """Reject ARM64 CPU code while preserving GPU Mach-O archives."""
    try:
        with path.open("rb") as f:
            hdr = f.read(8)
            if len(hdr) < 8:
                return False
            magic = hdr[:4]
            if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
                return struct.unpack(">I", hdr[4:8])[0] == 0x0100000C
            if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
                return struct.unpack("<I", hdr[4:8])[0] == 0x0100000C
            if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf",
                         b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"):
                endian = ">" if magic[:2] == b"\xca\xfe" else "<"
                count = struct.unpack(endian + "I", hdr[4:8])[0]
                if count > 100:
                    return True
                arch_size = 32 if magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca") else 20
                for _ in range(count):
                    arch = f.read(arch_size)
                    if len(arch) < arch_size:
                        return True
                    if struct.unpack(endian + "I", arch[:4])[0] == 0x0100000C:
                        return True
                return False
    except OSError:
        return False
    return False


def _provenance(ipad_root: Path, ipsw_path: Path | None,
                verified_provenance: dict | None) -> dict | None:
    if ipsw_path is None:
        if verified_provenance is not None:
            raise ValueError("Cached image provenance requires an IPSW path")
        return None
    if verified_provenance is None:
        return verify_mounted_image(ipad_root, ipsw_path, ("OS", "Cryptex1,SystemOS"))
    prior = verified_provenance
    image_name = prior.get("image") if isinstance(prior, dict) else None
    if (not isinstance(prior, dict) or prior.get("manifest_sha384_verified") is not True
            or prior.get("component") not in
            ("OS", "Cryptex1,SystemOS") or not isinstance(image_name, str)):
        raise ValueError("Saved iPad image provenance is incomplete")
    image = Path(image_name).resolve(strict=True)
    ipsw = ipsw_path.resolve(strict=True)
    if prior.get("ipsw") != str(ipsw) or not isinstance(prior.get("image_sha384"), str):
        raise ValueError("Saved iPad image provenance does not match the selected IPSW")
    extraction = json.loads((image.parent / "extraction.json").read_text())
    if (extraction.get("manifest_sha384_verified") is not True
            or extraction.get("image") != str(image)
            or extraction.get("ipsw") != str(ipsw)
            or extraction.get("sha384") != prior["image_sha384"]):
        raise ValueError("Saved iPad image extraction and staging reports disagree")
    mounted = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))
    matches = [Path(item["image-path"]).resolve(strict=True)
               for item in mounted.get("images", [])
               for entity in item.get("system-entities", [])
               if entity.get("mount-point") and Path(entity["mount-point"]).resolve() == ipad_root.resolve()]
    if len(matches) != 1 or matches[0] != image or image.stat().st_size <= 0:
        raise ValueError("Mounted iPad OS does not match the previously verified image")
    if prior.get("image_bytes") is not None and prior["image_bytes"] != image.stat().st_size:
        raise ValueError("Mounted iPad OS size changed since verification")
    # Older reports lack image_bytes. Their prior full SHA-384 verification is
    # reused by exact path and matching extraction record, like F/R fast mode.
    return {**prior, "mount_root": str(ipad_root.resolve()), "image_bytes": image.stat().st_size,
            "cached_verification_reused": True}


def stage_h11_assets(ipad_root: Path, out_dir: Path, exclude_rels: set[str] | None = None,
                     ipsw_path: Path | None = None,
                     verified_provenance: dict | None = None) -> dict:
    """Copy non-Mach-O A12 (H11/g11p) assets from mounted iPad A12 26.0.1 rootfs into out_dir."""
    if not ipad_root.is_dir():
        raise FileNotFoundError(f"iPad A12 rootfs mount not found: {ipad_root}")
    provenance = _provenance(ipad_root, ipsw_path, verified_provenance)
    out_dir.mkdir(parents=True, exist_ok=True)
    skip = exclude_rels or set()
    files: list[list] = []
    total_bytes = 0

    for sub in DEFAULT_SUBPATHS:
        target = ipad_root / sub
        if target.is_file():
            candidates = [target]
        elif target.is_dir():
            candidates = [Path(dp) / fn for dp, _, fns in os.walk(target) for fn in fns]
        else:
            continue

        for fp in sorted(candidates):
            if fp.is_symlink():
                continue
            rel = str(fp.relative_to(ipad_root))
            if rel in skip:
                continue
            low = rel.lower()
            in_depth_dir = (
                "AppleDepth.framework/MLModels/ARCylon-H11/" in rel
                or "AppleDepth.framework/MLModels/CVM4-H11/" in rel
            )
            complete_bundle_file = any(rel.startswith(bundle + "/") for bundle in COMPLETE_DATA_BUNDLES)
            if not (complete_bundle_file or in_depth_dir or "h11" in low or "g11p" in low
                    or rel in DEFAULT_SUBPATHS):
                continue
            if is_arm64_cpu_macho(fp):
                continue
            dst = out_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fp, dst)
            sz = fp.stat().st_size
            digest = hashlib.sha256()
            with fp.open("rb") as stream:
                for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
                    digest.update(chunk)
            total_bytes += sz
            files.append([rel, sz, digest.hexdigest()])

    manifest = {"files": files, "total_bytes": total_bytes, "source_root": str(ipad_root.resolve()),
                "image_provenance": provenance}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf8")
    return {"count": len(files), "total_bytes": total_bytes, "out_dir": str(out_dir)}


def stage_metal_bundle_delta(ipad_root: Path, out_dir: Path, ipsw_path: Path,
                             *, verified_provenance: dict | None = None) -> dict:
    """Add only missing files from the two reviewed A12 GPU data bundles.

    The existing H11 manifest and its file sizes must be intact. This path
    copies only the delta and leaves the other staged assets untouched.
    """
    if not ipad_root.is_dir():
        raise FileNotFoundError(ipad_root)
    manifest_path = out_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    rows = manifest.get("files")
    if not isinstance(rows, list) or any(not isinstance(row, list) or len(row) != 3
                                         or not isinstance(row[0], str) or not isinstance(row[1], int)
                                         for row in rows):
        raise ValueError("Existing A12 asset manifest is incomplete")
    existing = {row[0]: row for row in rows}
    if len(existing) != len(rows) or sum(row[1] for row in rows) != manifest.get("total_bytes"):
        raise ValueError("Existing A12 asset manifest has duplicate or inconsistent files")
    for rel, size, _ in rows:
        target = out_dir / rel
        if (not rel.startswith("System/Library/") or ".." in Path(rel).parts
                or not target.is_file() or target.is_symlink() or target.stat().st_size != size):
            raise ValueError(f"Existing staged A12 asset is missing or changed: {rel}")
    prior = manifest.get("image_provenance")
    if not isinstance(prior, dict) or prior.get("manifest_sha384_verified") is not True:
        raise ValueError("Existing A12 asset manifest has no verified source image")
    if verified_provenance is not None and verified_provenance != prior:
        raise ValueError("The supplied iPad provenance differs from the staged manifest")
    provenance = _provenance(ipad_root, ipsw_path, verified_provenance or None)
    if prior and (prior.get("image") != provenance.get("image")
                  or prior.get("image_sha384") != provenance.get("image_sha384")):
        raise ValueError("The mounted iPad OS differs from the original A12 asset source")

    added = []
    for bundle in COMPLETE_DATA_BUNDLES:
        source = ipad_root / bundle
        if not source.is_dir() or source.is_symlink():
            raise FileNotFoundError(f"Official iPad GPU data bundle is missing: {source}")
        for file in sorted(path for path in source.rglob("*") if path.is_file() and not path.is_symlink()):
            if is_arm64_cpu_macho(file):
                continue
            rel = str(file.relative_to(ipad_root))
            data = file.read_bytes()
            size, digest = len(data), hashlib.sha256(data).hexdigest()
            if rel in existing:
                if existing[rel] != [rel, size, digest]:
                    raise ValueError(f"Previously staged A12 GPU asset differs from official iPad source: {rel}")
                continue
            target = out_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                if target.is_symlink() or not target.is_file() or target.read_bytes() != data:
                    raise ValueError(f"Unlisted staged A12 GPU asset conflicts with the official source: {rel}")
            else:
                target.write_bytes(data)
            if target.read_bytes() != data:
                raise ValueError(f"Staged A12 GPU asset failed readback: {rel}")
            added.append([rel, size, digest])

    if added:
        manifest["files"] = rows + added
        manifest["total_bytes"] = sum(row[1] for row in manifest["files"])
        manifest["source_root"] = str(ipad_root.resolve())
        manifest["image_provenance"] = provenance
        temporary = manifest_path.with_name("manifest.json.building")
        try:
            temporary.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf8")
            temporary.replace(manifest_path)
        finally:
            temporary.unlink(missing_ok=True)
    return {"new_files": added, "new_count": len(added),
            "new_bytes": sum(row[1] for row in added), "total_count": len(rows) + len(added),
            "out_dir": str(out_dir)}
