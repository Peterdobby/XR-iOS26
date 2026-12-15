"""Stage A12 (H11 / g11p) GPU, Metal, ImagingNetworks, and AppleDepth data assets."""
from __future__ import annotations

import json
import hashlib
import os
import shutil
import struct
from pathlib import Path

from .image_provenance import verify_mounted_image

DEFAULT_SUBPATHS = (
    "System/Library/ImagingNetworks",
    "System/Library/Frameworks/Vision.framework",
    "System/Library/VideoProcessors",
    "System/Library/Extensions/AGXMetalA12.bundle/ds.g11p",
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


def stage_h11_assets(ipad_root: Path, out_dir: Path, exclude_rels: set[str] | None = None,
                     ipsw_path: Path | None = None) -> dict:
    """Copy non-Mach-O A12 (H11/g11p) assets from mounted iPad A12 26.0.1 rootfs into out_dir."""
    if not ipad_root.is_dir():
        raise FileNotFoundError(f"iPad A12 rootfs mount not found: {ipad_root}")
    provenance = verify_mounted_image(ipad_root, ipsw_path, ("OS", "Cryptex1,SystemOS")) if ipsw_path else None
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
            if not (in_depth_dir or "h11" in low or "g11p" in low or rel in DEFAULT_SUBPATHS):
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
