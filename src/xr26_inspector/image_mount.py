"""Read-only temporary image mount with ownership-aware cleanup."""
from __future__ import annotations

import plistlib
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .image_provenance import verify_mounted_os


def _mounted_at(image: Path) -> Path | None:
    info = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))
    matches = []
    for record in info.get("images", []):
        if Path(record.get("image-path", "/nonexistent")).resolve() == image:
            matches.extend(Path(entity["mount-point"]) for entity in record.get("system-entities", [])
                           if entity.get("mount-point"))
    if len(matches) > 1:
        raise ValueError(f"镜像有多个挂载点: {image}")
    return matches[0] if matches else None


@contextmanager
def mounted_os(image: Path, ipsw: Path, verifier=None) -> Iterator[Path]:
    image = image.resolve(strict=True)
    verifier = verifier or verify_mounted_os
    existing = _mounted_at(image)
    if existing is not None:
        verifier(existing, ipsw)
        yield existing
        return
    result = subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-plist", str(image)],
                            capture_output=True, check=True)
    info = plistlib.loads(result.stdout)
    devices = [entity["dev-entry"] for entity in info.get("system-entities", []) if entity.get("dev-entry")]
    mounts = [Path(entity["mount-point"]) for entity in info.get("system-entities", []) if entity.get("mount-point")]
    if not devices:
        raise ValueError(f"挂载后无法识别设备节点: {image}")
    try:
        if len(mounts) != 1:
            raise ValueError(f"挂载后无法唯一识别根目录: {image}")
        verifier(mounts[0], ipsw)
        yield mounts[0]
    finally:
        subprocess.run(["hdiutil", "detach", devices[0]], check=True)
