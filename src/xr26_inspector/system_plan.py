"""Offline inventory for the three images required by the experimental XR volumes."""
from __future__ import annotations

import hashlib
import plistlib
import zipfile
from pathlib import Path

from .config import save
from .image_extract import IMAGE_TYPES

TARGETS = {
    "phone-os": "XR26-System",
    "ipad-system": "XR26-SysOS",
    "phone-app": "XR26-AppOS",
}
NATIVE_VOLUMES = ("System", "Data", "xART", "Baseband Data", "Hardware", "Preboot", "Update", "User")


def plan_images(config: dict, images: dict[str, Path], report_path: Path) -> dict:
    result = {"target_volumes": {}, "native_volumes_expected": list(NATIVE_VOLUMES),
              "device_layout_verified": False, "device_write_performed": False}
    for kind, volume in TARGETS.items():
        image = images[kind].resolve(strict=True)
        role, component, boards = IMAGE_TYPES[kind]
        ipsw = Path(config[role]).resolve(strict=True)
        with zipfile.ZipFile(ipsw) as archive:
            manifest = plistlib.loads(archive.read("BuildManifest.plist"))
        expected = {item["Manifest"][component]["Digest"] for item in manifest["BuildIdentities"]
                    if item.get("Info", {}).get("DeviceClass") in boards
                    and component in item.get("Manifest", {})}
        if len(expected) != 1:
            raise ValueError(f"{kind} 在 IPSW 清单中有歧义")
        sha = hashlib.sha384()
        with image.open("rb") as stream:
            for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
                sha.update(chunk)
        if sha.digest() not in expected:
            raise ValueError(f"{kind} 镜像与所选 IPSW 清单不符: {image}")
        result["target_volumes"][volume] = {"image": str(image), "bytes": image.stat().st_size,
                                            "sha384": sha.hexdigest(), "source_ipsw": str(ipsw),
                                            "manifest_component": component, "manifest_sha384_verified": True}
    save(report_path, result)
    return result
