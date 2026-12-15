"""Bind a mounted iPad OS image to the selected IPSW BuildManifest digest."""
from __future__ import annotations

import hashlib
import plistlib
import subprocess
import zipfile
from pathlib import Path


def verify_mounted_image(root: Path, ipsw: Path, allowed_components: tuple[str, ...] = ("OS",),
                         boards: frozenset[str] = frozenset({"j210ap", "j211ap", "j217ap", "j218ap"})) -> dict:
    root = root.resolve(strict=True)
    mounts = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))
    matches = []
    for image in mounts.get("images", []):
        for entity in image.get("system-entities", []):
            mountpoint = entity.get("mount-point")
            if mountpoint and Path(mountpoint).resolve() == root:
                matches.append(Path(image["image-path"]).resolve(strict=True))
    if len(matches) != 1:
        raise ValueError(f"无法将挂载点唯一对应到磁盘镜像: {root}")
    image = matches[0]
    digest = hashlib.sha384()
    with image.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            digest.update(chunk)
    actual = digest.digest()
    with zipfile.ZipFile(ipsw) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
    acceptable = {
        (key, identity["Manifest"][key]["Digest"])
        for identity in manifest["BuildIdentities"]
        if identity.get("Info", {}).get("DeviceClass") in boards
        for key in allowed_components if key in identity.get("Manifest", {})
    }
    components = sorted(key for key, digest_value in acceptable if actual == digest_value)
    if not components:
        raise ValueError(f"挂载镜像 SHA-384 与所选 iPad IPSW 的镜像清单不符: {image}")
    return {"mount_root": str(root), "image": str(image), "image_sha384": actual.hex(),
            "ipsw": str(ipsw.resolve()), "component": components[0], "manifest_sha384_verified": True}


def verify_mounted_os(root: Path, ipsw: Path) -> dict:
    return verify_mounted_image(root, ipsw, ("OS",))


def verify_mounted_phone_os(root: Path, ipsw: Path) -> dict:
    return verify_mounted_image(root, ipsw, ("OS",), frozenset({"n104ap"}))
