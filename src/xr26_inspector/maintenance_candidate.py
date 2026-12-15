"""Assemble a nonbootable maintenance ramdisk candidate with a new role helper."""
from __future__ import annotations

import hashlib
import plistlib
import shutil
import subprocess
from pathlib import Path

from .boot import validate_bundle
from .config import load, save
from .trustcache import pack_im4p
from .trustcache_v1 import update_v1


def _digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            sha.update(chunk)
    return sha.hexdigest()


def build_candidate(source_bundle: Path, helper: Path, output: Path,
                    ipsw_tool: Path, img4_tool: Path) -> dict:
    source_bundle = source_bundle.resolve(strict=True)
    validate_bundle(source_bundle)
    for path in (helper, ipsw_tool, img4_tool):
        if not path.is_file():
            raise FileNotFoundError(path)
    source = load(source_bundle / "readback.json")
    inputs = {str(path.resolve()): _digest(path) for path in
              (source_bundle / "readback.json", helper, ipsw_tool, img4_tool)}
    report_path = output / "candidate.json"
    old = load(report_path)
    if (old.get("inputs") == inputs and old.get("offline_payload_verified") is True
            and old.get("boot_package_created") is False
            and not (output / "boot.sh").exists() and not (output / "readback.json").exists() and all(
            (output / name).is_file() and _digest(output / name) == record.get("sha256")
            for name, record in old.get("files", {}).items()) and old.get("files")):
        return {**old, "reused": True}
    if output.exists():
        allowed = set(source["files"]) | {"candidate.json"}
        unexpected = {path.name for path in output.iterdir()} - allowed
        if unexpected:
            raise ValueError(f"维护候选目录含意外文件: {sorted(unexpected)}")
    output.mkdir(parents=True, exist_ok=True)
    image = output / "RestoreRamDisk.dmg"
    shutil.copyfile(source_bundle / image.name, image)
    mounted = plistlib.loads(subprocess.check_output(["hdiutil", "attach", "-nobrowse", "-plist", str(image)]))
    devices = [row["dev-entry"] for row in mounted.get("system-entities", []) if row.get("dev-entry")]
    mounts = [Path(row["mount-point"]) for row in mounted.get("system-entities", []) if row.get("mount-point")]
    if not devices:
        raise ValueError("维护镜像挂载后没有设备节点")
    try:
        if len(mounts) != 1:
            raise ValueError("维护镜像挂载点不唯一")
        destination = mounts[0] / "usr/local/bin/xr26_roleblock"
        if not destination.is_file():
            raise FileNotFoundError(f"维护镜像缺少角色工具: {destination}")
        shutil.copyfile(helper, destination)
        destination.chmod(0o755)
        if _digest(destination) != _digest(helper):
            raise ValueError("维护镜像内角色工具回读不符")
    finally:
        subprocess.run(["hdiutil", "detach", devices[0]], check=True)
    tc_bin = output / "RestoreTrustCache.bin"
    tc_info = update_v1(source_bundle / tc_bin.name, tc_bin, {"xr26_roleblock": helper})
    pack_im4p(tc_bin, output / "RestoreTrustCache.im4p", "1", str(ipsw_tool), str(img4_tool))
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(image), "--type", "rdsk",
                    "--version", "1", "--compress", "none", "--output",
                    str(output / "RestoreRamDisk.im4p"), "--no-color"], check=True)
    verify = output / "RestoreRamDisk.verify.dmg"
    try:
        subprocess.run([str(img4_tool), "-i", str(output / "RestoreRamDisk.im4p"), "-o", str(verify)], check=True)
        if _digest(verify) != _digest(image):
            raise ValueError("维护 ramdisk IM4P 载荷回读不符")
    finally:
        verify.unlink(missing_ok=True)
    changed = {"RestoreRamDisk.dmg", "RestoreRamDisk.im4p",
               "RestoreTrustCache.bin", "RestoreTrustCache.im4p"}
    for name in source["files"]:
        if name not in changed:
            shutil.copyfile(source_bundle / name, output / name)
    files = {name: {"bytes": (output / name).stat().st_size, "sha256": _digest(output / name)}
             for name in source["files"]}
    report = {"source_bundle": str(source_bundle), "inputs": inputs,
              "helper_sha256": _digest(helper), "trustcache": tc_info,
              "files": files, "offline_payload_verified": True,
              "offline_verified": False, "ticketed": False,
              "boot_package_created": False, "device_tested": False, "boot_result": "unknown"}
    save(report_path, report)
    return {**report, "reused": False}
