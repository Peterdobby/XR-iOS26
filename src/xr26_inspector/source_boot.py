"""Stage stock boot inputs exclusively from the three selected local IPSWs.

This module makes a verified source inventory. It does not label stock images
as an XR-compatible boot chain; kernel, DeviceTree and ramdisk transforms are
separate build steps.
"""
from __future__ import annotations

import hashlib
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .config import load, save

BOARD = {"xr": "n841ap", "ipad": frozenset({"j210ap", "j211ap", "j217ap", "j218ap"}), "phone": "n104ap"}
COMPONENTS = {
    "xr": ("KernelCache", "AOP", "iBSS", "iBEC", "DeviceTree", "RestoreSEP", "ISP", "GFX", "ANE", "SIO"),
    "ipad": ("KernelCache", "RestoreRamDisk", "RestoreTrustCache", "Cryptex1,SystemTrustCache", "GFX", "ANE", "AVE", "SIO"),
    "phone": ("KernelCache", "StaticTrustCache", "Cryptex1,SystemTrustCache", "Cryptex1,AppTrustCache"),
}
RAW = {"xr": ("KernelCache", "AOP", "iBSS", "iBEC", "DeviceTree", "RestoreSEP", "ISP"),
       "ipad": ("KernelCache", "RestoreRamDisk", "RestoreTrustCache", "Cryptex1,SystemTrustCache", "GFX", "ANE", "AVE", "SIO"),
       "phone": ("KernelCache", "StaticTrustCache", "Cryptex1,SystemTrustCache", "Cryptex1,AppTrustCache")}


def digest(path: Path, algorithm: str = "sha256") -> str:
    value = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024**2), b""):
            value.update(block)
    return value.hexdigest()


def selected_identity(manifest: dict, board: str | set[str] | frozenset[str],
                      required_keys: tuple[str, ...] | None = None) -> dict:
    wanted = {board} if isinstance(board, str) else set(board)
    matches = [item for item in manifest.get("BuildIdentities", [])
               if item.get("Info", {}).get("DeviceClass") in wanted
               and item.get("Info", {}).get("Variant") == "Customer Erase Install (IPSW)"]
    if not matches:
        raise ValueError(f"固件中没有支持的 Erase Install 身份: {sorted(wanted)}")
    if len(matches) > 1:
        if isinstance(board, str):
            raise ValueError(f"固件中 {board} 的 Erase Install 身份不唯一")
        signatures = []
        keys = required_keys or tuple(sorted(matches[0].get("Manifest", {})))
        for item in matches:
            signature = tuple((key, item.get("Manifest", {}).get(key, {}).get("Info", {}).get("Path"),
                               item.get("Manifest", {}).get(key, {}).get("Digest", b"").hex())
                              for key in keys)
            signatures.append(signature)
        if any(signature != signatures[0] for signature in signatures[1:]):
            raise ValueError(f"支持的 A12 donor 身份组件不一致，请固定一个 donor board: {sorted(wanted)}")
    return matches[0]


def _extract_member(archive: zipfile.ZipFile, member: str, expected: str,
                    output: Path, *, force: bool) -> dict:
    path = Path(member)
    if (not member or path.is_absolute() or ".." in path.parts
            or member not in archive.namelist()):
        raise ValueError(f"BuildManifest 组件路径无效: {member}")
    info = archive.getinfo(member)
    if info.is_dir() or info.file_size <= 0:
        raise ValueError(f"BuildManifest 组件为空: {member}")
    if not force and output.is_file() and digest(output, "sha384") == expected:
        return {"member": member, "bytes": output.stat().st_size,
                "sha384": expected, "sha256": digest(output), "reused": True}
    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(output.parent).free < info.file_size * 2:
        raise OSError(f"提取启动组件的磁盘空间不足: {member}")
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as temporary:
        temp = Path(temporary.name)
        sha384 = hashlib.sha384()
        sha256 = hashlib.sha256()
        try:
            with archive.open(info) as source:
                while chunk := source.read(8 * 1024**2):
                    sha384.update(chunk)
                    sha256.update(chunk)
                    temporary.write(chunk)
            temporary.flush()
            if (temp.stat().st_size != info.file_size or sha384.hexdigest() != expected):
                raise ValueError(f"IPSW 组件与 BuildManifest SHA-384 不符: {member}")
            temp.replace(output)
        finally:
            temp.unlink(missing_ok=True)
    return {"member": member, "bytes": output.stat().st_size,
            "sha384": expected, "sha256": sha256.hexdigest(), "reused": False}


def _raw_component(container: Path, output: Path, img4_tool: Path, *, force: bool) -> dict:
    stamp = output.with_suffix(output.suffix + ".json")
    source_sha = digest(container)
    old = load(stamp) if not force else {}
    if (old.get("container_sha256") == source_sha and output.is_file()
            and old.get("raw_sha256") == digest(output)):
        return {**old, "reused": True}
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as temporary:
        temp = Path(temporary.name)
    try:
        subprocess.run([str(img4_tool), "-i", str(container), "-o", str(temp)], check=True,
                       stdout=subprocess.DEVNULL)
        if temp.stat().st_size == 0:
            raise ValueError(f"IMG4 解包结果为空: {container}")
        temp.replace(output)
    finally:
        temp.unlink(missing_ok=True)
    result = {"container_sha256": source_sha, "raw_sha256": digest(output),
              "raw_bytes": output.stat().st_size, "reused": False}
    save(stamp, result)
    return result


def stage_ipad_ave(config: dict, output: Path, img4_tool: Path | None = None, *,
                   force: bool = False) -> Path:
    """Extract and verify only the iPad A12 AVE firmware component."""
    ipsw = Path(config["ipad"]).expanduser().resolve(strict=True)
    container = output / "ipad" / "AVE.im4p"
    with zipfile.ZipFile(ipsw) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
        identity = selected_identity(manifest, BOARD["ipad"], ("AVE",))
        item = identity["Manifest"]["AVE"]
        _extract_member(archive, item["Info"]["Path"], item["Digest"].hex(), container, force=force)
    if img4_tool is not None and img4_tool.is_file():
        _raw_component(container, output / "ipad" / "AVE.raw", img4_tool, force=force)
    return container


def stage(config: dict, output: Path, img4_tool: Path, *, force: bool = False,
          verified_hashes: dict[str, str] | None = None,
          roles: tuple[str, ...] | None = None) -> dict:
    """Extract stock boot inputs, verify manifest digests, and unpack needed IM4Ps."""
    if not img4_tool.is_file():
        raise FileNotFoundError(f"缺少 img4 解包工具: {img4_tool}")
    results = {}
    for role in roles or tuple(COMPONENTS):
        ipsw = Path(config[role]).expanduser().resolve(strict=True)
        role_dir = output / role
        results[role] = {"ipsw": str(ipsw),
                         "ipsw_sha256": (verified_hashes or {}).get(role) or digest(ipsw),
                         "components": {}}
        with zipfile.ZipFile(ipsw) as archive:
            manifest = plistlib.loads(archive.read("BuildManifest.plist"))
            identity = selected_identity(manifest, BOARD[role], COMPONENTS[role])
            results[role]["build"] = manifest["ProductBuildVersion"]
            for key in COMPONENTS[role]:
                item = identity["Manifest"][key]
                member = item["Info"]["Path"]
                expected = item["Digest"].hex()
                manifest_key = key
                if key == "RestoreSEP":
                    sep = identity["Manifest"].get("SEP", {})
                    if sep.get("Info", {}).get("Path") != member:
                        raise ValueError("RestoreSEP 与 SEP 没有指向同一 XR 固件文件")
                    expected = sep["Digest"].hex()
                    manifest_key = "SEP"
                safe_name = key.replace(",", "_")
                container = role_dir / f"{safe_name}.im4p"
                record = _extract_member(archive, member, expected, container, force=force)
                record["verified_digest_key"] = manifest_key
                if key in RAW[role]:
                    raw = role_dir / f"{safe_name}.raw"
                    record["payload"] = _raw_component(container, raw, img4_tool, force=force)
                results[role]["components"][key] = record
    report = {"roles": results, "stock_inputs_verified": True,
              "xr_compatible_boot_chain_built": False,
              "remaining_transforms": ["XR iBoot boot args and boot policy",
                  "iPad A12 kernel compatibility and iPhone 11 display kext transplant",
                  "XR DeviceTree disk, SEP, camera, and model configuration",
                  "SSH maintenance ramdisk and device tools",
                  "XR26 disk trustcache and ticketed IMG4 containers"]}
    save(output / "source-inputs.json", report)
    return report
