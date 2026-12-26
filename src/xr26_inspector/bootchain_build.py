"""Assemble XR disk and maintenance boot bundles from local IPSW inputs."""
from __future__ import annotations

import hashlib
import plistlib
import shutil
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

from . import device_tree_build, disk_ssh, iboot_build, kernel_build, ramdisk_build, source_boot
from .boot import MUTABLE_BUNDLE_REPORTS, validate_bundle
from .config import load, save
from .source_boot import digest
from .ticket_meta import inspect_ticket
from .trustcache import get_cdhash, missing_cdhashes, pack_im4p
from .trustcache_v1 import code_directory_hashes, update_v1

DISK_CONTAINERS = (
    ("iBEC.img4", "iBEC.im4p", "ibec"),
    ("RestoreTrustCache.img4", "RestoreTrustCache.im4p", "rtsc"),
    ("AOP.img4", "AOP.im4p", "aopf"),
    ("DeviceTree.img4", "DeviceTree.im4p", "rdtr"),
    ("KernelCache.img4", "KernelCache.im4p", "rkrn"),
    ("GFX.img4", "GFX.im4p", "gfxf"),
    ("ANE.img4", "ANE.im4p", "anef"),
    ("AVE.img4", "AVE.im4p", "avef"),
    ("SIO.img4", "SIO.im4p", "siof"),
    ("ISP.img4", "ISP.im4p", "ispf"),
    ("SEP.img4", "RestoreSEP.im4p", "rsep"),
)
MAINTENANCE_CONTAINERS = (
    ("iBEC.img4", "iBEC.im4p", "ibec"),
    ("RestoreTrustCache.img4", "RestoreTrustCache.im4p", "rtsc"),
    ("RestoreRamDisk.img4", "RestoreRamDisk.im4p", "rdsk"),
    ("DeviceTree.img4", "DeviceTree.im4p", "rdtr"),
    ("KernelCache.img4", "KernelCache.im4p", "rkrn"),
    ("GFX.img4", "GFX.im4p", "gfxf"),
    ("ANE.img4", "ANE.im4p", "anef"),
    ("SIO.img4", "SIO.im4p", "siof"),
)
DISK_TICKET_SEQUENCE = tuple(name for name, _, _ in DISK_CONTAINERS)
MAINTENANCE_TICKET_SEQUENCE = tuple(name for name, _, _ in MAINTENANCE_CONTAINERS)


def _records(folder: Path) -> dict:
    return {path.name: {"bytes": path.stat().st_size, "sha256": digest(path)}
            for path in sorted(folder.iterdir()) if path.is_file() and path.name not in
            {"readback.json", "candidate.json", "boot.sh"} | MUTABLE_BUNDLE_REPORTS}


def _write_bundle(folder: Path, label: str, metadata: dict) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    records = _records(folder)
    report = {"label": label, "files": records, "offline_verified": True,
              "boot_package_created": False, "ticketed": False,
              "source_only": True, "device_tested": False, "boot_result": "unknown", **metadata}
    save(folder / "readback.json", report)
    save(folder / "candidate.json", {"source_bundle": str(folder.resolve()), **report,
                                      "offline_payload_verified": True})
    launcher = "#!/bin/sh\nset -eu\nprintf '%s\\n' 'XR26 candidate is offline-verified; use ./xr26.sh boot-*.'\n"
    (folder / "boot.sh").write_text(launcher)
    (folder / "boot.sh").chmod(0o755)
    return report


def _parse_v2(path: Path) -> dict[bytes, bytes]:
    raw = path.read_bytes()
    version, _, count = struct.unpack_from("<I16sI", raw)
    if version != 2 or len(raw) != 24 + 24 * count:
        raise ValueError(f"TrustCache v2 格式错误: {path}")
    return {raw[24 + 24 * i:44 + 24 * i]: raw[44 + 24 * i:48 + 24 * i]
            for i in range(count)}


def _merge_v2(sources: tuple[Path, ...], binaries: dict[str, Path], output: Path,
              ipsw_tool: Path, img4_tool: Path) -> dict:
    entries: dict[bytes, bytes] = {}
    source_counts = {}
    for path in sources:
        part = _parse_v2(path)
        source_counts[str(path)] = len(part)
        entries.update(part)
    added = {}
    for name, path in binaries.items():
        cdhash = get_cdhash(path)
        entries[cdhash] = bytes((2, 0, 0, 0))
        added[name] = cdhash.hex()
    ordered = sorted(entries)
    body = b"".join(item + entries[item] for item in ordered)
    raw = struct.pack("<I16sI", 2, hashlib.sha256(body).digest()[:16], len(ordered)) + body
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(raw)
    im4p = output.with_suffix(".im4p")
    pack_im4p(output, im4p, "2", str(ipsw_tool), str(img4_tool))
    return {"version": 2, "entries": len(ordered), "source_counts": source_counts,
            "added": added, "bin_sha256": digest(output), "im4p_sha256": digest(im4p)}


def _extract_ssh_for_tc(payload: Path, output: Path) -> dict[str, Path]:
    result = {}
    with tarfile.open(payload, "r:gz") as archive:
        for member in ramdisk_build.SSH_ENTRIES:
            info = archive.getmember(member)
            if not info.isfile() or info.issym() or info.islnk():
                raise ValueError(f"SSH payload 项不是普通文件: {member}")
            destination = output / member
            destination.parent.mkdir(parents=True, exist_ok=True)
            stream = archive.extractfile(info)
            if stream is None:
                raise ValueError(f"SSH payload 无法读取: {member}")
            with stream, destination.open("wb") as target:
                shutil.copyfileobj(stream, target, length=1024 * 1024)
            destination.chmod(0o755 if not member.endswith("host_key") else 0o600)
            if member.startswith(("usr/local/bin/", "bin/", "usr/bin/", "usr/sbin/")):
                result[member] = destination
    return result


def _build_v1(source: Path, helper: Path, service: Path, fastcopy: Path,
              ssh_payload: Path, output: Path) -> dict:
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        ssh = _extract_ssh_for_tc(ssh_payload, Path(temporary))
        binaries = {"xr26_roleblock": helper, "xrdiag": service,
                    "xr26_fastcopy": fastcopy, **ssh}
        result = update_v1(source, output, binaries)
    im4p = output.with_suffix(".im4p")
    return {**result, "im4p_path": str(im4p)}


def _copy(source: Path, folder: Path, name: str | None = None) -> Path:
    destination = folder / (name or source.name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.is_file() or digest(destination) != digest(source):
        shutil.copyfile(source, destination)
    return destination


def _source_files(root: Path, role: str) -> dict[str, Path]:
    stock = root / "stock-boot-inputs"
    if role == "disk":
        return {
            "iBSS.raw": root / "source-iboot/iBSS.raw", "iBEC.raw": root / "source-iboot/iBEC.raw",
            "iBEC.im4p": root / "source-iboot/iBEC.im4p", "KernelCache.macho": root / "source-kernel/KernelCache.macho",
            "KernelCache.im4p": root / "source-kernel/KernelCache.im4p", "DeviceTree.dtb": root / "source-devicetree/DeviceTree.dtb",
            "DeviceTree.im4p": root / "source-devicetree/DeviceTree.im4p", "RestoreTrustCache.bin": root / "source-disk-tc/RestoreTrustCache.bin",
            "RestoreTrustCache.im4p": root / "source-disk-tc/RestoreTrustCache.im4p", "RestoreSEP.bin": stock / "xr/RestoreSEP.raw",
            "RestoreSEP.im4p": stock / "xr/RestoreSEP.im4p", "ISP.bin": stock / "xr/ISP.raw", "ISP.im4p": stock / "xr/ISP.im4p",
            "AOP.bin": stock / "xr/AOP.raw", "AOP.im4p": stock / "xr/AOP.im4p",
            "GFX.im4p": stock / "ipad/GFX.im4p", "ANE.im4p": stock / "ipad/ANE.im4p", "AVE.im4p": stock / "ipad/AVE.im4p", "SIO.im4p": stock / "ipad/SIO.im4p",
        }
    return {
        "iBSS.raw": root / "source-maint-iboot/iBSS.raw", "iBEC.raw": root / "source-maint-iboot/iBEC.raw",
        "iBEC.im4p": root / "source-maint-iboot/iBEC.im4p", "KernelCache.macho": root / "source-maint-kernel/KernelCache.macho",
        "KernelCache.im4p": root / "source-maint-kernel/KernelCache.im4p", "DeviceTree.dtb": root / "source-maint-dt/DeviceTree.dtb",
        "DeviceTree.im4p": root / "source-maint-dt/DeviceTree.im4p", "RestoreRamDisk.dmg": root / "source-maint-ramdisk/RestoreRamDisk.dmg",
        "RestoreRamDisk.im4p": root / "source-maint-ramdisk/RestoreRamDisk.im4p", "RestoreTrustCache.bin": root / "source-maint-tc/RestoreTrustCache.bin",
        "RestoreTrustCache.im4p": root / "source-maint-tc/RestoreTrustCache.im4p", "GFX.im4p": stock / "ipad/GFX.im4p",
        "ANE.im4p": stock / "ipad/ANE.im4p", "SIO.im4p": stock / "ipad/SIO.im4p",
    }


def build_source_bundles(config: dict, root: Path, ipsw_tool: Path, img4_tool: Path,
                         helper: Path, overlays: dict[str, Path], ssh_payload: Path,
                         ssh_public_key: Path, *, receiver: Path, force: bool = False) -> dict:
    """Build both raw source bundles using only the three local IPSWs and repo sources."""
    stock = root / "stock-boot-inputs"
    verified = load(root / "verified.json")
    source_boot_hashes = {role: verified[role]["sha256"] for role in ("xr", "ipad", "phone")
                          if isinstance(verified.get(role), dict) and verified[role].get("sha256")}
    if len(source_boot_hashes) != 3:
        raise ValueError("缺少三份 IPSW 的完整校验报告，请先运行 verify")
    iboot_build.build(stock / "xr", root / "source-iboot", img4_tool, force=force)
    iboot_build.build_maintenance(stock / "xr", root / "source-maint-iboot", img4_tool, force=force)
    kernel_build.build(stock / "xr", stock / "ipad", stock / "phone",
                       root / "source-kernel", ipsw_tool, img4_tool, force=force)
    kernel_build.build_maintenance(stock / "ipad", root / "source-maint-kernel", ipsw_tool, img4_tool, force=force)
    device_tree_build.build(stock / "xr", root / "source-devicetree", ipsw_tool, img4_tool, force=force)
    device_tree_build.build_maintenance(stock / "xr", root / "source-maint-dt", ipsw_tool, img4_tool, force=force)
    ramdisk_build.build(stock / "ipad/RestoreRamDisk.raw", helper, ssh_payload, ssh_public_key,
                        root / "source-maint-ramdisk", ipsw_tool, img4_tool, force=force)
    ssh_bins = disk_ssh.extract_payload(ssh_payload, root / "source-disk-ssh")
    if not receiver.is_file() or receiver.is_symlink():
        raise FileNotFoundError(f"Missing source-built disk receiver: {receiver}")
    subprocess.run(["codesign", "--verify", "--strict", str(receiver)], check=True,
                   capture_output=True)
    disk_bins = {**overlays, **ssh_bins, "usr/local/bin/xr26_receive": receiver}
    for name in ("BridgeReporting", "NanoBackup"):
        path = root / "nano-stubs" / name
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(f"Missing source-built V53 Nano framework: {path}")
        disk_bins[name] = path
    for path in (root / "runtime/l8keychain.dylib", root / "runtime/xra1n_coreauth.dylib",
                 root / "runtime/xra1n_poster.dylib", root / "runtime/xrcam.dylib",
                 root / "components/securityd.patched", root / "components/coreauthd.patched",
                 root / "components/PosterBoard.patched", root / "components/cameracaptured.patched"):
        disk_bins[path.name] = path
    disk_tc = root / "source-disk-tc/RestoreTrustCache.bin"
    disk_tc_report = _merge_v2(
        (stock / "phone/StaticTrustCache.raw", stock / "ipad/Cryptex1_SystemTrustCache.raw",
         stock / "phone/Cryptex1_AppTrustCache.raw"), disk_bins, disk_tc,
        ipsw_tool, img4_tool)
    # A stale source bundle can otherwise boot far enough to enumerate USB
    # while AMFI rejects PosterBoard/securityd and leaves the UI incomplete.
    # Stop the offline build before it produces such a candidate.
    missing = missing_cdhashes(disk_tc, disk_bins)
    if missing:
        raise ValueError(f"Disk TrustCache is incomplete after merge: {missing}")
    # The iPad RestoreTrustCache is v1 and is the correct stock base for md0.
    maint_tc = root / "source-maint-tc/RestoreTrustCache.bin"
    maint_tc.parent.mkdir(parents=True, exist_ok=True)
    maint_meta = _build_v1(stock / "ipad/RestoreTrustCache.raw", helper,
                           root / "source-maint-ramdisk/xrdiag",
                           root / "source-maint-ramdisk/xr26_fastcopy",
                           ssh_payload, maint_tc)
    pack_im4p(maint_tc, maint_tc.with_suffix(".im4p"), "1", str(ipsw_tool), str(img4_tool))
    disk_dir = root / "source-disk-bundle"
    maint_dir = root / "source-maintenance-bundle"
    for folder, role in ((disk_dir, "disk"), (maint_dir, "maintenance")):
        folder.mkdir(parents=True, exist_ok=True)
        for name, source in _source_files(root, role).items():
            if not source.is_file():
                raise FileNotFoundError(source)
            _copy(source, folder, name)
    disk_report = _write_bundle(disk_dir, "xr26-source-disk", {"boot_mode": "disk",
        "input_ipsw_sha256": source_boot_hashes,
        "candidate_type": "A12 donor kernel + XR native boot metadata",
        "trustcache": disk_tc_report})
    maint_report = _write_bundle(maint_dir, "xr26-source-maintenance", {"boot_mode": "maintenance",
        "input_ipsw_sha256": source_boot_hashes, "candidate_type": "A12 SSH maintenance ramdisk"})
    return {"disk": str(disk_dir), "maintenance": str(maint_dir),
            "disk_report": disk_report, "maintenance_report": maint_report,
            "source_only": True}


def ensure_disk_ave_input(config: dict, root: Path, source_bundle: Path) -> bool:
    """Backfill AVE.im4p into an existing source-disk-bundle without rebuilding."""
    ave_target = source_bundle / "AVE.im4p"
    readback_path = source_bundle / "readback.json"
    if not readback_path.is_file():
        return False
    readback = load(readback_path)
    recorded_files = readback.get("files") if isinstance(readback.get("files"), dict) else {}
    if ave_target.is_file() and "AVE.im4p" in recorded_files:
        return False
    if not config.get("ipad"):
        raise ValueError("Missing iPad IPSW in configuration to extract AVE.im4p")
    ave_stock = source_boot.stage_ipad_ave(config, root / "stock-boot-inputs")
    _copy(ave_stock, source_bundle, "AVE.im4p")
    records = _records(source_bundle)
    updated_readback = {**readback, "files": records}
    save(readback_path, updated_readback)
    candidate_path = source_bundle / "candidate.json"
    if candidate_path.is_file():
        candidate = load(candidate_path)
        save(candidate_path, {**candidate, "files": records, "offline_payload_verified": True})
    return True


def _extract_payload(img4_tool: Path, source: Path, destination: Path) -> None:
    subprocess.run([str(img4_tool), "-i", str(source), "-o", str(destination)], check=True,
                   stdout=subprocess.DEVNULL)


def finalize_source_bundle(source_dir: Path, output_dir: Path, ticket: Path, img4_tool: Path,
                           *, role: str) -> dict:
    if role not in {"disk", "maintenance"}:
        raise ValueError(f"Unsupported boot candidate role: {role}")
    if not source_dir.is_dir() or not ticket.is_file() or not img4_tool.is_file():
        raise FileNotFoundError("Missing source boot bundle, device ticket, or img4 tool")
    validate_bundle(source_dir)
    if load(source_dir / "readback.json").get("boot_mode") != role:
        raise ValueError(f"Source bundle boot mode does not match {role}")
    info = inspect_ticket(ticket)
    containers = DISK_CONTAINERS if role == "disk" else MAINTENANCE_CONTAINERS
    output_dir.mkdir(parents=True, exist_ok=True)
    for path in source_dir.iterdir():
        if path.is_file() and path.name not in {"readback.json", "candidate.json", "boot.sh"} | MUTABLE_BUNDLE_REPORTS:
            _copy(path, output_dir)
    target = output_dir / "ticketed"
    target.mkdir(parents=True, exist_ok=True)
    records = {}
    with tempfile.TemporaryDirectory(dir=target) as temporary:
        temp = Path(temporary)
        for output_name, input_name, img4_type in containers:
            source = source_dir / input_name
            if not source.is_file():
                raise FileNotFoundError(source)
            destination = target / output_name
            subprocess.run([str(img4_tool), "-i", str(source), "-o", str(destination), "-M",
                            str(ticket), "-T", img4_type], check=True, stdout=subprocess.DEVNULL)
            embedded = temp / (output_name + ".im4m")
            payload = temp / (output_name + ".payload")
            source_payload = temp / (input_name + ".payload")
            subprocess.run([str(img4_tool), "-i", str(destination), "-m", str(embedded)], check=True,
                           stdout=subprocess.DEVNULL)
            if embedded.read_bytes() != ticket.read_bytes():
                raise ValueError(f"票据回读不符: {output_name}")
            _extract_payload(img4_tool, destination, payload)
            _extract_payload(img4_tool, source, source_payload)
            if digest(payload) != digest(source_payload):
                raise ValueError(f"IMG4 载荷回读不符: {output_name}")
            records[output_name] = {"bytes": destination.stat().st_size,
                                    "sha256": digest(destination), "type": img4_type,
                                    "payload_sha256": digest(payload)}
    raw_records = _records(output_dir)
    candidate = {"source_bundle": str(source_dir.resolve()), "files": raw_records,
                 "offline_payload_verified": True, "ticketed": True,
                 "ticket_sha256": digest(ticket), "boot_package_created": False,
                 "device_tested": False, "boot_result": "unknown"}
    save(output_dir / "candidate.json", candidate)
    save(output_dir / "readback.json", {"label": f"xr26-ticketed-{role}", "files": raw_records,
        "offline_verified": True, "boot_package_created": False, "ticketed": True,
        "device_tested": False, "boot_result": "unknown"})
    # boot_transport deliberately rejects a launcher in the ticketed candidate
    # directory. The repository CLI supplies the reviewed transport sequence.
    packaging = {"files": records, "ticket_sha256": digest(ticket),
                 "target": {key: info[key] for key in ("CHIP", "BORD", "ECID")},
                 "apnonce_sha256": info["apnonce_sha256"], "boot_profile": "surreal-a12",
                 "sequence": list(records), "same_ticket_as_source": False,
                 "ticket_meta_validated": True, "final_containers_offline_verified": True,
                 "current_device_nonce_verified": False, "boot_package_created": False,
                 "device_tested": False, "boot_result": "unknown"}
    save(target / "packaging.json", packaging)
    return packaging
