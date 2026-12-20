"""Verify ticketed IMG4 containers for an offline boot candidate."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from .boot import MUTABLE_BUNDLE_REPORTS, validate_bundle
from .boot_candidate import _sha256
from .config import load, save
from .ticket_meta import inspect_ticket

RAW_PAYLOADS = {
    "iBEC.img4": "iBEC.raw",
    "RestoreTrustCache.img4": "RestoreTrustCache.bin",
    "RestoreRamDisk.img4": "RestoreRamDisk.dmg",
    "DeviceTree.img4": "DeviceTree.dtb",
    "KernelCache.img4": "KernelCache.macho",
    "ISP.img4": "ISP.bin",
    "AOP.img4": "AOP.bin",
    "SEP.img4": "RestoreSEP.bin",
}


def finalize_with_ticket(source_bundle: Path, candidate_dir: Path, ticket: Path,
                         img4_tool: Path, *, allow_fresh: bool = False) -> dict:
    """Rewrap changed payloads and reticket unchanged containers when needed."""
    source_bundle = source_bundle.resolve(strict=True)
    validate_bundle(source_bundle)
    if not ticket.is_file() or not img4_tool.is_file():
        raise FileNotFoundError("缺少设备票据或 img4 工具")
    old = load(source_bundle / "ticketed/packaging.json")
    same_ticket = old.get("ticket_sha256") == _sha256(ticket)
    if not same_ticket and not allow_fresh:
        raise ValueError("提供的票据与原启动包票据不同，需要重新封装全部容器")
    ticket_info = inspect_ticket(ticket)
    source_target = old.get("target") or {}
    if any(ticket_info[key] != source_target.get(key) for key in ("CHIP", "BORD", "ECID")):
        raise ValueError("新票据设备身份与源包不匹配")
    candidate = load(candidate_dir / "candidate.json")
    if candidate.get("boot_package_created") is not False or candidate.get("offline_payload_verified") is not True:
        raise ValueError("启动候选报告无效")
    for name, record in candidate.get("files", {}).items():
        if name in MUTABLE_BUNDLE_REPORTS:
            continue
        path = candidate_dir / name
        if not path.is_file() or path.stat().st_size != record["bytes"] or _sha256(path) != record["sha256"]:
            raise ValueError(f"启动候选载荷损坏: {name}")
    for name, record in old.get("files", {}).items():
        source = source_bundle / "ticketed" / name
        if not source.is_file() or _sha256(source) != record.get("sha256"):
            raise ValueError(f"原启动容器损坏: {name}")
        raw_name = RAW_PAYLOADS.get(name)
        if (raw_name and raw_name in candidate["files"]
                and name not in ("RestoreTrustCache.img4", "RestoreRamDisk.img4")):
            if candidate["files"][raw_name]["sha256"] != record.get("payload_sha256"):
                raise ValueError(f"原容器载荷与候选不匹配: {name}")
    target = candidate_dir / "ticketed"
    target.mkdir(parents=True, exist_ok=True)
    records = {}
    for name, record in old["files"].items():
        output = target / name
        raw_name = RAW_PAYLOADS.get(name)
        candidate_hash = (candidate["files"][raw_name]["sha256"]
                          if raw_name and raw_name in candidate["files"] else record["payload_sha256"])
        changed = candidate_hash != record["payload_sha256"]
        if changed:
            if name not in ("RestoreTrustCache.img4", "RestoreRamDisk.img4"):
                raise ValueError(f"不支持替换此容器: {name}")
            source_im4p = candidate_dir / name.removesuffix(".img4")
            source_im4p = source_im4p.with_suffix(".im4p")
            subprocess.run([str(img4_tool), "-i", str(source_im4p),
                            "-o", str(output), "-M", str(ticket), "-T", record["type"]], check=True)
        elif not same_ticket:
            subprocess.run([str(img4_tool), "-i", str(source_bundle / "ticketed" / name),
                            "-o", str(output), "-M", str(ticket)], check=True)
        elif not output.is_file() or _sha256(output) != record["sha256"]:
            shutil.copyfile(source_bundle / "ticketed" / name, output)
        with tempfile.TemporaryDirectory(dir=target) as temporary:
            embedded = Path(temporary) / "embedded.im4m"
            payload = Path(temporary) / "payload.bin"
            subprocess.run([str(img4_tool), "-i", str(output), "-m", str(embedded)], check=True,
                           stdout=subprocess.DEVNULL)
            if embedded.read_bytes() != ticket.read_bytes():
                raise ValueError(f"IMG4 票据回读不符: {name}")
            subprocess.run([str(img4_tool), "-i", str(output), "-o", str(payload)], check=True,
                           stdout=subprocess.DEVNULL)
            expected_payload = candidate_hash
            if _sha256(payload) != expected_payload:
                raise ValueError(f"IMG4 载荷回读不符: {name}")
        records[name] = {"bytes": output.stat().st_size, "sha256": _sha256(output),
                         "type": record["type"], "payload_sha256": expected_payload}
    report = {"files": records, "ticket_sha256": _sha256(ticket),
              "target": {key: ticket_info[key] for key in ("CHIP", "BORD", "ECID")},
              "apnonce_sha256": ticket_info["apnonce_sha256"],
              "boot_profile": old.get("boot_profile"), "sequence": old.get("sequence"),
              "same_ticket_as_source": same_ticket, "ticket_meta_validated": True,
              "final_containers_offline_verified": True,
              "current_device_nonce_verified": False, "boot_package_created": False,
              "device_tested": False, "boot_result": "unknown"}
    save(target / "packaging.json", report)
    candidate["ticketed"] = True
    candidate["ticketed_offline_verified"] = True
    candidate["ticket_sha256"] = report["ticket_sha256"]
    candidate["current_device_nonce_verified"] = False
    save(candidate_dir / "candidate.json", candidate)
    return report


def finalize_same_ticket(source_bundle: Path, candidate_dir: Path, ticket: Path,
                         img4_tool: Path) -> dict:
    return finalize_with_ticket(source_bundle, candidate_dir, ticket, img4_tool)
