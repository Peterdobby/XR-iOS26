"""Offline validation and guarded USB RAM-boot transport for maintenance drafts."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .boot import MUTABLE_BUNDLE_REPORTS
from .config import load, save

MAINTENANCE_SEQUENCE = (
    ("RestoreRamDisk.img4", "ramdisk"),
    ("RestoreTrustCache.img4", "firmware"),
    ("GFX.img4", "firmware"),
    ("ANE.img4", "firmware"),
    ("SIO.img4", "firmware"),
    ("DeviceTree.img4", "devicetree"),
    ("KernelCache.img4", "bootx"),
)
DISK_SEQUENCE = (
    ("RestoreTrustCache.img4", "firmware"),
    ("GFX.img4", "firmware"),
    ("ANE.img4", "firmware"),
    ("AVE.img4", "firmware"),
    ("SIO.img4", "firmware"),
    ("ISP.img4", "firmware"),
    ("AOP.img4", "firmware"),
    ("DeviceTree.img4", "devicetree"),
    ("SEP.img4", "rsepfirmware"),
    ("KernelCache.img4", "bootx"),
)


def _digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(8 * 1024**2), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _validate(candidate: Path, sequence: tuple[tuple[str, str], ...], *, hash_payloads: bool = True) -> dict:
    draft = load(candidate / "candidate.json")
    signed = load(candidate / "ticketed/packaging.json")
    if draft.get("boot_package_created") is not False or draft.get("offline_payload_verified") is not True:
        raise ValueError("维护候选载荷报告无效")
    if (signed.get("final_containers_offline_verified") is not True
            or not (signed.get("same_ticket_as_source") is True or signed.get("ticket_meta_validated") is True)):
        raise ValueError("维护候选票据容器报告无效")
    if (candidate / "boot.sh").exists():
        raise ValueError("候选目录含未审核的 boot.sh")
    target = signed.get("target") or {}
    if (target.get("CHIP"), target.get("BORD")) != (0x8020, 0x0C) or not isinstance(target.get("ECID"), int):
        raise ValueError("票据目标不是明确的 XR N841")
    nonce_hash = signed.get("apnonce_sha256")
    if not isinstance(nonce_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce_hash):
        raise ValueError("票据缺少目标 ApNonce 摘要")
    if signed.get("boot_profile") != "surreal-a12":
        raise ValueError("不支持的维护引导配置")
    for name, record in draft.get("files", {}).items():
        if name in MUTABLE_BUNDLE_REPORTS:
            continue
        path = candidate / name
        if not path.is_file() or path.stat().st_size != record.get("bytes") or (hash_payloads and _digest(path) != record.get("sha256")):
            raise ValueError(f"维护候选载荷损坏: {name}")
    if "iBSS.raw" not in draft.get("files", {}):
        raise ValueError("维护候选缺少原始 iBSS")
    expected = {name for name, _ in sequence}
    if set(signed.get("files", {})) != expected | {"iBEC.img4"}:
        raise ValueError("维护候选票据容器列表不符合预期")
    for name, record in signed["files"].items():
        path = candidate / "ticketed" / name
        if not path.is_file() or path.stat().st_size != record.get("bytes") or (hash_payloads and _digest(path) != record.get("sha256")):
            raise ValueError(f"维护候选票据容器损坏: {name}")
    return {"candidate": str(candidate.resolve()), "target": target,
            "apnonce_sha256": nonce_hash, "ticket_sha256": signed["ticket_sha256"],
            "sequence": [name for name, _ in sequence],
            "payload_hashes_checked": hash_payloads,
            "offline_verified": True, "device_tested": False, "boot_result": "unknown"}


def validate_maintenance(candidate: Path, *, hash_payloads: bool = True) -> dict:
    return _validate(candidate, MAINTENANCE_SEQUENCE, hash_payloads=hash_payloads)


def validate_disk(candidate: Path, *, hash_payloads: bool = True) -> dict:
    return _validate(candidate, DISK_SEQUENCE, hash_payloads=hash_payloads)


def parse_query(output: str) -> dict:
    def integer(name: str) -> int:
        match = re.search(r"^" + name + r":\s*(?:0x)?([0-9a-fA-F]+)\s*$", output, re.M)
        if not match:
            raise ValueError(f"设备查询缺少 {name}")
        return int(match.group(1), 16)
    mode = re.search(r"^MODE:\s*(\S+)", output, re.M)
    nonce = re.search(r"^NONC:\s*([0-9a-fA-F]{64})\s*$", output, re.M)
    marker = re.search(r"^PWND:\s*(\S+)", output, re.M)
    return {"CPID": integer("CPID"), "BDID": integer("BDID"), "ECID": integer("ECID"),
            "mode": mode.group(1) if mode else None,
            "nonce": nonce.group(1) if nonce else None,
            "pwn_marker": marker.group(1) if marker else None}


def _query(tool: Path) -> dict:
    output = subprocess.check_output([str(tool), "-q"], stderr=subprocess.STDOUT, text=True)
    return parse_query(output)


def _recovery(tool: Path, target: dict, timeout: int = 30) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            current = _query(tool)
        except (OSError, subprocess.CalledProcessError, ValueError):
            time.sleep(1)
            continue
        if (current["CPID"], current["BDID"], current["ECID"]) != (0x8020, 0x0C, target["ECID"]):
            raise ValueError("Recovery 设备身份改变")
        if (current["mode"] or "").lower() == "recovery":
            return
        time.sleep(1)
    raise TimeoutError("等待同一 XR 进入 Recovery 超时")


@contextmanager
def _record_serial(serial: Path | None, log_dir: Path | None):
    if serial is None:
        yield None
        return
    if log_dir is None or not serial.exists():
        raise FileNotFoundError("串口设备或日志目录未指定")
    folder = log_dir / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder.mkdir(parents=True, exist_ok=False)
    raw = folder / "uart.log"
    ready = folder / "serial.ready"
    command = [sys.executable, "-B", "-m", "xr26_inspector.serial_capture",
               "--device", str(serial), "--output", str(raw),
               "--index", str(folder / "uart-index.jsonl"),
               "--ready-file", str(ready), "--parent-pid", str(os.getpid())]
    logger = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not ready.exists():
            if logger.poll() is not None:
                raise RuntimeError("串口记录器提前退出")
            time.sleep(0.1)
        if not ready.exists():
            raise TimeoutError("串口记录器无法打开设备")
        yield raw
    finally:
        logger.terminate()
        try:
            logger.wait(timeout=5)
        except subprocess.TimeoutExpired:
            logger.kill()
            logger.wait()
        ready.unlink(missing_ok=True)


def _boot(candidate: Path, loader: Path, irecovery: Path, sequence: tuple[tuple[str, str], ...],
          *, execute: bool = False, serial: Path | None = None,
          log_dir: Path | None = None, observe_seconds: int = 90) -> dict:
    proof = _validate(candidate, sequence, hash_payloads=not execute)
    if not execute:
        return {**proof, "dry_run": True}
    for path in (loader, irecovery):
        if not path.is_file():
            raise FileNotFoundError(path)
    current = _query(irecovery)
    if (current["CPID"], current["BDID"], current["ECID"]) != (0x8020, 0x0C, proof["target"]["ECID"]):
        raise ValueError("DFU 设备身份与票据不符")
    if (current["mode"] or "").lower() != "dfu" or current["pwn_marker"] != "usbliter8":
        raise ValueError("设备未处于匹配的 pwned DFU")
    if not current["nonce"] or hashlib.sha256(bytes.fromhex(current["nonce"])).hexdigest() != proof["apnonce_sha256"]:
        raise ValueError("当前 ApNonce 与票据不匹配")
    usb_inventory = subprocess.run(["/usr/sbin/system_profiler", "SPUSBDataType", "-detailLevel", "mini"],
                                   capture_output=True, text=True, timeout=20, check=True).stdout
    dfu_serials = re.findall(r"^\s*Serial Number:\s*(CPID:[^\r\n]+)$", usb_inventory, re.M)
    expected_ecid = f"ECID:{proof['target']['ECID']:016X}"
    if (len(dfu_serials) != 1 or expected_ecid not in dfu_serials[0]
            or "CPID:8020" not in dfu_serials[0] or "BDID:0C" not in dfu_serials[0]
            or "PWND:[usbliter8]" not in dfu_serials[0]):
        raise ValueError("必须且只能连接已验证身份的目标 XR DFU 设备")
    with _record_serial(serial, log_dir) as uart:
        handoff = subprocess.run([str(loader), "boot", str(candidate / "iBSS.raw")], capture_output=True)
        _recovery(irecovery, proof["target"])
        for name, command in sequence:
            path = candidate / "ticketed" / name
            subprocess.run([str(irecovery), "-f", str(path)], check=True)
            subprocess.run([str(irecovery), "-c", command], check=True)
        if uart is not None and observe_seconds > 0:
            time.sleep(observe_seconds)
        report = {**proof, "dry_run": False, "device_tested": True,
                  "ibss_transport_returncode": handoff.returncode,
                  "image_upload": "transport_completed", "boot_result": "unknown",
                  "uart_log": str(uart) if uart is not None else None}
    save(candidate / "transport-result.json", report)
    return report


def boot_maintenance(candidate: Path, loader: Path, irecovery: Path,
                     *, execute: bool = False, serial: Path | None = None,
                     log_dir: Path | None = None, observe_seconds: int = 90) -> dict:
    return _boot(candidate, loader, irecovery, MAINTENANCE_SEQUENCE, execute=execute,
                 serial=serial, log_dir=log_dir, observe_seconds=observe_seconds)


def boot_disk(candidate: Path, loader: Path, irecovery: Path,
              *, execute: bool = False, serial: Path | None = None,
              log_dir: Path | None = None, observe_seconds: int = 90) -> dict:
    return _boot(candidate, loader, irecovery, DISK_SEQUENCE, execute=execute,
                 serial=serial, log_dir=log_dir, observe_seconds=observe_seconds)
