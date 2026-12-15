"""Read-only stock-device identity check before entering DFU."""
from __future__ import annotations

import subprocess
import hashlib
from datetime import datetime, timezone

from .env_check import _which

EXPECTED = {"ProductType": "iPhone11,8", "ProductVersion": "18.7.12", "BuildVersion": "22H390"}


def _run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, timeout=10)


def inspect() -> dict:
    id_tool = _which("idevice_id")
    info_tool = _which("ideviceinfo")
    if "未发现" in (id_tool, info_tool):
        return {"ready": False, "reason": "缺少 idevice_id 或 ideviceinfo"}
    try:
        found = _run([id_tool, "-l"])
    except (OSError, subprocess.TimeoutExpired):
        return {"ready": False, "reason": "USB 设备枚举超时或失败"}
    if found.returncode:
        return {"ready": False, "reason": "USB 设备枚举失败"}
    identifiers = [line.strip() for line in found.stdout.splitlines() if line.strip()]
    if len(identifiers) != 1:
        return {"ready": False, "device_count": len(identifiers),
                "reason": "需要且只能连接一台可查询的设备"}
    result: dict = {"device_count": 1, "ready": False,
                    "observed_at_utc": datetime.now(timezone.utc).isoformat(),
                    "udid_sha256": hashlib.sha256(identifiers[0].encode()).hexdigest()}
    for key in EXPECTED:
        try:
            query = _run([info_tool, "-u", identifiers[0], "-k", key])
        except (OSError, subprocess.TimeoutExpired):
            result["reason"] = f"无法读取 {key}，查询超时或失败"
            return result
        if query.returncode:
            result["reason"] = ("设备配对记录无效，无法确认原生版本" if "Invalid HostID" in query.stderr
                                else f"无法读取 {key}，设备未提供可用信息")
            return result
        result[key] = query.stdout.strip()
    mismatches = [key for key, value in EXPECTED.items() if result[key] != value]
    result["ready"] = not mismatches
    result["reason"] = "机型、版本和构建号匹配" if not mismatches else "不匹配: " + ", ".join(mismatches)
    return result
