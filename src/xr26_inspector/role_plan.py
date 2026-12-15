"""Offline byte-exact APFS Data-role transition plan, without device I/O."""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from .apfs_role import ROLE_OFFSET, fletcher64, inspect_block
from .config import save


def _updated(block: bytes, role: int) -> bytes:
    changed = bytearray(block)
    struct.pack_into("<H", changed, ROLE_OFFSET, role)
    struct.pack_into("<Q", changed, 0, fletcher64(changed))
    result = bytes(changed)
    after = inspect_block(result)
    if after["role"] != role:
        raise ValueError("APFS 角色写入计划回读失败")
    differing = {index for index, (before, now) in enumerate(zip(block, result)) if before != now}
    if not differing.issubset(set(range(8)) | {ROLE_OFFSET, ROLE_OFFSET + 1}):
        raise ValueError("APFS 角色计划修改了其他字段")
    return result


def plan_native_data(native_block: bytes, xr26_block: bytes) -> dict:
    native = inspect_block(native_block)
    xr26 = inspect_block(xr26_block)
    if (native["name"], native["role"], native["unencrypted"]) != ("Data", 0x40, False):
        raise ValueError("原生 Data 超级块状态不符合预期")
    if (xr26["name"], xr26["role"], xr26["unencrypted"]) != ("XR26-Data", 0x20, True):
        raise ValueError("XR26-Data 超级块状态不符合预期")
    xr26_after = _updated(xr26_block, 0x40)
    native_after = _updated(native_block, 0x00)
    return {"write_order": ["XR26-Data", "Data"],
            "changes": {
                "XR26-Data": {"before_sha256": xr26["sha256"],
                              "after_sha256": hashlib.sha256(xr26_after).hexdigest(),
                              "old_role": 0x20, "new_role": 0x40},
                "Data": {"before_sha256": native["sha256"],
                         "after_sha256": hashlib.sha256(native_after).hexdigest(),
                         "old_role": 0x40, "new_role": 0x00}},
            "device_write_performed": False, "physical_blocks_verified": False}


def plan_files(native_file: Path, xr26_file: Path, report_path: Path) -> dict:
    result = plan_native_data(native_file.read_bytes(), xr26_file.read_bytes())
    result["inputs"] = {"Data": str(native_file.resolve()), "XR26-Data": str(xr26_file.resolve())}
    save(report_path, result)
    return result
