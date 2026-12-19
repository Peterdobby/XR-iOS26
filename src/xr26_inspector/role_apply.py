"""Guarded host orchestration for the two APFS Data-role changes."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .apfs_container import ContainerReader
from .config import save
from .role_plan import plan_live

HELPER = "/usr/local/bin/xr26_roleblock"
VERSION = "XR26_ROLEBLOCK_HASH_GUARD_V1"
REVERSE_VERSION = "XR26_ROLEBLOCK_HASH_GUARD_V2"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_identity(remote, expected_ecid: int, *, require_reverse: bool = False) -> None:
    version = remote.run(f"{HELPER} version").strip()
    if version not in (VERSION, REVERSE_VERSION):
        raise ValueError("维护环境未运行带哈希守卫的角色工具")
    if require_reverse and version != REVERSE_VERSION:
        raise ValueError("反向 Data 角色操作需要 V2 哈希守卫角色工具")
    identity = remote.run(f"{HELPER} identity").strip()
    match = re.fullmatch(r"ECID_RAW:([0-9A-Fa-f]{16}) TARGET:N841", identity)
    raw_ecid = bytes.fromhex(match.group(1)) if match else b""
    if not match or expected_ecid not in (int.from_bytes(raw_ecid, "little"), int.from_bytes(raw_ecid, "big")):
        raise ValueError("维护环境 ECID 或设备型号与票据不符")


def apply(remote, output_dir: Path, expected_ecid: int, *, execute: bool = False) -> dict:
    """Read current state first; write only after identity, backup and byte checks."""
    verify_identity(remote, expected_ecid)
    mounts = remote.run("/sbin/mount")
    if re.search(r"/dev/disk1s\d+", mounts):
        raise ValueError("APFS 内部卷仍已挂载，停止角色修改")
    before = ContainerReader(remote.read_block).volumes()
    plan = plan_live(remote.read_block, output_dir, records=before)
    plan["device_ecid_verified"] = True
    plan["expected_ecid"] = f"{expected_ecid:016X}"
    if plan.get("already_applied") or not execute:
        plan["device_write_performed"] = False
        save(output_dir / "role-apply-result.json", plan)
        return plan
    unaffected = {record["name"]: (record["physical_block"], record["sha256"])
                  for record in before if record["name"] not in ("Data", "XR26-Data")}
    changes = []
    for name in plan["write_order"]:
        record = plan["blocks"][name]
        change = plan["changes"][name]
        physical = record["physical_block"]
        backup = Path(plan["backups"][name]).read_bytes()
        if _sha256(backup) != change["before_sha256"] or _sha256(remote.read_block(physical)) != change["before_sha256"]:
            raise ValueError(f"写前 APFS 块与备份不一致: {name}")
        command = (f"{HELPER} set {physical} {name} "
                   f"0x{change['old_role']:x} 0x{change['new_role']:x} {change['before_sha256']}")
        remote.run(command, timeout=120)
        if _sha256(remote.read_block(physical)) != change["after_sha256"]:
            raise ValueError(f"写后 APFS 块与计划不一致: {name}")
        changes.append({"name": name, "physical_block": physical, **change})
    after = ContainerReader(remote.read_block).volumes()
    if {record["name"] for record in after if record["name"] not in ("Data", "XR26-Data")} != set(unaffected):
        raise ValueError("无关 APFS 卷集合发生变化")
    for record in after:
        if record["name"] in unaffected and (record["physical_block"], record["sha256"]) != unaffected[record["name"]]:
            raise ValueError(f"无关 APFS 超级块发生变化: {record['name']}")
    final = plan_live(remote.read_block, output_dir, records=after)
    if not final.get("already_applied"):
        raise ValueError("Data 角色切换后未达到预期状态")
    result = {"device_write_performed": True, "device_ecid_verified": True,
              "expected_ecid": f"{expected_ecid:016X}", "changes": changes,
              "unrelated_superblocks_unchanged": True, "final_state_verified": True}
    save(output_dir / "role-apply-result.json", result)
    return result
