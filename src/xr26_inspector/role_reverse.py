"""Guarded, reversible Data roles for one XR26 first-boot experiment.

The native encrypted Data is restored to role 0x40 before the unencrypted
XR26-Data is demoted to role 0x20. This module never formats a volume or
mounts one. The ordinary forward transition remains in :mod:`role_apply`.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .apfs_container import ContainerReader
from .config import save
from .role_apply import HELPER, verify_identity
from .role_plan import plan_reverse_live


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def apply(remote, output_dir: Path, expected_ecid: int, *, execute: bool = False) -> dict:
    """Plan or apply the reverse role change with block backups and readback."""
    verify_identity(remote, expected_ecid, require_reverse=True)
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("APFS 内部卷仍已挂载，停止临时角色修改")
    before = ContainerReader(remote.read_block).volumes()
    plan = plan_reverse_live(remote.read_block, output_dir, records=before)
    plan["device_ecid_verified"] = True
    plan["expected_ecid"] = f"{expected_ecid:016X}"
    if plan.get("already_applied") or not execute:
        plan["device_write_performed"] = False
        save(output_dir / "role-reverse-result.json", plan)
        return plan

    unaffected = {record["name"]: (record["physical_block"], record["sha256"])
                  for record in before if record["name"] not in ("Data", "XR26-Data")}
    changes = []
    for name in plan["write_order"]:
        record = plan["blocks"][name]
        change = plan["changes"][name]
        physical = record["physical_block"]
        backup = Path(plan["backups"][name]).read_bytes()
        if (_sha256(backup) != change["before_sha256"]
                or _sha256(remote.read_block(physical)) != change["before_sha256"]):
            raise ValueError(f"反向角色写前 APFS 块与备份不一致: {name}")
        command = (f"{HELPER} set {physical} {name} "
                   f"0x{change['old_role']:x} 0x{change['new_role']:x} "
                   f"{change['before_sha256']}")
        remote.run(command, timeout=120)
        if _sha256(remote.read_block(physical)) != change["after_sha256"]:
            raise ValueError(f"反向角色写后 APFS 块与计划不一致: {name}")
        changes.append({"name": name, "physical_block": physical, **change})

    after = ContainerReader(remote.read_block).volumes()
    if {record["name"] for record in after if record["name"] not in ("Data", "XR26-Data")} != set(unaffected):
        raise ValueError("反向角色操作后无关 APFS 卷集合发生变化")
    for record in after:
        if (record["name"] in unaffected
                and (record["physical_block"], record["sha256"]) != unaffected[record["name"]]):
            raise ValueError(f"反向角色操作后无关 APFS 超级块发生变化: {record['name']}")
    final = plan_reverse_live(remote.read_block, output_dir, records=after)
    if not final.get("already_applied"):
        raise ValueError("临时 Data 角色切换后未达到预期状态")
    result = {"direction": "temporary_first_boot", "device_write_performed": True,
              "device_ecid_verified": True, "expected_ecid": f"{expected_ecid:016X}",
              "changes": changes, "unrelated_superblocks_unchanged": True,
              "final_state_verified": True}
    save(output_dir / "role-reverse-result.json", result)
    return result
