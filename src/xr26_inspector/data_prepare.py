"""Experimental XR26-Data creation and seed stage before the APFS role swap."""
from __future__ import annotations

import json
import re

from .apfs_container import ContainerReader
from .role_apply import verify_identity
from .system_deploy import EXPECTED_DEVICES, _layout

DATA_DEVICE = "/dev/disk1s12"
DATA_MOUNT = "/mnt10"
SYSTEM_MOUNT = "/mnt9"


def _roles(remote) -> dict[str, dict]:
    return {item["name"]: item for item in ContainerReader(remote.read_block).volumes()}


def prepare(remote, expected_ecid: int, *, execute: bool = False) -> dict:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    for name, path in EXPECTED_DEVICES.items():
        if volumes.get(name) != path:
            raise ValueError(f"缺少已填充的 XR26 目标卷: {name}")
    if volumes.get("XR26-Data") not in (None, DATA_DEVICE):
        raise ValueError("XR26-Data 不在预期设备节点")
    if "XR26-Data" not in volumes and DATA_DEVICE in volumes.values():
        raise ValueError("目标 Data 设备节点已被占用")
    roles = _roles(remote)
    if roles.get("Data", {}).get("role") != 0x40 or roles["Data"]["unencrypted"]:
        raise ValueError("原生 Data 角色状态不符合切换前预期")
    if "XR26-Data" in roles and (roles["XR26-Data"]["role"], roles["XR26-Data"]["unencrypted"]) != (0x20, True):
        raise ValueError("现有 XR26-Data 角色或加密状态异常")
    result = {"device_ecid_verified": True, "target_device": DATA_DEVICE,
              "xr26_data_exists": "XR26-Data" in volumes,
              "native_data_role": 0x40, "device_write_performed": False}
    if not execute:
        return result
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("内部 APFS 卷仍已挂载")
    remote.run(f"/sbin/mount_apfs -o ro {EXPECTED_DEVICES['XR26-System']} {SYSTEM_MOUNT}", timeout=120)
    try:
        preflight_marker = remote.run(f"/bin/cat {SYSTEM_MOUNT}/.xr26-install-state.json 2>/dev/null || true").strip()
        try:
            preflight_origin = json.loads(preflight_marker)
        except json.JSONDecodeError as error:
            raise ValueError("XR26-System 缺少本工具的已完成标记") from error
        if preflight_origin.get("volume") != "XR26-System" or preflight_origin.get("state") != "complete":
            raise ValueError("XR26-System 尚未完成镜像填充")
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {SYSTEM_MOUNT}", timeout=120)
    created = False
    if "XR26-Data" not in volumes:
        remote.run("/sbin/newfs_apfs -A -R i -v XR26-Data /dev/disk1", timeout=120)
        created = True
        volumes, _ = _layout(remote)
        if volumes.get("XR26-Data") != DATA_DEVICE:
            raise ValueError("创建 XR26-Data 后设备节点不符合预期")
        roles = _roles(remote)
        if (roles["XR26-Data"]["role"], roles["XR26-Data"]["unencrypted"]) != (0x20, True):
            raise ValueError("新 Data 卷角色或非加密状态不符合预期")
    mounted = []
    try:
        remote.run(f"/sbin/mount_apfs -o ro {EXPECTED_DEVICES['XR26-System']} {SYSTEM_MOUNT}", timeout=120)
        mounted.append(SYSTEM_MOUNT)
        remote.run(f"/sbin/mount_apfs {DATA_DEVICE} {DATA_MOUNT}", timeout=120)
        mounted.append(DATA_MOUNT)
        system_marker = remote.run(f"/bin/cat {SYSTEM_MOUNT}/.xr26-install-state.json 2>/dev/null || true").strip()
        try:
            origin = json.loads(system_marker)
        except json.JSONDecodeError as error:
            raise ValueError("XR26-System 缺少本工具的已完成标记") from error
        if origin.get("volume") != "XR26-System" or origin.get("state") != "complete":
            raise ValueError("XR26-System 尚未完成镜像填充")
        if origin != preflight_origin:
            raise ValueError("XR26-System 标记在创建 Data 卷期间发生变化")
        marker = f"{DATA_MOUNT}/.xr26-data-state.json"
        existing = remote.run(f"/bin/cat {marker} 2>/dev/null || true").strip()
        desired = {"source_sha384": origin["sha384"], "state": "complete"}
        skip_copy = False
        if existing:
            observed = json.loads(existing)
            if observed == desired:
                result.update(device_write_performed=created, data_seeded=True, reused=True)
                skip_copy = True
                print("Resume: XR26-Data is already complete; skipping initialization copy", flush=True)
            elif observed != {**desired, "state": "in_progress"}:
                raise ValueError("XR26-Data 存在不匹配的断点标记")
        elif not created:
            raise ValueError("已有 XR26-Data 卷缺少断点标记，拒绝覆盖")
        if not skip_copy:
            remote.run(f"/bin/cat > {marker}", (json.dumps({**desired, "state": "in_progress"}) + "\n").encode())
            source = remote.run(f"if [ -d {SYSTEM_MOUNT}/private/var_template ]; then echo var_template; "
                                f"elif [ -d {SYSTEM_MOUNT}/private/var ]; then echo var; fi").strip()
            if source not in ("var", "var_template"):
                raise ValueError("XR26-System 缺少 Data 模板")
            copied = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree "
                                f"{SYSTEM_MOUNT}/private/{source} {DATA_MOUNT}", timeout=7200)
            if not re.search(r"\berrors=0\b", copied):
                raise ValueError("XR26-Data 同步未报告零错误")
            remote.run(f"/bin/cat > {marker}", (json.dumps(desired) + "\n").encode())
            result.update(device_write_performed=True, data_seeded=True, reused=False,
                          source=source, copy_result=copied.strip()[:240])
    finally:
        for mount in reversed(mounted):
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {mount}", timeout=120)
    remote.run(f"/sbin/fsck_apfs -q -y {DATA_DEVICE}", timeout=1200)
    # Copying files does not change APFS volume roles. The role-application
    # stage locates and validates fresh superblocks again before raw writes.
    return result
