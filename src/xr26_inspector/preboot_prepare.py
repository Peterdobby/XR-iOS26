"""Experimental Preboot cryptex preparation from verified XR26 volumes."""
from __future__ import annotations

import json
import re

from .role_apply import verify_identity
from .system_deploy import EXPECTED_DEVICES, _layout, parse_mounts

PREBOOT_DEVICE = "/dev/disk1s6"
PREBOOT_MOUNT = "/mnt11"
SYSTEM_MOUNT = "/mnt9"
SYSOS_MOUNT = "/mnt10"
APPOS_MOUNT = "/mnt1"


def _marker(remote, mount: str, volume: str) -> dict:
    text = remote.run(f"/bin/cat {mount}/.xr26-install-state.json 2>/dev/null || true").strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(f"{volume} 缺少本工具的安装标记") from error
    if value.get("volume") != volume or value.get("state") != "complete" or not isinstance(value.get("sha384"), str):
        raise ValueError(f"{volume} 安装标记未完成")
    return value


def _copy_sysos(remote) -> None:
    command = (
        "set -e; "
        "for sub in /mnt10/*; do "
        "  [ -d \"$sub\" ] || continue; b=${sub#/mnt10/}; "
        "  if [ \"$b\" = System ]; then "
        "    for s2 in /mnt10/System/*; do "
        "      [ -d \"$s2\" ] || continue; b2=${s2#/mnt10/System/}; "
        "      if [ \"$b2\" = Library ]; then "
        "        for s3 in /mnt10/System/Library/*; do "
        "          [ -d \"$s3\" ] || continue; b3=${s3#/mnt10/System/Library/}; "
        "          if [ \"$b3\" != Caches ]; then "
        "            /usr/local/bin/xr26_fastcopy --sync-tree \"$s3\" \"/mnt11/Cryptexes/OS/System/Library/$b3\"; "
        "          fi; "
        "        done; "
        "      else /usr/local/bin/xr26_fastcopy --sync-tree \"$s2\" \"/mnt11/Cryptexes/OS/System/$b2\"; fi; "
        "    done; "
        "  else /usr/local/bin/xr26_fastcopy --sync-tree \"$sub\" \"/mnt11/Cryptexes/OS/$b\"; fi; "
        "done; echo XR26_SYSOS_COPY_OK"
    )
    output = remote.run(command, timeout=7200)
    if "XR26_SYSOS_COPY_OK" not in output:
        raise ValueError("SystemOS 复制未完成")


def prepare(remote, expected_ecid: int, *, execute: bool = False) -> dict:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("Preboot") != PREBOOT_DEVICE or any(
            volumes.get(name) != device for name, device in EXPECTED_DEVICES.items()):
        raise ValueError("原生 Preboot 或 XR26 源卷布局不符合预期")
    result = {"preboot_device": PREBOOT_DEVICE, "source_devices": dict(EXPECTED_DEVICES),
              "device_ecid_verified": True, "device_write_performed": False}
    if not execute:
        return result
    current_mounts = remote.run("/sbin/mount")
    if re.search(r"/dev/disk1s\d+", current_mounts):
        raise ValueError("内部 APFS 卷仍已挂载")
    targets = {APPOS_MOUNT, SYSTEM_MOUNT, SYSOS_MOUNT, PREBOOT_MOUNT}
    for source, target, _ in parse_mounts(current_mounts):
        if target in targets:
            raise ValueError(f"Maintenance mountpoint {target} is occupied by {source}")
    # The ramdisk root is read-only. Reuse a pre-existing mount directory.
    remote.run(f"[ -d {APPOS_MOUNT} ]")
    mounts = []
    try:
        for device, mount, readonly in (
                (EXPECTED_DEVICES["XR26-System"], SYSTEM_MOUNT, False),
                (EXPECTED_DEVICES["XR26-SysOS"], SYSOS_MOUNT, True),
                (EXPECTED_DEVICES["XR26-AppOS"], APPOS_MOUNT, True),
                (PREBOOT_DEVICE, PREBOOT_MOUNT, False)):
            remote.run(f"/sbin/mount_apfs {'-o ro ' if readonly else ''}{device} {mount}", timeout=120)
            mounts.append(mount)
        system = _marker(remote, SYSTEM_MOUNT, "XR26-System")
        sysos = _marker(remote, SYSOS_MOUNT, "XR26-SysOS")
        appos = _marker(remote, APPOS_MOUNT, "XR26-AppOS")
        desired = {"system_sha384": system["sha384"], "sysos_sha384": sysos["sha384"],
                   "appos_sha384": appos["sha384"], "state": "complete"}
        marker = PREBOOT_MOUNT + "/.xr26-preboot-state.json"
        existing = remote.run(f"/bin/cat {marker} 2>/dev/null || true").strip()
        skip_copy = False
        if existing:
            observed = json.loads(existing)
            if observed == desired:
                result.update(preboot_ready=True, reused=True)
                skip_copy = True
            elif observed != {**desired, "state": "in_progress"}:
                raise ValueError("Preboot 存在不匹配的断点标记")
        if not skip_copy:
            if not existing:
                remote.run("for p in /mnt11/Cryptexes/OS /mnt11/Cryptexes/App; do "
                           "if [ -e \"$p\" ]; then "
                           "[ ! -e \"$p.before-xr26\" ] || exit 1; "
                           "/bin/mv \"$p\" \"$p.before-xr26\" || exit 1; "
                           "fi; done")
            remote.run(f"/bin/cat > {marker}", (json.dumps({**desired, "state": "in_progress"}) + "\n").encode())
            remote.run("if [ -e /mnt11/cryptex1/current ]; then "
                       "[ ! -e /mnt11/cryptex1/current.18712 ] && "
                       "/bin/mv /mnt11/cryptex1/current /mnt11/cryptex1/current.18712; fi")
            remote.run("/bin/mkdir -p /mnt11/Cryptexes/OS/System/Library /mnt11/Cryptexes/App")
            remote.run("[ ! -e /mnt11/Cryptexes/OS/System/Library/Caches ] || "
                       "[ -L /mnt11/Cryptexes/OS/System/Library/Caches ]")
            _copy_sysos(remote)
            remote.run("[ -L /mnt11/Cryptexes/OS/System/Library/Caches ] || "
                       "/bin/ln -s /System/Library/Caches /mnt11/Cryptexes/OS/System/Library/Caches")
            copied = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree {APPOS_MOUNT} "
                                "/mnt11/Cryptexes/App", timeout=7200)
            if not re.search(r"\berrors=0\b", copied):
                raise ValueError("AppOS 复制未报告零错误")
        remote.run("[ -d /mnt11/Cryptexes/OS/System/Library/PrivateFrameworks ] && "
                   "[ -d /mnt11/Cryptexes/OS/System/DriverKit ] && "
                   "[ -d /mnt11/Cryptexes/App ] && "
                   "[ -L /mnt11/Cryptexes/OS/System/Library/Caches ]")
        cache = "/mnt9/System/Library/Caches/com.apple.dyld"
        backup = cache + ".xr26-original"
        remote.run(f"if [ -e {cache} ] && [ ! -L {cache} ] && [ ! -e {backup} ]; "
                   f"then /bin/mv {cache} {backup}; fi")
        remote.run(f"[ -L {cache} ] || /bin/ln -s "
                   f"/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld {cache}")
        if not skip_copy:
            remote.run(f"/bin/cat > {marker}", (json.dumps(desired) + "\n").encode())
            result.update(device_write_performed=True, preboot_ready=True, reused=False)
    finally:
        for mount in reversed(mounts):
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {mount}", timeout=120)
    remote.run(f"/sbin/fsck_apfs -q -y {PREBOOT_DEVICE}", timeout=1200)
    remote.run(f"/sbin/fsck_apfs -q -y {EXPECTED_DEVICES['XR26-System']}", timeout=1200)
    return result
