"""Read-only APFS volume discovery for an already booted maintenance ramdisk."""
from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from .ramdisk_deploy import build_ssh_opts
from .system_plan import NATIVE_VOLUMES, TARGETS

VOLUME_COMMAND = ('for s in /dev/disk1s*; do '
                  'echo "$s:$(/System/Library/Filesystems/apfs.fs/apfs.util -p "$s" 2>/dev/null || true)"; '
                  'done')
IDENTITY_COMMAND = '/usr/sbin/ioreg -p IODeviceTree -k target-type -l'


def parse_volumes(text: str) -> dict[str, str]:
    volumes: dict[str, str] = {}
    for line in text.splitlines():
        match = re.fullmatch(r"(/dev/disk1s\d+):(.+)", line.strip())
        if not match:
            continue
        device, name = match.groups()
        name = name.strip()
        if name in volumes:
            raise ValueError(f"重复卷名: {name}")
        volumes[name] = device
    return volumes


def assess(volumes: dict[str, str], identity: str) -> dict:
    required = {name: f"/dev/disk1s{index}" for index, name in enumerate(NATIVE_VOLUMES, 1)}
    issues = []
    if "N841" not in identity.upper():
        issues.append("未能确认设备 DeviceTree target-type=N841")
    for name, expected in required.items():
        if volumes.get(name) != expected:
            issues.append(f"原生卷 {name} 预期 {expected}，实际 {volumes.get(name, '未发现')}")
    targets = {name: volumes.get(name) for name in TARGETS.values()}
    if any(path is not None and path in required.values() for path in targets.values()):
        issues.append("XR26 目标卷占用了原生卷设备节点")
    return {"native_volumes": {name: volumes.get(name) for name in required},
            "target_volumes": targets, "identity_confirmed": "N841" in identity.upper(),
            "layout_valid": not issues, "volume_roles_verified": False,
            "device_ecid_verified": False, "issues": issues, "read_only": True}


def inspect(ssh_key: Path, port: int = 2223, timeout: int = 30) -> dict:
    if not ssh_key.is_file():
        raise FileNotFoundError(ssh_key)
    proxy = subprocess.Popen(["iproxy", "-u", "XR26-RAM-DIAG", f"{port}:22"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    options = build_ssh_opts(ssh_key, port)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = subprocess.run(["ssh", *options, VOLUME_COMMAND], capture_output=True, text=True, timeout=12)
            if result.returncode == 0:
                volumes = parse_volumes(result.stdout)
                identity = subprocess.run(["ssh", *options, IDENTITY_COMMAND], capture_output=True,
                                          text=True, timeout=12, check=True).stdout
                return assess(volumes, identity)
            if proxy.poll() is not None:
                raise RuntimeError("iproxy 在设备连接前退出")
            time.sleep(1)
        raise TimeoutError("等待维护环境 USB SSH 超时")
    finally:
        proxy.terminate()
        try:
            proxy.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proxy.kill()
            proxy.wait()
