"""Build an SSH maintenance ramdisk from the selected official iPad IPSW."""
from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .config import load, save
from .source_boot import digest
from .trustcache_v1 import code_directory_hashes

SSH_ENTRIES = (
    "bin/sh", "bin/cat", "bin/cp", "bin/chmod", "bin/kill", "bin/sleep", "bin/date",
    "bin/pwd", "bin/rmdir", "usr/bin/id", "usr/bin/uname", "usr/bin/head", "usr/bin/tail",
    "usr/bin/grep", "usr/bin/stat", "usr/bin/find", "usr/bin/wc", "usr/sbin/sysctl",
    "usr/sbin/chown", "usr/local/bin/dropbear", "usr/local/bin/dropbearkey",
    "private/etc/dropbear/dropbear_rsa_host_key",
)
SSH_TAR_SHA256 = "3d3bb063377ca0addfd92d3450d64ce341945369e49edc853e82f56e6747f715"


def _plist_mount(image: Path) -> tuple[str, Path]:
    attached = plistlib.loads(subprocess.check_output([
        "hdiutil", "attach", "-nobrowse", "-owners", "off", "-plist", str(image)
    ]))
    entities = attached.get("system-entities", [])
    mounts = [Path(row["mount-point"]) for row in entities if row.get("mount-point")]
    mounted_rows = [row for row in entities if row.get("mount-point")]
    if len(mounted_rows) != 1:
        raise ValueError("维护 ramdisk 挂载点或设备节点不唯一")
    mounted_dev = mounted_rows[0].get("dev-entry")
    if not mounted_dev:
        raise ValueError("维护 ramdisk 缺少挂载设备节点")
    parent = re.sub(r"s\d+$", "", mounted_dev)
    if not re.fullmatch(r"/dev/disk\d+", parent):
        raise ValueError("维护 ramdisk 设备节点格式无效")
    return parent, mounts[0]


def _copy_member(archive: tarfile.TarFile, member_name: str, mount: Path) -> dict:
    member = archive.getmember(member_name)
    if not member.isfile() or member.issym() or member.islnk():
        raise ValueError(f"SSH payload 不是普通文件: {member_name}")
    output = mount / member_name
    output.parent.mkdir(parents=True, exist_ok=True)
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError(f"SSH payload 无法读取: {member_name}")
    with stream, output.open("wb") as destination:
        shutil.copyfileobj(stream, destination, length=1024 * 1024)
    output.chmod(0o600 if member_name.endswith("host_key") else 0o755)
    return {"path": "/" + member_name, "bytes": output.stat().st_size,
            "sha256": digest(output), "mode": oct(output.stat().st_mode & 0o777)}


def _plist() -> bytes:
    job = {
        "Label": "com.xr26.maintenance-ssh",
        "ProgramArguments": ["/usr/local/bin/dropbear", "-F", "-E", "-p", "22"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "UserName": "root",
        "EnvironmentVariables": {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                                  "HOME": "/var/root"},
    }
    return plistlib.dumps(job, fmt=plistlib.FMT_XML, sort_keys=True)


def build(ramdisk_raw: Path, helper: Path, ssh_payload: Path, ssh_public_key: Path,
          output: Path, ipsw_tool: Path, img4_tool: Path, *, force: bool = False) -> dict:
    for path in (ramdisk_raw, helper, ssh_payload, ssh_public_key, ipsw_tool, img4_tool):
        if not path.is_file():
            raise FileNotFoundError(path)
    if digest(ssh_payload) != SSH_TAR_SHA256:
        raise ValueError("SSH payload SHA-256 不符，拒绝使用未知设备二进制")
    output.mkdir(parents=True, exist_ok=True)
    report_path = output / "ramdisk-build.json"
    inputs = {str(path.resolve()): digest(path) for path in
              (ramdisk_raw, helper, ssh_payload, ssh_public_key, ipsw_tool, img4_tool)}
    old = load(report_path) if not force else {}
    if (old.get("inputs") == inputs and old.get("offline_verified") is True
            and all((output / name).is_file() and digest(output / name) == record.get("sha256")
                    for name, record in old.get("files", {}).items()) and old.get("files")):
        return {**old, "reused": True}
    image = output / "RestoreRamDisk.dmg"
    shutil.copyfile(ramdisk_raw, image)
    device, mount = _plist_mount(image)
    injected = []
    try:
        with tarfile.open(ssh_payload, "r:gz") as archive:
            names = set(archive.getnames())
            for name in SSH_ENTRIES:
                if name not in names:
                    raise ValueError(f"SSH payload 缺少文件: {name}")
                injected.append(_copy_member(archive, name, mount))
        role_path = mount / "usr/local/bin/xr26_roleblock"
        role_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(helper, role_path)
        role_path.chmod(0o755)
        injected.append({"path": "/usr/local/bin/xr26_roleblock", "bytes": role_path.stat().st_size,
                         "sha256": digest(role_path), "mode": "0o755",
                         "cdhashes": [item[0].hex() for item in code_directory_hashes(helper)]})
        authorized = mount / "private/var/root/.ssh/authorized_keys"
        authorized.parent.mkdir(parents=True, exist_ok=True)
        key = ssh_public_key.read_bytes().strip()
        if not key or b"\n" in key:
            raise ValueError("SSH 公钥格式无效")
        authorized.write_bytes(key + b"\n")
        authorized.chmod(0o600)
        injected.append({"path": "/private/var/root/.ssh/authorized_keys",
                         "bytes": authorized.stat().st_size, "sha256": digest(authorized),
                         "mode": "0o600"})
        launchd = mount / "System/Library/LaunchDaemons/com.xr26.maintenance-ssh.plist"
        launchd.parent.mkdir(parents=True, exist_ok=True)
        launchd.write_bytes(_plist())
        launchd.chmod(0o644)
        injected.append({"path": "/System/Library/LaunchDaemons/com.xr26.maintenance-ssh.plist",
                         "bytes": launchd.stat().st_size, "sha256": digest(launchd), "mode": "0o644"})
    finally:
        subprocess.run(["hdiutil", "detach", device], check=True)
    im4p = output / "RestoreRamDisk.im4p"
    subprocess.run([str(ipsw_tool), "img4", "im4p", "create", str(image), "--type", "rdsk",
                    "--version", "1", "--compress", "none", "--output", str(im4p),
                    "--no-color"], check=True)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        readback = Path(temporary) / "RestoreRamDisk.dmg"
        subprocess.run([str(img4_tool), "-i", str(im4p), "-o", str(readback)], check=True,
                       stdout=subprocess.DEVNULL)
        if digest(readback) != digest(image):
            raise ValueError("RestoreRamDisk IM4P 回读不符")
    result = {"inputs": inputs, "injected": injected,
              "files": {"RestoreRamDisk.dmg": {"bytes": image.stat().st_size,
                                                 "sha256": digest(image)},
                        "RestoreRamDisk.im4p": {"bytes": im4p.stat().st_size,
                                                 "sha256": digest(im4p)}},
              "ssh_payload_sha256": SSH_TAR_SHA256, "offline_verified": True,
              "device_tested": False, "reused": False}
    save(report_path, result)
    return result
