"""Fetch and validate a device-bound XR ticket for the current DFU nonce."""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import subprocess
import tempfile
import shutil
import zipfile
from pathlib import Path

from .config import save
from .ticket_meta import parse_ticket


def _field(output: str, name: str) -> str:
    match = re.search(r"^" + re.escape(name) + r":\s*(.+?)\s*$", output, re.M)
    if not match:
        raise ValueError(f"DFU 查询缺少 {name}")
    return match.group(1)


def read_dfu(irecovery: Path) -> dict:
    output = subprocess.check_output([str(irecovery), "-q"], stderr=subprocess.STDOUT, text=True, timeout=15)
    if (_field(output, "MODEL").lower(), int(_field(output, "CPID"), 16),
            int(_field(output, "BDID"), 16)) != ("n841ap", 0x8020, 0x0C):
        raise ValueError("连接设备不是 XR N841AP")
    if _field(output, "MODE") != "DFU" or _field(output, "PWND") != "usbliter8":
        raise ValueError("需要目标 XR 的 usbliter8 pwned DFU")
    nonce = _field(output, "NONC")
    sepnonce = _field(output, "SNON")
    if not re.fullmatch(r"[0-9A-Fa-f]{64}", nonce) or not re.fullmatch(r"[0-9A-Fa-f]+", sepnonce):
        raise ValueError("DFU nonce 格式无效")
    return {"ecid": int(_field(output, "ECID"), 16), "apnonce": nonce.lower(),
            "sepnonce": sepnonce.lower(), "nonce_sha256": hashlib.sha256(bytes.fromhex(nonce)).hexdigest()}


def _selected_manifest(xr_ipsw: Path) -> bytes:
    with zipfile.ZipFile(xr_ipsw) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
    if manifest.get("ProductBuildVersion") != "22H390":
        raise ValueError("票据请求要求 XR 18.7.12 (22H390) 固件")
    matches = [identity for identity in manifest["BuildIdentities"]
               if identity.get("Info", {}).get("DeviceClass") == "n841ap"
               and identity.get("Info", {}).get("Variant") == "Customer Erase Install (IPSW)"]
    if len(matches) != 1:
        raise ValueError("XR Erase Install BuildIdentity 不唯一")
    manifest["BuildIdentities"] = matches
    return plistlib.dumps(manifest, sort_keys=False)


def fetch(config: dict, irecovery: Path, tsschecker: Path, output_root: Path,
          *, force: bool = False) -> dict:
    for tool in (irecovery, tsschecker):
        if not tool.is_file():
            raise FileNotFoundError(tool)
    device = read_dfu(irecovery)
    folder = output_root / f"{device['ecid']:016X}" / device["apnonce"][:16]
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    folder.chmod(0o700)
    ticket_path = folder / "ticket.im4m"
    manifest_path = folder / "BuildManifest.selected.plist"
    manifest_bytes = _selected_manifest(Path(config["xr"]))
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if ticket_path.is_file() and not force:
        try:
            previous = json.loads((folder / "request.json").read_text())
            parsed = parse_ticket(ticket_path.read_bytes())
            if (previous.get("selected_manifest_sha256") == manifest_hash
                    and previous.get("source_ipsw") == str(Path(config["xr"]).resolve())
                    and parsed["ECID"] == device["ecid"]
                    and parsed["apnonce_sha256"] == device["nonce_sha256"]):
                return {"ticket": str(ticket_path), "ecid": f"{device['ecid']:016X}",
                        "nonce_sha256": device["nonce_sha256"], "ticket_sha256": parsed["ticket_sha256"],
                        "reused": True}
        except (OSError, ValueError):
            pass
    manifest_path.write_bytes(manifest_bytes)
    manifest_path.chmod(0o600)
    request_dir = Path(tempfile.mkdtemp(prefix="tss-", dir=folder))
    request_dir.chmod(0o700)
    arguments = [str(tsschecker), "-d", "iPhone11,8", "-B", "n841ap", "-m", str(manifest_path),
                 "-e", hex(device["ecid"]), "-Z", "22H390", "-s", "-E", "-b",
                 "--apnonce", device["apnonce"], "--sepnonce", device["sepnonce"],
                 "--save-path", str(request_dir),
                 "--server-url", "https://gs.apple.com/TSS/controller?action=2"]
    try:
        with (folder / "tsschecker.log").open("w") as log:
            result = subprocess.run(arguments, stdout=log, stderr=subprocess.STDOUT, timeout=120)
        candidates = []
        for path in request_dir.glob("*.shsh*"):
            try:
                raw = plistlib.loads(path.read_bytes()).get("ApImg4Ticket")
                if not isinstance(raw, bytes):
                    continue
                meta = parse_ticket(raw)
                if meta["ECID"] == device["ecid"] and meta["apnonce_sha256"] == device["nonce_sha256"]:
                    candidates.append((raw, meta))
            except (OSError, ValueError, plistlib.InvalidFileException):
                continue
    finally:
        shutil.rmtree(request_dir)
    unique = {meta["ticket_sha256"]: (raw, meta) for raw, meta in candidates}
    if result.returncode or len(unique) != 1:
        raise RuntimeError(f"TSS 未返回唯一的当前 XR 票据；私有日志: {folder / 'tsschecker.log'}")
    raw, meta = next(iter(unique.values()))
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as temporary:
        temporary_path = Path(temporary.name)
        try:
            os.chmod(temporary_path, 0o600)
            temporary.write(raw)
            temporary.flush()
            os.fsync(temporary.fileno())
            os.replace(temporary_path, ticket_path)
        finally:
            temporary_path.unlink(missing_ok=True)
    if ticket_path.read_bytes() != raw:
        raise ValueError("IM4M 本地回读失败")
    report = {"ticket": str(ticket_path), "ecid": f"{device['ecid']:016X}",
              "nonce_sha256": device["nonce_sha256"], "ticket_sha256": meta["ticket_sha256"],
              "selected_manifest_sha256": manifest_hash, "source_ipsw": str(Path(config["xr"]).resolve()),
              "server": "https://gs.apple.com/TSS/controller?action=2", "reused": False}
    save(folder / "request.json", report)
    return report
