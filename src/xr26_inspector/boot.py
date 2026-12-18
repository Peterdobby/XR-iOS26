"""Tethered boot launcher and bundle adoption for iOS 26.0.1 on iPhone XR (N841AP)."""
from __future__ import annotations

import json
import hashlib
import subprocess
from pathlib import Path

MUTABLE_BUNDLE_REPORTS = frozenset({"transport-result.json"})


def validate_bundle(bundle_dir: Path) -> Path:
    """Check the boot script and immutable payloads declared by the bundle readback."""
    bundle_dir = bundle_dir.expanduser().resolve()
    boot_sh = bundle_dir / "boot.sh"
    if not boot_sh.is_file():
        raise FileNotFoundError(f"启动包缺少 boot.sh: {bundle_dir}")
    readback = bundle_dir / "readback.json"
    if not readback.is_file():
        raise FileNotFoundError(f"启动包缺少 readback.json: {bundle_dir}")
    meta = json.loads(readback.read_text(encoding="utf8"))
    if not meta.get("offline_verified"):
        raise ValueError(f"启动包未通过离线校验: {bundle_dir}")
    files = meta.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("启动包 readback.json 缺少文件清单")
    # Old builders accidentally included the report written after every boot.
    # It is not a boot input and may change or be absent without rebuilding.
    files = {name: record for name, record in files.items() if name not in MUTABLE_BUNDLE_REPORTS}
    if not files:
        raise ValueError("启动包 readback.json 缺少载荷文件清单")
    for name, record in files.items():
        relative = Path(name)
        if not name or relative.is_absolute() or ".." in relative.parts or len(relative.parts) != 1:
            raise ValueError(f"启动包文件名无效: {name}")
        path = bundle_dir / relative
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"启动包文件缺失: {name}")
        if not isinstance(record, dict) or path.stat().st_size != record.get("bytes"):
            raise ValueError(f"启动包文件大小不符: {name}")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
                digest.update(chunk)
        if digest.hexdigest() != record.get("sha256"):
            raise ValueError(f"启动包 SHA-256 不符: {name}")
    return boot_sh


def find_latest_boot_script(artifacts_dir: Path) -> Path | None:
    """Return the highest-versioned xr26-disk-boot-v*/boot.sh inside artifacts_dir."""
    if not artifacts_dir.is_dir():
        return None
    candidates: list[tuple[int, Path]] = []
    for p in artifacts_dir.glob("xr26-disk-boot-v*/boot.sh"):
        suffix = p.parent.name.rsplit("v", 1)[-1]
        if suffix.isdigit():
            candidates.append((int(suffix), p))
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0])
    return candidates[-1][1]


def resolve_boot_script(config: dict, explicit: Path | None = None) -> Path:
    if explicit:
        explicit = explicit.expanduser().resolve()
        if explicit.is_dir():
            return validate_bundle(explicit)
        if explicit.name != "boot.sh":
            raise ValueError("请指定启动包目录或其中的 boot.sh")
        return validate_bundle(explicit.parent)
    adopted = config.get("adopted_bundle")
    if adopted:
        return validate_bundle(Path(adopted))
    ws = config.get("workspace")
    if ws:
        bases = [Path(ws) / "artifacts/ram-tests", Path(ws)]
        if config.get("xr"):
            bases.insert(0, Path(config["xr"]).expanduser().resolve().parent / "artifacts/ram-tests")
        for base in bases:
            found = find_latest_boot_script(base)
            if found:
                return validate_bundle(found.parent)
    raise FileNotFoundError("未找到可用的启动包，请先构建或运行 `./xr26.sh adopt --existing-bundle <目录>`")


def boot_ios26(
    boot_sh: Path,
    serial: str | None = None,
    observe_seconds: int = 90,
    execute: bool = False,
) -> int:
    """Run the disk-boot package in dry-run (default) or --execute mode."""
    if not boot_sh.is_file():
        raise FileNotFoundError(f"启动脚本不存在: {boot_sh}")
    cmd = [str(boot_sh)]
    if execute:
        cmd.append("--execute")
        if serial:
            cmd.extend(["--serial", serial, "--observe-seconds", str(observe_seconds)])
    return subprocess.run(cmd).returncode


def run() -> int:
    raise ValueError("请通过 `./xr26.sh boot` 或指定启动包路径运行")
