"""Deploy only newly staged, non-CPU A12 data assets to a mounted XR26-System."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import time
from pathlib import Path

from .asset_stage import is_arm64_cpu_macho
from .role_apply import verify_identity
from .system_deploy import parse_mounts


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sources(stage_dir: Path, records: list[list]) -> list[tuple[str, Path, int, str]]:
    """Check the complete delta before the first device write."""
    root = stage_dir.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    if not isinstance(records, list):
        raise ValueError("Asset delta records must be a list")
    manifest = root / "manifest.json"
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError(f"Asset stage manifest is missing: {manifest}")
    declared = json.loads(manifest.read_text(encoding="utf8")).get("files")
    if not isinstance(declared, list):
        raise ValueError("Asset stage manifest lacks files")
    allowed = {(item[0], item[1], item[2]) for item in declared
               if (isinstance(item, list) and len(item) == 3
                   and isinstance(item[0], str) and isinstance(item[1], int)
                   and isinstance(item[2], str))}
    files = []
    seen = set()
    for record in records:
        if not isinstance(record, list) or len(record) != 3:
            raise ValueError(f"Invalid asset delta record: {record!r}")
        rel, size, expected = record
        if (not isinstance(rel, str) or not rel or not re.fullmatch(r"[A-Za-z0-9_./+,-]+", rel)
                or not isinstance(size, int) or isinstance(size, bool) or size < 0
                or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)):
            raise ValueError(f"Invalid asset delta record: {record!r}")
        if tuple(record) not in allowed:
            raise ValueError(f"Asset delta is absent from the stage manifest: {rel}")
        path = Path(rel)
        if path.is_absolute() or ".." in path.parts or "." in path.parts or rel in seen:
            raise ValueError(f"Unsafe or duplicate asset delta path: {rel}")
        seen.add(rel)
        source = root / path
        if (not source.is_file() or source.is_symlink() or not source.resolve().is_relative_to(root)
                or any((root.joinpath(*path.parts[:index])).is_symlink()
                       for index in range(1, len(path.parts)))):
            raise ValueError(f"Asset delta source is absent or symlinked: {rel}")
        if source.stat().st_size != size or _digest(source) != expected:
            raise ValueError(f"Asset delta size or SHA-256 differs: {rel}")
        if is_arm64_cpu_macho(source):
            raise ValueError(f"ARM64 CPU executable is not a data asset: {rel}")
        files.append((rel, source, size, expected))
    return files


def _metadata(remote, target: str, size: int) -> None:
    parent = str(Path(target).parent)
    name = Path(target).name
    spec = (". type=dir\n"
            f"  {name} type=file uid=0 gid=0 mode=0644 size={size}\n"
            "..\n").encode()
    remote.run(f"/usr/sbin/mtree -U -e -p {shlex.quote(parent)} >/dev/null", spec)
    check = f'/usr/sbin/mtree -e -p {shlex.quote(parent)} || [ "$?" -eq 2 ]'
    if remote.run(check, spec).strip():
        raise ValueError(f"Device asset metadata mismatch: {target}")


def stage(remote, expected_ecid: int, stage_dir: Path, records: list[list],
          *, execute: bool = True) -> dict:
    """Copy only listed data files into a writable /mnt9, never remount/reboot."""
    files = _sources(stage_dir, records)
    verify_identity(remote, expected_ecid)
    at_target = [(device, flags) for device, mount, flags in parse_mounts(remote.run("/sbin/mount"))
                 if mount == "/mnt9"]
    if (len(at_target) != 1 or at_target[0][0] != "/dev/disk1s9"
            or {"ro", "read-only"} & at_target[0][1]):
        raise ValueError("XR26-System must be mounted writable at /mnt9")
    total = sum(item[2] for item in files)
    result = {"target_ecid": f"{expected_ecid:016X}", "total_files": len(files),
              "total_bytes": total, "files_written": [], "files_reused": [],
              "bytes_written": 0, "device_write_performed": False,
              "dry_run": not execute}
    if not execute:
        return result
    started = time.monotonic()
    for index, (rel, source, size, expected) in enumerate(files, 1):
        target = "/mnt9/" + rel
        parent = str(Path(target).parent)
        # Check every existing path component before allowing mkdir or a write.
        components = ["/mnt9" + ("/" + "/".join(Path(rel).parts[:part]))
                      for part in range(1, len(Path(rel).parts) + 1)]
        paths = " ".join(shlex.quote(item) for item in components)
        remote.run(f"for p in {paths}; do [ ! -L \"$p\" ] || exit 1; done")
        remote.run(f"/bin/mkdir -p {shlex.quote(parent)}")
        present = remote.run(f"[ -f {shlex.quote(target)} ] && echo YES || echo NO").strip()
        if present not in {"YES", "NO"}:
            raise ValueError(f"Could not inspect device asset target: {target}")
        if present == "YES":
            current = remote.run_bytes(f"/bin/cat {shlex.quote(target)}", timeout=max(60, size // 2**20))
            if hashlib.sha256(current).hexdigest() != expected:
                raise ValueError(f"Existing device asset differs; preserved: {target}")
            result["files_reused"].append(rel)
        else:
            data = source.read_bytes()
            if len(data) != size or hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"Asset delta changed after preflight: {rel}")
            remote.run(f"/bin/cat > {shlex.quote(target)}", data,
                       timeout=max(60, size // 2**20))
            result["files_written"].append(rel)
            result["bytes_written"] += size
            result["device_write_performed"] = True
        _metadata(remote, target, size)
        if present == "NO":
            verified = remote.run_bytes(f"/bin/cat {shlex.quote(target)}", timeout=max(60, size // 2**20))
            if len(verified) != size or hashlib.sha256(verified).hexdigest() != expected:
                raise ValueError(f"Device asset readback differs: {target}")
        elapsed = max(time.monotonic() - started, 0.001)
        print(f"[{index}/{len(files)}] {rel}  {size / 2**20:.1f} MiB; "
              f"written {result['bytes_written'] / 2**20:.1f}/{total / 2**20:.1f} MiB "
              f"({result['bytes_written'] / elapsed / 2**20:.1f} MiB/s average)", flush=True)
    return result
