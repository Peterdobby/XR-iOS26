"""Receive the fixed-root XR26LOG1 stream as a macOS .logarchive.

The exporter emits paths under diagnostics/ and uuidtext/. Those two roots
are flattened into the normal logarchive layout, where Persist, Special and
timesync come from diagnostics and two-character UUIDText directories come
from uuidtext. The receiver does not send commands other than the fixed
exporter executable and never writes to the device.
"""
from __future__ import annotations

import plistlib
import select
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO, Callable, Sequence

MAGIC = b"XR26LOG1"
MAX_PATH_BYTES = 4096
MAX_FILES = 100000
MAX_BYTES = 64 * 1024**3
REMOTE_COMMAND = "/usr/local/bin/xr26_log_export"


def _exact(stream: BinaryIO, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            raise ValueError("Truncated XR26LOG1 stream")
        data.extend(chunk)
    return bytes(data)


def _target(root: Path, raw: bytes) -> tuple[Path, str]:
    if not raw or len(raw) > MAX_PATH_BYTES or b"\x00" in raw:
        raise ValueError("Invalid archive path length or NUL")
    path = raw.decode("utf-8", "surrogateescape")
    parts = path.split("/")
    if len(parts) < 2 or parts[0] not in {"diagnostics", "uuidtext"} or any(
            not part or part in {".", ".."} for part in parts):
        raise ValueError(f"Archive path escapes fixed roots: {path!r}")
    relative = "/".join(parts[1:])
    # Both source roots can contain this bookkeeping marker. Keep it outside
    # the flattened logarchive namespace so neither copy collides.
    if relative == ".migrated":
        relative = f"{parts[0]}/{relative}"
    return root.joinpath(*relative.split("/")), relative


def _parse(stream: BinaryIO, root: Path) -> dict:
    if _exact(stream, len(MAGIC)) != MAGIC:
        raise ValueError("Wrong XR26LOG1 magic")
    count = 0
    total = 0
    seen: set[str] = set()
    source_records: list[dict] = []
    while True:
        kind = _exact(stream, 1)
        if kind == b"E":
            declared_count, declared_total = struct.unpack("<IQ", _exact(stream, 12))
            if declared_count != count or declared_total != total or stream.read(1):
                raise ValueError("XR26LOG1 trailer count, size, or EOF mismatch")
            break
        if kind != b"F":
            raise ValueError(f"Unknown XR26LOG1 record type: {kind!r}")
        path_length, size = struct.unpack("<HQ", _exact(stream, 10))
        if path_length == 0 or path_length > MAX_PATH_BYTES or count >= MAX_FILES or size > MAX_BYTES - total:
            raise ValueError("XR26LOG1 path, file count, or total size exceeds limits")
        raw = _exact(stream, path_length)
        target, relative = _target(root, raw)
        if relative in seen:
            raise ValueError(f"Duplicate archive path: {relative}")
        seen.add(relative)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                remaining = size
                while remaining:
                    chunk = _exact(stream, min(1024 * 1024, remaining))
                    output.write(chunk)
                    remaining -= len(chunk)
        except (FileExistsError, NotADirectoryError) as error:
            raise ValueError(f"Conflicting archive path: {relative}") from error
        count += 1
        total += size
        source_records.append({"source": raw.decode("utf-8", "surrogateescape"),
                               "path": relative, "bytes": size})
    if not (root / "Info.plist").exists():
        (root / "Info.plist").write_bytes(plistlib.dumps(
            {"EndOfLog": 0, "OSArchiveVersion": 4, "OSLogVersion": 4}))
    return {"files": count, "bytes": total, "records": source_records}


def _atomic_extract(stream: BinaryIO, destination: Path,
                    finish: Callable[[], None] | None = None) -> dict:
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".xr26-log-export-", dir=destination.parent))
    try:
        result = _parse(stream, staging)
        if finish is not None:
            finish()
        if destination.exists() or destination.is_symlink():
            raise FileExistsError(destination)
        staging.rename(destination)
        return {**result, "archive": str(destination)}
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def extract_archive(stream: BinaryIO, destination: Path) -> dict:
    """Parse a binary stream into a new archive; reject partial or unsafe data."""
    return _atomic_extract(stream, destination)


class _IdleTimeoutReader:
    def __init__(self, stream: BinaryIO, seconds: int):
        self.stream = stream
        self.seconds = seconds

    def read(self, size: int) -> bytes:
        if not select.select([self.stream], [], [], self.seconds)[0]:
            raise TimeoutError(f"Log export had no data for {self.seconds}s")
        return self.stream.read(size)


def collect_via_ssh(ssh_argv: Sequence[str], destination: Path, *,
                    idle_timeout: int = 120) -> dict:
    """Run the fixed remote exporter through an existing USB SSH transport.

    ssh_argv includes the ssh binary, options and root@host target. It must
    already route to the intended device; this module does not launch iproxy.
    """
    if not ssh_argv or Path(ssh_argv[0]).name != "ssh" or idle_timeout <= 0:
        raise ValueError("Expected ssh argument vector and positive idle timeout")
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen([*ssh_argv, REMOTE_COMMAND], stdout=subprocess.PIPE,
                                   stderr=errors, bufsize=0)
        try:
            assert process.stdout is not None

            def finish() -> None:
                code = process.wait(timeout=15)
                if code != 0:
                    errors.seek(0)
                    detail = errors.read(4096).decode("utf-8", "replace")
                    raise RuntimeError(f"Read-only log export failed ({code}): {detail}")

            return _atomic_extract(_IdleTimeoutReader(process.stdout, idle_timeout),
                                   destination, finish)
        except BaseException:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            raise
        finally:
            if process.stdout is not None:
                process.stdout.close()
