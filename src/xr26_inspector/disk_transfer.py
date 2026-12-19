"""Verified helper transfer to the source-built normal-disk SSH receiver."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

RECEIVER = "/usr/local/bin/xr26_receive"
TARGET_DIR = "/private/var/root/xr26_tools"
NAME = re.compile(r"xr26_[A-Za-z0-9_]{1,91}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def write_verified(remote, source: Path, basename: str, *,
                   expected_old_sha256: str | None = None, timeout: int = 600) -> dict:
    """Install one `xr26_` helper and require the device's post-rename readback proof.

    `remote` should be a USBRemote opened with the target XR's explicit UDID.
    Pass the old file's known SHA-256 when replacing an existing helper. A
    mismatched or unexpected existing target is refused by the receiver.
    """
    if not NAME.fullmatch(basename):
        raise ValueError("Disk receiver accepts only xr26_ basenames")
    if expected_old_sha256 is not None and not SHA256.fullmatch(expected_old_sha256):
        raise ValueError("Expected old SHA-256 must be 64 lowercase hex characters")
    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError(f"Missing regular local helper: {source}")
    digest = hashlib.sha256()
    size = 0
    with source.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    if size > 256 * 1024 * 1024:
        raise ValueError("Disk receiver limits helpers to 256 MiB")
    sha = digest.hexdigest()
    previous = expected_old_sha256 or "-"
    command = f"{RECEIVER} {basename} {sha} {size} {previous}"
    output = remote.run_file(command, source, timeout=timeout).strip()
    expected_prefix = f"XR26_RECEIVE_OK {sha} {size} "
    if output not in {expected_prefix + "written", expected_prefix + "reused"}:
        raise ValueError(f"Disk receiver did not confirm readback: {output!r}")
    return {"target": f"{TARGET_DIR}/{basename}", "sha256": sha,
            "bytes": size, "status": output.removeprefix(expected_prefix),
            "device_readback_verified": True}
