"""Build the normal-disk SSH stdin receiver from repository source."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .config import load, save
from .runtime_build import sha256
from .trustcache import get_cdhash


def build(source_dir: Path, output_dir: Path, *, force: bool = False) -> dict:
    source = source_dir / "xr26_receive.c"
    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError(f"Missing receiver source: {source}")
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                  text=True).strip()
    clang = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"],
                                    text=True).splitlines()[0]
    inputs = {"source_sha256": sha256(source), "sdk": sdk, "clang": clang}
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "xr26_receive"
    report_path = output_dir / "build.json"
    old = load(report_path) if not force else {}
    if (old.get("inputs") == inputs and output.is_file() and not output.is_symlink()
            and old.get("sha256") == sha256(output)
            and old.get("cdhash") == get_cdhash(output).hex()):
        return {**old, "reused": True}
    temporary = output.with_name(output.name + ".building")
    try:
        subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target",
                        "arm64e-apple-ios18.0", "-isysroot", sdk, "-O2", "-Wall",
                        "-Wextra", "-Werror", "-Wno-deprecated-declarations",
                        "-Wl,-no_uuid", str(source), "-o", str(temporary)], check=True)
        subprocess.run(["codesign", "-s", "-", "-f", "--identifier", "org.xr26.receive",
                        "--timestamp=none", str(temporary)], check=True)
        subprocess.run(["codesign", "--verify", "--strict", str(temporary)], check=True,
                       capture_output=True)
        archs = subprocess.check_output(["lipo", "-archs", str(temporary)], text=True).split()
        if archs != ["arm64e"]:
            raise ValueError(f"Disk receiver has the wrong architecture: {archs}")
        cdhash = get_cdhash(temporary).hex()
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    report = {"inputs": inputs, "arch": "arm64e", "sha256": sha256(output),
              "cdhash": cdhash, "bytes": output.stat().st_size,
              "device_tested": False, "disk_staged": False}
    save(report_path, report)
    return {**report, "reused": False}
