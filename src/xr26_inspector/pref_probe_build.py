"""Build a signed, read-only iOS migration preference diagnostic from source."""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from .config import load, save
from .trustcache import get_cdhash

SOURCE_NAME = "xr26_pref_probe.c"
IDENTIFIER = "com.xr26.prefprobe"


def default_source() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "device" / SOURCE_NAME
    return checkout if checkout.is_file() else Path(__file__).resolve().parent / "device" / SOURCE_NAME


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(output_dir: Path, *, source: Path | None = None, force: bool = False) -> dict:
    """Compile and sign the diagnostic locally; never access the device."""
    source = Path(source) if source is not None else default_source()
    output_dir = Path(output_dir)
    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError(f"Preference probe source is missing: {source}")
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                  text=True).strip()
    compiler = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"],
                                       text=True).splitlines()[0]
    inputs = {"source_sha256": _sha256(source), "sdk": sdk, "compiler": compiler,
              "target": "arm64e-apple-ios18.0", "identifier": IDENTIFIER}
    output_dir.mkdir(parents=True, exist_ok=True)
    binary = output_dir / "xr26_pref_probe"
    report_path = output_dir / "build.json"
    old = load(report_path) if not force else {}
    reused = (old.get("inputs") == inputs and binary.is_file() and not binary.is_symlink()
              and old.get("file", {}).get("sha256") == _sha256(binary))
    if not reused:
        temporary = binary.with_name(binary.name + ".building")
        try:
            subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target",
                            "arm64e-apple-ios18.0", "-isysroot", sdk, "-Os", "-Wall",
                            "-Wextra", "-Werror", "-Wl,-no_uuid", "-framework",
                            "CoreFoundation", "-framework", "IOKit", str(source),
                            "-o", str(temporary)], check=True, capture_output=True)
            temporary.chmod(0o755)
            subprocess.run(["codesign", "-s", "-", "-f", "--identifier", IDENTIFIER,
                            "--generate-entitlement-der", str(temporary)],
                           check=True, capture_output=True)
            subprocess.run(["codesign", "--verify", "--strict", str(temporary)],
                           check=True, capture_output=True)
            if subprocess.check_output(["lipo", "-archs", str(temporary)],
                                       text=True).split() != ["arm64e"]:
                raise ValueError("Preference probe architecture is not arm64e")
            get_cdhash(temporary)
            temporary.replace(binary)
        finally:
            temporary.unlink(missing_ok=True)
    subprocess.run(["codesign", "--verify", "--strict", str(binary)],
                   check=True, capture_output=True)
    if subprocess.check_output(["lipo", "-archs", str(binary)], text=True).split() != ["arm64e"]:
        raise ValueError("Preference probe architecture is not arm64e")
    signing = subprocess.check_output(["codesign", "-dvvv", str(binary)],
                                      stderr=subprocess.STDOUT, text=True)
    if not re.search(r"^Identifier=" + re.escape(IDENTIFIER) + r"$", signing, re.M):
        raise ValueError("Preference probe identifier mismatch")
    report = {"inputs": inputs,
              "file": {"path": str(binary), "bytes": binary.stat().st_size,
                       "sha256": _sha256(binary), "cdhash": get_cdhash(binary).hex()},
              "reused": reused, "device_tested": False, "installed": False}
    save(report_path, report)
    return report
