"""Build the temporary V17-style phase-2 mount wrapper from repository source.

The ordinary ``mount_single`` remains the steady-state wrapper. This builder
only creates a signed local executable; it never connects to the phone.
"""
from __future__ import annotations

import hashlib
import plistlib
import re
import shutil
import subprocess
from pathlib import Path

from .config import load, save
from .image_provenance import verify_mounted_phone_os
from .macho_patch import resign_with_entitlements
from .trustcache import get_cdhash

STOCK_MOUNT_SHA256 = "e3ffa9f315dbf9309c6141995f543f6ece1d851c9b5e8481312a39a2d9ecb847"
IDENTIFIER = "com.apple.mount"
SOURCE_NAME = "mount_bootstrap.c"


def default_source() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "overlays" / SOURCE_NAME
    return checkout if checkout.is_file() else Path(__file__).resolve().parent / "overlays" / SOURCE_NAME


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _identifier(binary: Path) -> str:
    output = subprocess.check_output(["codesign", "-d", "--verbose=4", str(binary)],
                                     stderr=subprocess.STDOUT, text=True)
    match = re.search(r"^Identifier=(\S+)\s*$", output, re.M)
    if not match:
        raise ValueError(f"Cannot read signed identifier: {binary}")
    return match.group(1)


def _entitlements(binary: Path) -> dict:
    ldid = shutil.which("ldid") or "/opt/local/bin/ldid"
    return plistlib.loads(subprocess.check_output([ldid, "-e", str(binary)]))


def _provenance(mounted_root: Path, phone_ipsw: Path, prior: dict | None) -> dict:
    if prior is None:
        return verify_mounted_phone_os(mounted_root, phone_ipsw)
    if (prior.get("manifest_sha384_verified") is not True or prior.get("component") != "OS"
            or not isinstance(prior.get("image_sha384"), str)
            or not re.fullmatch(r"[0-9a-fA-F]{96}", prior["image_sha384"])
            or Path(prior.get("mount_root", "/nonexistent")).resolve() != mounted_root.resolve()
            or Path(prior.get("ipsw", "/nonexistent")).resolve() != phone_ipsw.resolve()):
        raise ValueError("Bootstrap mount source provenance differs from the official phone IPSW")
    return prior


def build(mounted_root: Path, phone_ipsw: Path, output_dir: Path, *,
          source: Path | None = None, provenance: dict | None = None,
          force: bool = False) -> dict:
    """Compile and sign the temporary arm64e wrapper with stock entitlements."""
    mounted_root, phone_ipsw, output_dir = map(Path, (mounted_root, phone_ipsw, output_dir))
    source = Path(source) if source is not None else default_source()
    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError(f"Bootstrap mount source is missing: {source}")
    verified = _provenance(mounted_root, phone_ipsw, provenance)
    original = mounted_root / "sbin/mount"
    if not original.is_file() or original.is_symlink():
        raise FileNotFoundError(original)
    stock_hash = _sha256(original)
    if stock_hash != STOCK_MOUNT_SHA256:
        raise ValueError(f"Official mount SHA-256 differs from reviewed stock: {stock_hash}")
    if _identifier(original) != IDENTIFIER:
        raise ValueError("Official mount signing identifier differs")
    entitlements = _entitlements(original)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                  text=True).strip()
    compiler = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"],
                                       text=True).splitlines()[0]
    inputs = {"source_sha256": _sha256(source), "stock_sha256": stock_hash,
              "phone_ipsw": str(phone_ipsw.resolve()), "sdk": sdk,
              "compiler": compiler, "identifier": IDENTIFIER}
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "mount"
    old = load(output_dir / "build.json") if not force else {}
    reusable = (old.get("inputs") == inputs and output.is_file() and not output.is_symlink()
                and old.get("file", {}).get("sha256") == _sha256(output))
    if not reusable:
        temporary = output.with_name(output.name + ".building")
        try:
            subprocess.run(["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64e-apple-ios18.0",
                            "-isysroot", sdk, "-O2", "-Wall", "-Wextra", "-Werror", "-Wl,-no_uuid",
                            str(source), "-framework", "CoreFoundation", "-framework", "IOKit",
                            "-o", str(temporary)], check=True, capture_output=True)
            temporary.chmod(0o755)
            resign_with_entitlements(original, temporary, IDENTIFIER)
            subprocess.run(["codesign", "--verify", "--strict", str(temporary)],
                           check=True, capture_output=True)
            if _identifier(temporary) != IDENTIFIER or _entitlements(temporary) != entitlements:
                raise ValueError("Bootstrap mount signature metadata differs from stock")
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
    else:
        subprocess.run(["codesign", "--verify", "--strict", str(output)],
                       check=True, capture_output=True)
        if _identifier(output) != IDENTIFIER or _entitlements(output) != entitlements:
            raise ValueError("Reused bootstrap mount signature metadata differs from stock")
    report = {"inputs": inputs, "image_provenance": verified,
              "file": {"path": str(output), "bytes": output.stat().st_size,
                       "sha256": _sha256(output), "cdhash": get_cdhash(output).hex()},
              "reused": reusable, "device_tested": False}
    save(output_dir / "build.json", report)
    return report
