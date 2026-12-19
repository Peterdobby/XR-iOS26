"""Rebuild the reviewed first-boot SEP-less helper from repository C source.

This module produces a signed executable only. It never writes to a device,
changes a boot package, or installs the executable.
"""
from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .config import load, save
from .image_provenance import verify_mounted_phone_os
from .trustcache import get_cdhash

STOCK_SHA256 = "384fb6c2e49f1a9a793c17aa96026572b084859971091769419afc537cc88683"
IDENTIFIER = "com.apple.seputil"
SOURCE_NAME = "xr26_init_data_protection.c"


def default_source() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "overlays" / SOURCE_NAME
    return checkout if checkout.is_file() else Path(__file__).resolve().parent / "overlays" / SOURCE_NAME


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _entitlements(binary: Path) -> dict | None:
    ldid = shutil.which("ldid") or "/opt/local/bin/ldid"
    raw = subprocess.check_output([ldid, "-e", str(binary)])
    return plistlib.loads(raw) if raw else None


def _identifier(binary: Path) -> str:
    info = subprocess.check_output(["codesign", "-d", "--verbose=4", str(binary)],
                                   stderr=subprocess.STDOUT, text=True)
    match = re.search(r"^Identifier=(\S+)\s*$", info, re.M)
    if not match:
        raise ValueError(f"Cannot read code-signing identifier: {binary}")
    return match.group(1)


def _verified_provenance(mounted_root: Path, phone_ipsw: Path,
                         provenance: dict | None) -> dict:
    if provenance is None:
        return verify_mounted_phone_os(mounted_root, phone_ipsw)
    if (provenance.get("manifest_sha384_verified") is not True
            or provenance.get("component") != "OS"
            or not isinstance(provenance.get("image_sha384"), str)
            or not re.fullmatch(r"[0-9a-fA-F]{96}", provenance["image_sha384"])
            or Path(provenance.get("mount_root", "/nonexistent")).resolve() != mounted_root.resolve()
            or Path(provenance.get("ipsw", "/nonexistent")).resolve() != phone_ipsw.resolve()):
        raise ValueError("init_data_protection source provenance does not match the mounted phone IPSW")
    return provenance


def _sign(binary: Path, original_entitlements: dict | None) -> None:
    command = ["codesign", "-s", "-", "-f", "--identifier", IDENTIFIER]
    if original_entitlements is None:
        subprocess.run([*command, str(binary)], check=True, capture_output=True)
        return
    with tempfile.NamedTemporaryFile(suffix=".plist", delete=False) as stream:
        ent_path = Path(stream.name)
        stream.write(plistlib.dumps(original_entitlements, fmt=plistlib.FMT_XML))
    try:
        subprocess.run([*command, "--entitlements", str(ent_path),
                        "--generate-entitlement-der", str(binary)],
                       check=True, capture_output=True)
    finally:
        ent_path.unlink(missing_ok=True)


def _verify_signed(binary: Path, original_entitlements: dict | None) -> None:
    subprocess.run(["codesign", "--verify", "--strict", str(binary)],
                   check=True, capture_output=True)
    if _identifier(binary) != IDENTIFIER:
        raise ValueError("init_data_protection identifier changed during signing")
    if _entitlements(binary) != original_entitlements:
        raise ValueError("init_data_protection entitlements changed during signing")


def build(mounted_root: Path, phone_ipsw: Path, output_dir: Path, *,
          source: Path | None = None, provenance: dict | None = None,
          force: bool = False) -> dict:
    """Compile and sign an arm64e first-boot helper from a verified official OS."""
    mounted_root = Path(mounted_root)
    phone_ipsw = Path(phone_ipsw)
    output_dir = Path(output_dir)
    source = Path(source) if source is not None else default_source()
    if not source.is_file() or source.is_symlink():
        raise FileNotFoundError(f"Repository helper source is missing: {source}")
    verified = _verified_provenance(mounted_root, phone_ipsw, provenance)
    launch_path = mounted_root / "usr/libexec/init_data_protection"
    if not launch_path.is_symlink() or os.readlink(launch_path) != "seputil":
        raise ValueError("Official init_data_protection is not the reviewed seputil link")
    original = launch_path.parent / "seputil"
    if not original.is_file() or original.is_symlink():
        raise FileNotFoundError(original)
    stock_hash = _sha256(original)
    if stock_hash != STOCK_SHA256:
        raise ValueError(f"init_data_protection official stock SHA-256 mismatch: {stock_hash}")
    if _identifier(original) != IDENTIFIER:
        raise ValueError("Official init_data_protection identifier differs from reviewed stock")
    original_entitlements = _entitlements(original)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                  text=True).strip()
    compiler = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"],
                                       text=True).splitlines()[0]
    inputs = {"source_sha256": _sha256(source), "stock_sha256": stock_hash,
              "phone_ipsw": str(phone_ipsw.resolve()), "identifier": IDENTIFIER,
              "sdk": sdk, "compiler": compiler}
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "init_data_protection"
    report_path = output_dir / "build.json"
    old = load(report_path) if not force else {}
    reusable = (old.get("inputs") == inputs and output.is_file() and not output.is_symlink()
                and old.get("file", {}).get("sha256") == _sha256(output))
    if not reusable:
        temporary = output.with_name(output.name + ".building")
        try:
            cmd = ["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64e-apple-ios18.0",
                   "-isysroot", sdk, "-Os", "-Wall", "-Wextra", "-Werror", "-Wl,-no_uuid",
                   str(source), "-o", str(temporary)]
            subprocess.run(cmd, check=True, capture_output=True)
            temporary.chmod(0o755)
            _sign(temporary, original_entitlements)
            _verify_signed(temporary, original_entitlements)
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
    else:
        _verify_signed(output, original_entitlements)
    result = {"inputs": inputs, "image_provenance": verified,
              "file": {"path": str(output), "bytes": output.stat().st_size,
                       "sha256": _sha256(output), "cdhash": get_cdhash(output).hex()},
              "reused": reusable, "device_tested": False}
    save(report_path, result)
    return result
