"""Rebuild the V17 keybagd ``--init`` compatibility patch from the phone IPSW.

The only executable instruction changed before re-signing is the conditional
branch at file offset 0x12EAC.  The historical V17 binary has a NOP there.
This leaves keybagd's normal daemon path intact.
"""
from __future__ import annotations

import hashlib
import plistlib
import shutil
import subprocess
from pathlib import Path

from .config import load, save
from .image_provenance import verify_mounted_phone_os
from .macho_patch import resign_with_entitlements
from .trustcache import get_cdhash

STOCK_SHA256 = "15287892a80899865d06b3c51210fd755c09d853ed23761a5c1d0f64f1cf451c"
PATCH_OFFSET = 0x12EAC
STOCK_INSTRUCTION = bytes.fromhex("01010054")
PATCHED_INSTRUCTION = bytes.fromhex("1f2003d5")
IDENTIFIER = "com.apple.keybagd"


def patch_stock_bytes(stock: bytes, *, expected_sha256: str = STOCK_SHA256) -> bytes:
    """Return the byte-exact V17 code patch, refusing any unknown input build."""
    actual = hashlib.sha256(stock).hexdigest()
    if actual != expected_sha256:
        raise ValueError(f"keybagd stock SHA-256 mismatch: {actual}")
    if stock[PATCH_OFFSET:PATCH_OFFSET + 4] != STOCK_INSTRUCTION:
        raise ValueError("keybagd instruction at 0x12EAC does not match 23A355 stock")
    patched = bytearray(stock)
    patched[PATCH_OFFSET:PATCH_OFFSET + 4] = PATCHED_INSTRUCTION
    return bytes(patched)


def _entitlements(binary: Path) -> dict:
    ldid = shutil.which("ldid") or "/opt/local/bin/ldid"
    return plistlib.loads(subprocess.check_output([ldid, "-e", str(binary)]))


def _verified_provenance(mounted_root: Path, phone_ipsw: Path, provenance: dict | None) -> dict:
    if provenance is None:
        return verify_mounted_phone_os(mounted_root, phone_ipsw)
    if (provenance.get("manifest_sha384_verified") is not True
            or provenance.get("component") != "OS"
            or not provenance.get("image_sha384")
            or Path(provenance.get("mount_root", "/nonexistent")).resolve() != mounted_root.resolve()
            or Path(provenance.get("ipsw", "/nonexistent")).resolve() != phone_ipsw.resolve()):
        raise ValueError("keybagd source provenance does not match mounted phone IPSW")
    return provenance


def build(mounted_root: Path, phone_ipsw: Path, output_dir: Path, *,
          provenance: dict | None = None, force: bool = False) -> dict:
    """Patch and sign stock iPhone11 23A355 keybagd; never access the device.

    ``provenance`` may be the result of an earlier
    ``verify_mounted_phone_os(mounted_root, phone_ipsw)`` call in the same
    read-only mount session, avoiding a second multi-gigabyte image hash.
    """
    mounted_root = Path(mounted_root)
    phone_ipsw = Path(phone_ipsw)
    output_dir = Path(output_dir)
    verified = _verified_provenance(mounted_root, phone_ipsw, provenance)
    original = mounted_root / "usr/libexec/keybagd"
    if not original.is_file():
        raise FileNotFoundError(original)
    stock = original.read_bytes()
    patched = patch_stock_bytes(stock)
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "keybagd"
    report_path = output_dir / "build.json"
    inputs = {"source_sha256": STOCK_SHA256, "phone_ipsw": str(phone_ipsw.resolve()),
              "patch_offset": PATCH_OFFSET, "before": STOCK_INSTRUCTION.hex(),
              "after": PATCHED_INSTRUCTION.hex()}
    prior = load(report_path) if not force else {}
    reusable = (prior.get("inputs") == inputs and output.is_file()
                and prior.get("file", {}).get("sha256") == hashlib.sha256(output.read_bytes()).hexdigest())
    if not reusable:
        temporary = output.with_name("keybagd.building")
        try:
            temporary.write_bytes(patched)
            temporary.chmod(0o755)
            resign_with_entitlements(original, temporary, IDENTIFIER)
            subprocess.run(["codesign", "--verify", "--strict", str(temporary)], check=True)
            if _entitlements(original) != _entitlements(temporary):
                raise ValueError("keybagd entitlements changed during re-signing")
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
    else:
        subprocess.run(["codesign", "--verify", "--strict", str(output)], check=True)
        if _entitlements(original) != _entitlements(output):
            raise ValueError("reused keybagd entitlements differ from official stock")
    result = {"inputs": inputs, "image_provenance": verified,
              "file": {"path": str(output), "bytes": output.stat().st_size,
                       "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                       "cdhash": get_cdhash(output).hex()},
              "reused": reusable, "device_tested": False}
    save(report_path, result)
    return result
