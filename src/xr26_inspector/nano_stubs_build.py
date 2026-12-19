"""Build the V53 NanoRegistry compatibility frameworks from repository source.

The output contains two signed arm64e dylibs. No firmware binary, device
ticket, or previous-device artifact is copied into the repository.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from .config import load, save
from .image_provenance import verify_mounted_phone_os
from .trustcache import get_cdhash

FRAMEWORKS = {
    "BridgeReporting": {
        "install_name": "/System/Library/PrivateFrameworks/BridgeReporting.framework/BridgeReporting",
        "identifier": "org.xr26.compat.BridgeReporting",
        "exports": {
            "_BRGetCurrentMetricIDFromMetricDir",
            "_BRPairingTimeEventToString",
            "_BRStaleOrNoPairingMetric",
            "_OBJC_CLASS_$_BRRTCMigrationMetricDeviceDetails",
            "_OBJC_CLASS_$_BRRTCMigrationReportManager",
            "_OBJC_CLASS_$_BRRTCPairingMetric",
            "_OBJC_CLASS_$_BRReportManager",
            "_OBJC_METACLASS_$_BRRTCMigrationMetricDeviceDetails",
            "_OBJC_METACLASS_$_BRRTCMigrationReportManager",
            "_OBJC_METACLASS_$_BRRTCPairingMetric",
            "_OBJC_METACLASS_$_BRReportManager",
            "_kNRSubreason",
            "_kPairingBeginsKey",
            "_kPairingMetricBridgePlistName",
            "_kPairingMetricNRPlistName",
            "_kPairingMetricsDir",
            "_kReportSubmitted",
        },
    },
    "NanoBackup": {
        "install_name": "/System/Library/PrivateFrameworks/NanoBackup.framework/NanoBackup",
        "identifier": "org.xr26.compat.NanoBackup",
        "exports": {"__nanobackup_stub_dummy"},
    },
}


def default_sources() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "runtime"
    return checkout if checkout.is_dir() else Path(__file__).resolve().parent / "runtime"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _provenance(mounted_root: Path, phone_ipsw: Path, prior: dict | None) -> dict:
    if prior is None:
        return verify_mounted_phone_os(mounted_root, phone_ipsw)
    if (prior.get("manifest_sha384_verified") is not True
            or prior.get("component") != "OS"
            or not isinstance(prior.get("image_sha384"), str)
            or not re.fullmatch(r"[0-9a-fA-F]{96}", prior["image_sha384"])
            or Path(prior.get("mount_root", "/nonexistent")).resolve() != mounted_root.resolve()
            or Path(prior.get("ipsw", "/nonexistent")).resolve() != phone_ipsw.resolve()):
        raise ValueError("Nano stub build provenance differs from the official phone IPSW")
    return prior


def _exports(binary: Path) -> set[str]:
    output = subprocess.check_output(["nm", "-gU", str(binary)], text=True)
    return {line.rsplit(None, 1)[-1] for line in output.splitlines() if line.strip()}


def _signed_identifier(binary: Path) -> str:
    output = subprocess.check_output(["codesign", "-d", "--verbose=4", str(binary)],
                                     stderr=subprocess.STDOUT, text=True)
    match = re.search(r"^Identifier=(\S+)\s*$", output, re.M)
    if not match:
        raise ValueError(f"Missing signed identifier: {binary}")
    return match.group(1)


def _verify(binary: Path, name: str) -> None:
    spec = FRAMEWORKS[name]
    subprocess.run(["codesign", "--verify", "--strict", str(binary)],
                   check=True, capture_output=True)
    archs = subprocess.check_output(["lipo", "-archs", str(binary)], text=True).split()
    if archs != ["arm64e"]:
        raise ValueError(f"Nano stub architecture differs: {name}: {archs}")
    install_name = subprocess.check_output(["otool", "-D", str(binary)],
                                           text=True).splitlines()[1].strip()
    if install_name != spec["install_name"]:
        raise ValueError(f"Nano stub install name differs: {name}: {install_name}")
    load_commands = subprocess.check_output(["otool", "-l", str(binary)], text=True)
    if len(re.findall(r"(?m)^\s*cmd LC_UUID\s*$", load_commands)) != 1:
        raise ValueError(f"Nano stub is missing its required LC_UUID: {name}")
    if _signed_identifier(binary) != spec["identifier"]:
        raise ValueError(f"Nano stub signed identifier differs: {name}")
    missing = spec["exports"] - _exports(binary)
    if missing:
        raise ValueError(f"Nano stub exports missing for {name}: {sorted(missing)}")


def build(mounted_root: Path, phone_ipsw: Path, output_dir: Path, *,
          source_dir: Path | None = None, provenance: dict | None = None,
          force: bool = False) -> dict:
    """Compile the two reviewed stubs using an official phone OS provenance."""
    mounted_root, phone_ipsw, output_dir = map(Path, (mounted_root, phone_ipsw, output_dir))
    source_dir = Path(source_dir) if source_dir is not None else default_sources()
    sources = {name: source_dir / f"{name}.m" for name in FRAMEWORKS}
    for source in sources.values():
        if not source.is_file() or source.is_symlink():
            raise FileNotFoundError(f"Nano stub source is missing: {source}")
    verified = _provenance(mounted_root, phone_ipsw, provenance)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                  text=True).strip()
    compiler = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"],
                                       text=True).splitlines()[0]
    inputs = {"builder_version": 2, "phone_ipsw": str(phone_ipsw.resolve()),
              "image_sha384": verified["image_sha384"],
              "sdk": sdk, "compiler": compiler,
              "sources": {name: _sha256(path) for name, path in sources.items()}}
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "build.json"
    old = load(report_path) if not force else {}
    reusable = (old.get("inputs") == inputs and all(
        (output_dir / name).is_file() and not (output_dir / name).is_symlink()
        and old.get("files", {}).get(name, {}).get("sha256") == _sha256(output_dir / name)
        for name in FRAMEWORKS))
    if not reusable:
        for name, spec in FRAMEWORKS.items():
            temporary = output_dir / f"{name}.building"
            try:
                subprocess.run(
                    ["xcrun", "--sdk", "iphoneos", "clang",
                     "-target", "arm64e-apple-ios18.0", "-isysroot", sdk,
                     "-dynamiclib", "-fobjc-arc", "-Os", "-Wall", "-Wextra", "-Werror",
                     "-install_name", spec["install_name"],
                     "-framework", "Foundation", str(sources[name]), "-o", str(temporary)],
                    check=True, capture_output=True)
                temporary.chmod(0o755)
                subprocess.run(["codesign", "-s", "-", "-f", "--identifier",
                                spec["identifier"], str(temporary)],
                               check=True, capture_output=True)
                _verify(temporary, name)
                temporary.replace(output_dir / name)
            finally:
                temporary.unlink(missing_ok=True)
    for name in FRAMEWORKS:
        _verify(output_dir / name, name)
    files = {name: {
        "path": str(output_dir / name),
        "sha256": _sha256(output_dir / name),
        "bytes": (output_dir / name).stat().st_size,
        "cdhash": get_cdhash(output_dir / name).hex(),
        "install_name": FRAMEWORKS[name]["install_name"],
        "identifier": FRAMEWORKS[name]["identifier"],
        "exports_verified": True,
    } for name in FRAMEWORKS}
    report = {"inputs": inputs, "image_provenance": verified,
              "files": files, "reused": reusable, "device_tested": False}
    save(report_path, report)
    return report
