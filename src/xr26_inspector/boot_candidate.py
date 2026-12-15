"""Assemble an offline, explicitly non-bootable candidate from a verified bundle."""
from __future__ import annotations

import hashlib
from pathlib import Path

from .boot import validate_bundle
from .config import load, save
from .trustcache import missing_cdhashes


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_candidate(source_bundle: Path, tc_candidate: Path, output_dir: Path,
                     binaries: dict[str, Path]) -> dict:
    source_bundle = source_bundle.resolve(strict=True)
    validate_bundle(source_bundle)
    source = load(source_bundle / "readback.json")
    tc_report = load(tc_candidate / "candidate.json")
    if not tc_report.get("offline_payload_verified") or tc_report.get("boot_package_created") is not False:
        raise ValueError("TrustCache 候选报告无效")
    replacements = {"RestoreTrustCache.bin": tc_candidate / "RestoreTrustCache.bin",
                    "RestoreTrustCache.im4p": tc_candidate / "RestoreTrustCache.im4p"}
    if any(not path.is_file() for path in replacements.values()):
        raise FileNotFoundError("缺少 TrustCache 候选产物")
    if tc_report.get("sha256") != {"bin": _sha256(replacements["RestoreTrustCache.bin"]),
                                   "im4p": _sha256(replacements["RestoreTrustCache.im4p"])}:
        raise ValueError("TrustCache 候选哈希不符")
    if missing_cdhashes(replacements["RestoreTrustCache.bin"], binaries):
        raise ValueError("候选 TrustCache 缺少本次构建的二进制")
    if output_dir.exists():
        allowed = set(source["files"]) | {"candidate.json", "ticketed"}
        unexpected = {path.name for path in output_dir.iterdir()} - allowed
        if unexpected:
            raise ValueError(f"候选目录含意外文件，无法保证不可引导状态: {sorted(unexpected)}")
    output_dir.mkdir(parents=True, exist_ok=True)
    files = {}
    for name in source["files"]:
        path = replacements.get(name, source_bundle / name)
        destination = output_dir / name
        expected = _sha256(path)
        if not destination.is_file() or _sha256(destination) != expected:
            with path.open("rb") as incoming, destination.open("wb") as outgoing:
                for chunk in iter(lambda: incoming.read(8 * 1024**2), b""):
                    outgoing.write(chunk)
        files[name] = {"bytes": destination.stat().st_size, "sha256": expected}
    report = {"source_bundle": str(source_bundle), "source_readback_sha256": _sha256(source_bundle / "readback.json"),
              "trustcache_candidate": str(tc_candidate.resolve()), "files": files,
              "offline_payload_verified": True, "offline_verified": False,
              "boot_package_created": False, "ticketed": False,
              "device_tested": False, "boot_result": "unknown"}
    save(output_dir / "candidate.json", report)
    return report
