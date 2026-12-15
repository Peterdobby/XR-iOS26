"""Read-only lineage inventory for locally supplied boot source bundles."""
from __future__ import annotations

from pathlib import Path

from .config import load, save


def _hashes(value) -> set[str]:
    result: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "input_ipsw_sha256" and isinstance(item, str):
                result.add(item)
            else:
                result.update(_hashes(item))
    elif isinstance(value, list):
        for item in value:
            result.update(_hashes(item))
    return result


def trace(source_bundle: Path, report_path: Path, *, max_stages: int = 100) -> dict:
    source_bundle = source_bundle.resolve(strict=True)
    artifacts = source_bundle.parent
    current = source_bundle
    seen = set()
    stages = []
    for _ in range(max_stages):
        if current.name in seen:
            raise ValueError(f"启动包依赖循环: {current.name}")
        seen.add(current.name)
        readback = current / "readback.json"
        if current.name.endswith("-frozen") and not readback.is_file():
            readback = current / "package/readback.json"
        if not readback.is_file():
            raise FileNotFoundError(f"启动包来源缺少 readback.json: {current}")
        proof = load(readback)
        source = proof.get("trial_source")
        if not source and current.name.endswith("-frozen"):
            source = load(current / "FROZEN.json").get("source_package")
        parent_name = Path(source).name if isinstance(source, str) else None
        stages.append({"label": current.name, "readback": str(readback),
                       "file_count": len(proof.get("files", {})),
                       "source": parent_name, "firmware_hashes": sorted(_hashes(proof))})
        if not parent_name:
            report = {"stages": stages, "stage_count": len(stages),
                      "base": current.name, "all_sources_present": True, "read_only": True}
            save(report_path, report)
            return report
        current = artifacts / parent_name
        if not current.is_dir():
            raise FileNotFoundError(f"启动包来源缺失: {current}")
    raise ValueError("启动包依赖链超过长度上限")
