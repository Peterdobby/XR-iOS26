"""Build four weak-linked system components from explicit local originals."""
from __future__ import annotations

import plistlib
import re
import shutil
import subprocess
from pathlib import Path

from .config import load, save
from .image_provenance import verify_mounted_os
from .macho_patch import add_weak_dylib, resign_with_entitlements
from .runtime_build import sha256

COMPONENTS = (
    ("securityd", "l8keychain.dylib", "com.apple.securityd"),
    ("coreauthd", "xra1n_coreauth.dylib", "com.apple.coreauthd"),
    ("PosterBoard", "xra1n_poster.dylib", "com.apple.PosterBoard"),
    ("cameracaptured", "xrcam.dylib", "com.apple.cameracaptured"),
)
ROOT_PATHS = {
    "securityd": "usr/libexec/securityd",
    "coreauthd": "System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd",
    "PosterBoard": "Applications/PosterBoard.app/PosterBoard",
    "cameracaptured": "usr/libexec/cameracaptured",
}


def _identifier(path: Path) -> str:
    result = subprocess.run(["codesign", "-dv", str(path)], capture_output=True, text=True, check=True)
    match = re.search(r"^Identifier=(.+)$", result.stderr, re.M)
    if not match:
        raise ValueError(f"无法读取原始签名标识: {path}")
    return match.group(1).strip()


def _entitlements(path: Path, ldid: str) -> dict:
    output = subprocess.check_output([ldid, "-e", str(path)])
    return plistlib.loads(output) if output.strip() else {}


def build_components(source_dir: Path, output_dir: Path, *, mounted_root: bool = False,
                     ipsw_path: Path | None = None, force: bool = False) -> dict:
    source_dir = source_dir.resolve()
    if mounted_root and ipsw_path is None:
        raise ValueError("从挂载根目录构建时必须指定 iPad IPSW")
    provenance = verify_mounted_os(source_dir, ipsw_path) if mounted_root else None
    output_dir.mkdir(parents=True, exist_ok=True)
    ldid = shutil.which("ldid") or "/opt/local/bin/ldid"
    if not Path(ldid).is_file():
        raise FileNotFoundError("缺少 ldid")
    report_path = output_dir / "build.json"
    old = load(report_path) if not force else {}
    report = {"source_dir": str(source_dir), "source_kind": "mounted_root" if mounted_root else "originals_dir",
              "image_provenance": provenance, "files": {}}
    for name, dylib, identifier in COMPONENTS:
        source = source_dir / (ROOT_PATHS[name] if mounted_root else name + ".orig")
        if not source.is_file():
            raise FileNotFoundError(f"缺少系统组件原件: {source}")
        actual_identifier = _identifier(source)
        if actual_identifier != identifier:
            raise ValueError(f"{source} 的签名标识 {actual_identifier} 与预期 {identifier} 不同")
        input_hash = sha256(source)
        output = output_dir / (name + ".patched")
        expected = {"source": str(source), "source_sha256": input_hash, "identifier": identifier,
                    "weak_dylib": "/usr/lib/" + dylib}
        previous = old.get("files", {}).get(output.name, {})
        reusable = (not force and all(previous.get(k) == value for k, value in expected.items())
                    and output.is_file() and previous.get("sha256") == sha256(output))
        patch = previous.get("patch") if reusable else None
        if not reusable:
            temporary = output.with_name(output.name + ".building")
            try:
                patch = add_weak_dylib(source, temporary, expected["weak_dylib"])
                resign_with_entitlements(source, temporary, identifier, ldid)
                subprocess.run(["codesign", "--verify", "--strict", str(temporary)], check=True)
                if _identifier(temporary) != identifier or _entitlements(source, ldid) != _entitlements(temporary, ldid):
                    raise ValueError(f"签名标识或 entitlements 发生变化: {name}")
                temporary.replace(output)
            finally:
                temporary.unlink(missing_ok=True)
        report["files"][output.name] = {**expected, "sha256": sha256(output),
                                         "bytes": output.stat().st_size, "patch": patch,
                                         "reused": reusable}
        save(report_path, report)
    return report
