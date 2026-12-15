"""Compile the four local arm64e runtime sources and record their provenance."""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from .config import load, save
from .macho_patch import build_dylib

SOURCES = (
    ("l8keychain.m", "l8keychain.dylib", "com.xra1n.l8keychain", ("Foundation",)),
    ("xra1n_coreauth.m", "xra1n_coreauth.dylib", "com.xra1n.coreauth", ("Foundation",)),
    ("xra1n_poster.m", "xra1n_poster.dylib", "com.xra1n.poster", ("Foundation",)),
    ("xra1n_camera.m", "xrcam.dylib", "com.xra1n.camera", ("Foundation", "CoreMedia", "AudioToolbox")),
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_runtime(source_dir: Path, output_dir: Path, *, ipsw_hashes: dict[str, str], force=False) -> dict:
    source_dir = source_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    clang = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "clang", "--version"], text=True).splitlines()[0]
    manifest = output_dir / "build.json"
    old = load(manifest) if not force else {}
    report = {"sdk": sdk, "clang": clang, "target": "arm64e-apple-ios18.0",
              "ipsw_sha256": ipsw_hashes, "files": {}}
    for src_name, out_name, identifier, frameworks in SOURCES:
        src = source_dir / src_name
        if not src.is_file():
            raise FileNotFoundError(f"缺少 runtime 源码: {src}")
        source_hash = sha256(src)
        link_inputs = (source_dir / "AppleKeyStore.tbd",) if src_name == "l8keychain.m" else ()
        linker_flags = ("-Wl,-not_for_dyld_shared_cache",) if link_inputs else ()
        for item in link_inputs:
            if not item.is_file():
                raise FileNotFoundError(f"缺少链接声明: {item}")
        link_hashes = {item.name: sha256(item) for item in link_inputs}
        output = output_dir / out_name
        expected = {"source_sha256": source_hash, "link_inputs_sha256": link_hashes,
                    "identifier": identifier, "frameworks": list(frameworks)}
        previous = old.get("files", {}).get(out_name, {})
        reusable = (not force and old.get("sdk") == sdk and old.get("clang") == clang
                    and all(previous.get(k) == v for k, v in expected.items())
                    and output.is_file() and previous.get("sha256") == sha256(output))
        if not reusable:
            temporary = output.with_name(output.name + ".building")
            try:
                build_dylib(src, temporary, "/usr/lib/" + out_name, identifier,
                            frameworks, link_inputs, linker_flags)
                subprocess.run(["codesign", "--verify", "--strict", str(temporary)], check=True)
                temporary.replace(output)
            finally:
                temporary.unlink(missing_ok=True)
        report["files"][out_name] = {**expected, "sha256": sha256(output), "bytes": output.stat().st_size,
                                     "reused": reusable}
        save(manifest, report)
    return report
