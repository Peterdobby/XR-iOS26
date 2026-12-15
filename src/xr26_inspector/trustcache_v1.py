"""Maintenance TrustCache v1 update for signed local helper binaries."""
from __future__ import annotations

import hashlib
import re
import struct
import subprocess
from pathlib import Path


def code_directory_hashes(binary: Path) -> list[tuple[bytes, int]]:
    output = subprocess.check_output(["codesign", "-dvvv", str(binary)],
                                     stderr=subprocess.STDOUT, text=True)
    entries = []
    for name, hex_hash in re.findall(r"^CandidateCDHash (sha1|sha256)=([0-9a-fA-F]{40})$", output, re.M):
        value = (bytes.fromhex(hex_hash), 1 if name == "sha1" else 2)
        if value not in entries:
            entries.append(value)
    if not entries:
        raise ValueError(f"未找到 CodeDirectory CDHash: {binary}")
    return entries


def update_v1(source: Path, output: Path, binaries: dict[str, Path]) -> dict:
    raw = source.read_bytes()
    if len(raw) < 24:
        raise ValueError("TrustCache v1 长度不足")
    version, _, count = struct.unpack_from("<I16sI", raw)
    if version != 1 or len(raw) != 24 + 22 * count:
        raise ValueError("TrustCache v1 格式错误")
    entries = {raw[24 + 22 * index:24 + 22 * (index + 1)] for index in range(count)}
    added = {}
    for name, binary in binaries.items():
        hashes = code_directory_hashes(binary)
        added[name] = [{"cdhash": digest.hex(), "hash_type": hash_type} for digest, hash_type in hashes]
        entries.update(digest + bytes((hash_type, 0)) for digest, hash_type in hashes)
    body = b"".join(sorted(entries))
    result = struct.pack("<I16sI", 1, hashlib.sha256(body).digest()[:16], len(entries)) + body
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(result)
    if output.read_bytes() != result:
        raise ValueError("TrustCache v1 写入回读失败")
    return {"entries": len(entries), "added": added, "sha256": hashlib.sha256(result).hexdigest()}
