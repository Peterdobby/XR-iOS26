"""Read-only APFS volume-superblock inspection for local 4 KiB backups."""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

BLOCK_SIZE = 4096
NAME_OFFSET = 0x2C0
ROLE_OFFSET = 0x3C4
FLAGS_OFFSET = 0x108


def fletcher64(block: bytes) -> int:
    if len(block) != BLOCK_SIZE:
        raise ValueError("APFS 超级块必须是 4096 字节")
    first = second = 0
    for (word,) in struct.iter_unpack("<I", block[8:]):
        first = (first + word) % 0xFFFFFFFF
        second = (second + first) % 0xFFFFFFFF
    low = 0xFFFFFFFF - ((first + second) % 0xFFFFFFFF)
    high = 0xFFFFFFFF - ((first + low) % 0xFFFFFFFF)
    return (high << 32) | low


def inspect_block(block: bytes) -> dict:
    if len(block) != BLOCK_SIZE or block[32:36] != b"APSB":
        raise ValueError("不是完整的 APFS 卷超级块")
    recorded = struct.unpack_from("<Q", block, 0)[0]
    if recorded != fletcher64(block):
        raise ValueError("APFS 超级块 Fletcher-64 校验失败")
    name_bytes = block[NAME_OFFSET:NAME_OFFSET + 256].split(b"\0", 1)[0]
    name = name_bytes.decode("utf-8")
    role = struct.unpack_from("<H", block, ROLE_OFFSET)[0]
    flags = struct.unpack_from("<Q", block, FLAGS_OFFSET)[0]
    return {"name": name, "role": role, "unencrypted": bool(flags & 1),
            "sha256": hashlib.sha256(block).hexdigest(), "checksum_valid": True}


def inspect_file(path: Path) -> dict:
    return {"path": str(path.resolve()), **inspect_block(path.read_bytes())}
