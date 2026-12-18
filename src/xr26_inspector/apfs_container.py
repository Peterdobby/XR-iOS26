"""Read-only APFS checkpoint and volume-superblock locator.

Structure offsets follow Apple's public Apple File System Reference.
Unsupported object-map tree layouts fail closed.
"""
from __future__ import annotations

import struct
import time
from typing import Callable

from .apfs_role import BLOCK_SIZE, fletcher64, inspect_block


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


class ContainerReader:
    def __init__(self, read_block: Callable[[int], bytes],
                 read_blocks: Callable[[int, int], bytes] | None = None):
        self.read_block = read_block
        # Existing callers pass a remote's bound read_block method. Discover
        # its optional bulk counterpart while retaining callback compatibility.
        self.read_blocks = read_blocks or getattr(getattr(read_block, "__self__", None), "read_blocks", None)

    def _block(self, address: int) -> bytes:
        if address < 0:
            raise ValueError("负数 APFS 物理块地址")
        block = self.read_block(address)
        if len(block) != BLOCK_SIZE:
            raise ValueError(f"APFS 块读取不完整: {address}")
        return block

    @staticmethod
    def _valid_superblock(block: bytes, magic: bytes) -> bool:
        return block[32:36] == magic and _u64(block, 0) == fletcher64(block)

    def latest_container(self) -> bytes:
        first = self._block(0)
        if not self._valid_superblock(first, b"NXSB") or _u32(first, 0x24) != BLOCK_SIZE:
            raise ValueError("APFS 容器块 0 无效")
        count = _u32(first, 0x68) & 0x7FFFFFFF
        base = _u64(first, 0x70)
        if count > 4096:
            raise ValueError("APFS checkpoint 数量异常")
        best = first
        started = last_progress = time.monotonic()
        bulk = None
        if count and self.read_blocks is not None:
            try:
                bulk = self.read_blocks(base, count)
            except NotImplementedError:
                pass
            if bulk is not None and len(bulk) != count * BLOCK_SIZE:
                raise ValueError("APFS checkpoint bulk read is incomplete")
        for index, address in enumerate(range(base, base + count), 1):
            block = bulk[(index - 1) * BLOCK_SIZE:index * BLOCK_SIZE] if bulk is not None else self._block(address)
            if self._valid_superblock(block, b"NXSB") and _u64(block, 16) > _u64(best, 16):
                best = block
            now = time.monotonic()
            if now - last_progress >= 2 or index == count:
                elapsed = max(now - started, 0.001)
                eta = (count - index) * elapsed / index
                print(f"\rAPFS checkpoint scan: {index * 100 / count:6.2f}% {index}/{count} blocks "
                      f"{elapsed:.1f}s elapsed, {eta:.0f}s remaining for this scan",
                      end="\n" if index == count else "", flush=True)
                last_progress = now
        return best

    def _object_map(self, container: bytes) -> dict[int, tuple[int, int]]:
        omap_address = _u64(container, 0xA0)
        omap = self._block(omap_address)
        if (_u32(omap, 24) & 0xFFFF) != 0x000B or _u64(omap, 0) != fletcher64(omap):
            raise ValueError("APFS object-map 对象无效")
        tree = self._block(_u64(omap, 0x30))
        if (_u32(tree, 24) & 0xFFFF) != 0x0002 or _u64(tree, 0) != fletcher64(tree):
            raise ValueError("APFS object-map 树节点无效")
        flags, level, count = struct.unpack_from("<HHI", tree, 32)
        if level != 0 or count > 4096:
            raise ValueError("不支持的 APFS object-map 树布局")
        toc_offset, toc_length = struct.unpack_from("<HH", tree, 40)
        toc = 56 + toc_offset
        keys = toc + toc_length
        value_end = BLOCK_SIZE - (40 if flags & 1 else 0)
        if toc + count * 4 > keys or keys > value_end:
            raise ValueError("APFS object-map TOC 越界")
        result: dict[int, tuple[int, int]] = {}
        container_xid = _u64(container, 16)
        for index in range(count):
            key_offset, value_offset = struct.unpack_from("<HH", tree, toc + index * 4)
            key_at = keys + key_offset
            value_at = value_end - value_offset
            if key_at + 16 > value_end or value_at < keys or value_at + 16 > value_end:
                raise ValueError("APFS object-map 记录越界")
            oid, xid = struct.unpack_from("<QQ", tree, key_at)
            address = _u64(tree, value_at + 8)
            if xid > container_xid:
                continue
            if oid not in result or xid > result[oid][0]:
                result[oid] = (xid, address)
        return result

    def volumes(self) -> list[dict]:
        container = self.latest_container()
        xid = _u64(container, 16)
        max_slots = _u32(container, 0xB4)
        if max_slots > 100:
            raise ValueError("APFS 卷槽位数量异常")
        addresses = self._object_map(container)
        result = []
        for index in range(max_slots):
            oid = _u64(container, 0xB8 + 8 * index)
            if not oid:
                continue
            if oid not in addresses or addresses[oid][0] > xid:
                raise ValueError(f"APFS 卷对象无法在当前 checkpoint 中解析: {oid}")
            physical = addresses[oid][1]
            record = inspect_block(self._block(physical))
            result.append({"slot": index + 1, "physical_block": physical, **record})
        return result
