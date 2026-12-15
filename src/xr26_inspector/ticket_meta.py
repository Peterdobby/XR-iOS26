"""Read device identity and ApNonce from a local IM4M ticket."""
from __future__ import annotations

import hashlib
from pathlib import Path


def parse_ticket(data: bytes) -> dict:
    found: dict[str, set[bytes]] = {name: set() for name in ("CHIP", "BORD", "ECID", "BNCH")}

    def children(start: int, end: int, depth: int):
        if depth > 64:
            raise ValueError("IM4M DER 嵌套过深")
        result = []
        offset = start
        while offset < end:
            tag = data[offset]
            offset += 1
            if tag & 0x1F == 0x1F:
                for _ in range(8):
                    if offset >= end:
                        raise ValueError("IM4M DER 标签截断")
                    octet = data[offset]
                    offset += 1
                    if not octet & 0x80:
                        break
                else:
                    raise ValueError("IM4M DER 标签过长")
            if offset >= end:
                raise ValueError("IM4M DER 长度截断")
            length = data[offset]
            offset += 1
            if length & 0x80:
                width = length & 0x7F
                if not 1 <= width <= 4 or offset + width > end:
                    raise ValueError("IM4M DER 长度无效")
                length = int.from_bytes(data[offset:offset + width], "big")
                offset += width
            stop = offset + length
            if stop > end:
                raise ValueError("IM4M DER 内容截断")
            nested = children(offset, stop, depth + 1) if tag & 0x20 else []
            if tag == 0x30 and len(nested) >= 2 and nested[0][0] == 0x16:
                name = nested[0][1].decode("ascii", errors="ignore")
                if name in found:
                    expected = 0x04 if name == "BNCH" else 0x02
                    if nested[1][0] == expected:
                        found[name].add(nested[1][1])
            result.append((tag, data[offset:stop]))
            offset = stop
        return result

    children(0, len(data), 0)
    if any(len(values) != 1 for values in found.values()):
        raise ValueError("IM4M 缺少唯一的 CHIP/BORD/ECID/BNCH 字段")
    values = {name: next(iter(items)) for name, items in found.items()}
    if len(values["BNCH"]) != 32:
        raise ValueError("IM4M BNCH 长度不是 32 字节")
    result = {name: int.from_bytes(values[name], "big") for name in ("CHIP", "BORD", "ECID")}
    if (result["CHIP"], result["BORD"]) != (0x8020, 0x0C) or not result["ECID"]:
        raise ValueError("IM4M 目标不是明确的 XR A12")
    result["apnonce_sha256"] = hashlib.sha256(values["BNCH"]).hexdigest()
    result["ticket_sha256"] = hashlib.sha256(data).hexdigest()
    return result


def inspect_ticket(path: Path) -> dict:
    return parse_ticket(path.read_bytes())
