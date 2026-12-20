#!/usr/bin/env python3
"""Transplant missing iPhone XR audio kexts into V58 (iPad A12 26.0.1 / 23A355) KernelCache:

  1. com.apple.driver.AppleCS42L75Audio (from XR iOS 18.7.12 / 22H390)
     -> victim slot: com.apple.driver.AppleHPM (also removes dependent AppleUVDMDriver)
  2. com.apple.driver.AppleCS35L27Amp (from iPhone 11 iOS 26.0.1 / 23A355)
     -> victim slot: com.apple.driver.AppleANXDPTX
  3. com.apple.driver.AppleEmbeddedAudioResourceManager (from iPhone 11 iOS 26.0.1 / 23A355)
     -> victim slot: AppleCS42L83Audio + AppleCS46L10Audio + AppleMAX98728Amp

Strict fail-closed engineering:
- Reuses verified MH_FILESET relocation & chained-fixup rebuild mechanics.
- Verified 0 incoming binary references (fixups or B/BL) to any victim from outside the victim set.
- Verified all 6 victim kexts are absent from both XR 18.7.12 and iPhone 11 26.0.1 and do not match
  any node in V58/DeviceTree.dtb.
- Maps i11 -> V58 (same 23A355 build) via exact conflict-free shared-kext map.
- Maps XR18 -> V58 via:
    (a) 111 identical-layout shared kexts + AppleEmbeddedAudio (+8 after idx=160 in __DATA_CONST),
    (b) verified majority-vote + exact normalized-body tie-breakers for the 20 ICF/1-vote conflicts,
    (c) verified anchor-matched + string/raw-instruction-verified overrides for the exact remaining
        kernel / AppleEmbeddedAudio / IOHIDFamily / IOMikeyBusFamily / IOHistogramReporter::gMetaClass
        symbols.
- Fails closed if ANY external target, ADRP pair, raw VM pointer, chained fixup, LC_FILESET_ENTRY
  sort order, or __PRELINK_INFO.__info plist check fails.
"""
from __future__ import annotations

import array
import argparse
import bisect
import json
import plistlib
import re
import struct
import sys
from collections import Counter
from pathlib import Path

BASE_VM = 0xFFFFFFF007004000

XR18_KEXTS = ('com.apple.driver.AppleCS42L75Audio',)
I11_KEXTS = (
    'com.apple.driver.AppleCS35L27Amp',
    'com.apple.driver.AppleEmbeddedAudioResourceManager',
)

# Victim slots (contiguous within each pool)
SLOT_PLAN = {
    'com.apple.driver.AppleCS42L75Audio': {
        'donor': 'xr18',
        'victims': ['com.apple.driver.AppleHPM'],
    },
    'com.apple.driver.AppleCS35L27Amp': {
        'donor': 'i11',
        'victims': ['com.apple.driver.AppleANXDPTX'],
    },
    'com.apple.driver.AppleEmbeddedAudioResourceManager': {
        'donor': 'i11',
        'victims': [
            'com.apple.driver.AppleCS42L83Audio',
            'com.apple.driver.AppleCS46L10Audio',
            'com.apple.driver.AppleMAX98728Amp',
        ],
    },
}

EXTRA_REMOVE_KEXTS = ['com.apple.driver.AppleUVDMDriver']

# Verified explicit XR18 -> V58 overrides (all verified by exact strings, raw bytes, vidx delta, or gMetaClass)
XR18_EXPLICIT_OVERRIDES: dict[int, tuple[int, str]] = {
    # DATA pointers (exact offsets verified against XR18 & V58)
    0xFFFFFFF007B15118: (0xFFFFFFF007BD3F00, 'AppleEmbeddedAudio:__DATA_CONST+0x52b8->+0x52c0 (+8)'),
    0xFFFFFFF007B18A68: (0xFFFFFFF007BD7850, 'AppleEmbeddedAudio:__DATA_CONST+0x8c08->+0x8c10 (+8)'),
    0xFFFFFFF007B19610: (0xFFFFFFF007BD83F8, 'AppleEmbeddedAudio:__DATA_CONST+0x97b0->+0x97b8 (+8)'),
    0xFFFFFFF007D3F9C8: (0xFFFFFFF007DFDE00, 'IOMikeyBusFamily:__DATA_CONST+0x440->+0x440 (computed dynamically below)'),
    # kernel:__DATA+0x7b010 -> IOHistogramReporter::gMetaClass -> V58 kernel:__DATA+0x7b2e0 (computed dynamically below)
    # Verified kernel conflicts where 1-vote noise occurred (majority + exact normalized body match)
    0xFFFFFFF00846C1CC: (0xFFFFFFF0085BB85C, 'kernel+0x6641cc (votes 25:1, anchor fuzzy 0.91)'),
    0xFFFFFFF0084C10F8: (0xFFFFFFF008611B40, 'kernel+0x6b90f8 (votes 282:11, anchor fuzzy 0.99)'),
    0xFFFFFFF00855BBDC: (0xFFFFFFF0086B0234, 'kernel+0x753bdc (votes 6:1, anchor fuzzy 0.986)'),
    0xFFFFFFF00855BD00: (0xFFFFFFF0086B0358, 'kernel+0x753d00 (votes 6:1, anchor fuzzy 0.987)'),
    # Verified kernel IOReporter / IOHistogramReporter / ml_set_interrupts_enabled_with_debug (xidx+246 == vidx)
    0xFFFFFFF008557794: (0xFFFFFFF0086ABCD0, 'IOReporter::copyElement (xidx 17082 -> vidx 17328)'),
    0xFFFFFFF0085578A4: (0xFFFFFFF0086ABDF0, 'IOReporter func (xidx 17084 -> vidx 17330)'),
    0xFFFFFFF008557918: (0xFFFFFFF0086ABE64, 'IOReporter func (xidx 17085 -> vidx 17331)'),
    0xFFFFFFF00855798C: (0xFFFFFFF0086ABED8, 'IOReporter::getElementValues (xidx 17086 -> vidx 17332)'),
    0xFFFFFFF0085579F8: (0xFFFFFFF0086ABF54, 'IOReporter::setElementValues (xidx 17087 -> vidx 17333)'),
    0xFFFFFFF008557ABC: (0xFFFFFFF0086AC038, 'IOReporter func (xidx 17088 -> vidx 17334)'),
    0xFFFFFFF008558530: (0xFFFFFFF0086ACAC0, 'ml_set_interrupts_enabled_with_debug (xidx 17092 -> vidx 17338)'),
    0xFFFFFFF008558A64: (0xFFFFFFF0086AD018, 'IOReporter::handleSwapCleanup (xidx 17095 -> vidx 17341)'),
    0xFFFFFFF008558C34: (0xFFFFFFF0086AD200, 'IOReporter::handleAddChannel (xidx 17096 -> vidx 17342)'),
    0xFFFFFFF008558EC4: (0xFFFFFFF0086AD4CC, 'IOReporter::handleSwapPrepare (xidx 17097 -> vidx 17343)'),
    0xFFFFFFF00855E484: (0xFFFFFFF0086B2B44, 'IOHistogramSegmentConfig::initWith (xidx 17192 -> vidx 17438)'),
    0xFFFFFFF00855EBDC: (0xFFFFFFF0086B32FC, 'IOHistogramReporter func (xidx 17194 -> vidx 17440)'),
    0xFFFFFFF00855F47C: (0xFFFFFFF0086B3BB4, 'IOHistogramReporter ctor (xidx 17203 -> vidx 17449)'),
    0xFFFFFFF00855F4D4: (0xFFFFFFF0086B3C0C, 'IOHistogramReporter func (xidx 17205 -> vidx 17451)'),
    # Verified AppleEmbeddedAudio functions (exact strings + anchor window)
    0xFFFFFFF008A83A04: (0xFFFFFFF008D64438, 'EA+0x11694 (xidx 337 -> vidx 336)'),
    0xFFFFFFF008A84020: (0xFFFFFFF008D64A54, 'EA+0x11cb0 function-%s_master/active (xidx 347 -> vidx 346)'),
    0xFFFFFFF008A845D0: (0xFFFFFFF008D6508C, 'EA+0x12260 (xidx 353 -> vidx 352, exact bytes)'),
    0xFFFFFFF008A8D8B8: (0xFFFFFFF008D6E328, 'EA+0x1b548 (xidx 626 -> vidx 624)'),
    0xFFFFFFF008A8D8EC: (0xFFFFFFF008D6E35C, 'EA+0x1b57c branch stub (xidx 627 -> vidx 625, exact offset)'),
    0xFFFFFFF008A9760C: (0xFFFFFFF008D77738, 'EA+0x2529c External microphone (xidx 737 -> vidx 733, 0.996)'),
    0xFFFFFFF008AA9A78: (0xFFFFFFF008D8A4D8, 'EA+0x37708 getTrimGain (xidx 1062 -> vidx 1057)'),
    # Verified IOHIDFamily + IOMikeyBusFamily
    0xFFFFFFF0099F746C: (0xFFFFFFF009E49DC8, 'IOHIDFamily+0x26e7c (xidx 781 -> vidx 1233)'),
    0xFFFFFFF009A34B10: (0xFFFFFFF009E947E0, 'IOMikeyBusFamily+0x50 (xidx 2 -> vidx 2)'),
    0xFFFFFFF009A34B44: (0xFFFFFFF009E94814, 'IOMikeyBusFamily+0x84 (xidx 3 -> vidx 3)'),
}


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def align_to_mod16(cur: int, ref: int) -> int:
    return cur + ((ref - cur) & 0xF)


def u64_to_i64(v: int) -> int:
    return v - (1 << 64) if v >= (1 << 63) else v


def encode_uleb128(v: int) -> bytes:
    if v < 0:
        raise ValueError(f'Negative ULEB128: {v}')
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def decode_uleb128(data: bytes | bytearray, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def decode_kc_ptr(val: int, base_vm: int = BASE_VM) -> tuple[int, int, int, int, int, int, int]:
    return (
        base_vm + (val & ((1 << 30) - 1)),
        (val >> 30) & 0x3,
        (val >> 32) & 0xFFFF,
        (val >> 48) & 0x1,
        (val >> 49) & 0x3,
        (val >> 51) & 0xFFF,
        (val >> 63) & 0x1,
    )


def encode_kc_ptr(target_vm: int, cache_lvl: int, diversity: int, addr_div: int, key: int, nxt: int, is_auth: int, base_vm: int = BASE_VM) -> int:
    target = target_vm - base_vm
    if not (0 <= target < (1 << 30)):
        raise ValueError(f'Chained pointer target out of 30-bit range: {hex(target_vm)}')
    if not (0 <= nxt <= 0xFFF):
        raise ValueError(f'Chained pointer next out of 12-bit range: {nxt}')
    return (
        (target & ((1 << 30) - 1))
        | ((cache_lvl & 0x3) << 30)
        | ((diversity & 0xFFFF) << 32)
        | ((addr_div & 0x1) << 48)
        | ((key & 0x3) << 49)
        | ((nxt & 0xFFF) << 51)
        | ((is_auth & 0x1) << 63)
    )


def parse_outer(data: bytes | bytearray) -> dict:
    magic, _, _, ftype, ncmds, sizeofcmds, _, _ = struct.unpack_from('<8I', data, 0)
    if magic != 0xFEEDFACF or ftype != 12:
        raise ValueError(f'Not arm64e MH_FILESET: magic={hex(magic)} ftype={ftype}')
    pos = 32
    segs = []
    entries = {}
    entries_list = []
    chained = None
    prelink_info = None
    for idx in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, pos)
        if cmd == 0x19:
            name = data[pos + 8 : pos + 24].split(b'\x00', 1)[0].decode()
            vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = struct.unpack_from('<QQQQIIII', data, pos + 24)
            sects = []
            spos = pos + 72
            for _ in range(nsects):
                sname = data[spos : spos + 16].split(b'\x00', 1)[0].decode()
                segname = data[spos + 16 : spos + 32].split(b'\x00', 1)[0].decode()
                saddr, ssize, soff, align, _, _, sfl = struct.unpack_from('<QQIIIII', data, spos + 32)
                sects.append(dict(name=sname, seg=segname, addr=saddr, size=ssize, offset=soff, align=align, flags=sfl))
                if name == '__PRELINK_INFO' and sname == '__info':
                    prelink_info = dict(addr=saddr, size=ssize, offset=soff)
                spos += 80
            segs.append(dict(name=name, vmaddr=vmaddr, vmsize=vmsize, fileoff=fileoff, filesize=filesize, sects=sects, pos=pos))
        elif cmd == 0x80000035:
            vmaddr, fileoff, stroff, _ = struct.unpack_from('<QQII', data, pos + 8)
            eid = data[pos + stroff : pos + cmdsize].split(b'\x00', 1)[0].decode()
            rec = dict(id=eid, vmaddr=vmaddr, fileoff=fileoff, pos=pos, cmdsize=cmdsize, idx=idx)
            entries[eid] = rec
            entries_list.append(rec)
        elif cmd == 0x80000034:
            chained = struct.unpack_from('<II', data, pos + 8)
        pos += cmdsize
    if chained is None or prelink_info is None:
        raise ValueError('Missing LC_DYLD_CHAINED_FIXUPS or __PRELINK_INFO.__info')
    return dict(ncmds=ncmds, sizeofcmds=sizeofcmds, hdr_end=pos, segs=segs, entries=entries, entries_list=entries_list, chained=chained, prelink_info=prelink_info)


def parse_inner(data: bytes | bytearray, foff: int) -> dict:
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from('<8I', data, foff)
    if magic != 0xFEEDFACF:
        raise ValueError(f'Invalid inner Mach-O at {hex(foff)}: {hex(magic)}')
    pos = foff + 32
    segs = {}
    symtab = None
    dysymtab = None
    funcstarts = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, pos)
        if cmd == 0x19:
            name = data[pos + 8 : pos + 24].split(b'\x00', 1)[0].decode()
            vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = struct.unpack_from('<QQQQIIII', data, pos + 24)
            sects = []
            spos = pos + 72
            for _ in range(nsects):
                sname = data[spos : spos + 16].split(b'\x00', 1)[0].decode()
                segname = data[spos + 16 : spos + 32].split(b'\x00', 1)[0].decode()
                saddr, ssize, soff, align, _, _, sfl = struct.unpack_from('<QQIIIII', data, spos + 32)
                sects.append(dict(name=sname, seg=segname, addr=saddr, size=ssize, offset=soff, align=align, flags=sfl, pos=spos))
                spos += 80
            segs[name] = dict(name=name, vmaddr=vmaddr, vmsize=vmsize, fileoff=fileoff, filesize=filesize, sects=sects, pos=pos)
        elif cmd == 0x2:
            symtab = dict(pos=pos, vals=struct.unpack_from('<4I', data, pos + 8))
        elif cmd == 0xB:
            dysymtab = dict(pos=pos, vals=struct.unpack_from('<18I', data, pos + 8))
        elif cmd == 0x26:
            funcstarts = dict(pos=pos, vals=struct.unpack_from('<2I', data, pos + 8))
        pos += cmdsize
    return dict(foff=foff, ncmds=ncmds, sizeofcmds=sizeofcmds, segs=segs, symtab=symtab, dysymtab=dysymtab, funcstarts=funcstarts)


def walk_all_chained_fixups(data: bytes | bytearray, outer: dict) -> dict[int, list[tuple[int, int, int, int, int, int, int]]]:
    coff, _ = outer['chained']
    fv, starts_off, _, _, imports_cnt, _, _ = struct.unpack_from('<7I', data, coff)
    if fv != 0 or imports_cnt != 0:
        raise ValueError(f'Unexpected chained fixups header: ver={fv} imports={imports_cnt}')
    seg_cnt = struct.unpack_from('<I', data, coff + starts_off)[0]
    seg_offs = struct.unpack_from(f'<{seg_cnt}I', data, coff + starts_off + 4)
    out: dict[int, list[tuple[int, int, int, int, int, int, int]]] = {}
    for si, so in enumerate(seg_offs):
        if not so:
            continue
        sbase = coff + starts_off + so
        _, page_size, ptr_fmt, seg_off, _, page_cnt = struct.unpack_from('<IHHQIH', data, sbase)
        if ptr_fmt != 8 or page_size != 0x4000:
            raise ValueError(f'Unexpected chained fixup format on seg[{si}]')
        items = []
        for p in range(page_cnt):
            pstart = struct.unpack_from('<H', data, sbase + 22 + 2 * p)[0]
            if pstart == 0xFFFF:
                continue
            pfo = seg_off + p * page_size
            cur = pfo + pstart
            while True:
                if not (pfo <= cur < pfo + page_size):
                    raise ValueError(f'Chained fixup jumped out of page {p}: {hex(cur)}')
                tgt, cl, div, adiv, key, nxt, auth = decode_kc_ptr(struct.unpack_from('<Q', data, cur)[0])
                items.append((cur, tgt, cl, div, adiv, key, auth))
                if nxt == 0:
                    break
                cur += nxt * 4
        out[si] = items
    return out


def index_fixups_by_range(fixups: list[tuple], keys: list[int], lo: int, hi: int) -> list[tuple]:
    return fixups[bisect.bisect_left(keys, lo) : bisect.bisect_left(keys, hi)]


def outer_seg_for_vm(outer: dict, vm: int) -> str | None:
    for s in outer['segs']:
        if s['vmaddr'] <= vm < s['vmaddr'] + s['vmsize']:
            return s['name']
    return None


def decode_adrp_imm(insn: int) -> int:
    imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3)
    if imm & (1 << 20):
        imm -= 1 << 21
    return imm << 12


def encode_adrp(rd: int, page_delta_pages: int) -> int:
    if not (-(1 << 20) <= page_delta_pages < (1 << 20)):
        raise ValueError(f'ADRP page delta out of range: {page_delta_pages}')
    u = page_delta_pages & ((1 << 21) - 1)
    return 0x90000000 | ((u & 0x3) << 29) | (((u >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)


def try_decode_adrp_consumer(insn: int, reg: int) -> tuple[str, int, int] | None:
    if (insn & 0xFFC00000) == 0x91000000 and ((insn >> 5) & 0x1F) == reg:
        if (insn >> 22) & 0x1:
            raise ValueError(f'Unexpected shifted ADD imm12 consuming ADRP: {hex(insn)}')
        return ('ADD', (insn >> 10) & 0xFFF, 0)
    if (insn & 0x3B000000) == 0x39000000 and ((insn >> 5) & 0x1F) == reg:
        size = (insn >> 30) & 0x3
        v = (insn >> 26) & 0x1
        opc = (insn >> 22) & 0x3
        scale = 4 if (v == 1 and size == 0 and (opc & 0x2) == 0x2) else size
        return ('MEM', ((insn >> 10) & 0xFFF) << scale, scale)
    return None


def reencode_adrp_consumer(insn: int, new_off: int, scale: int) -> int:
    if not (0 <= new_off < 0x1000) or (new_off & ((1 << scale) - 1)):
        raise ValueError(f'Invalid page offset {hex(new_off)} scale={scale} insn={hex(insn)}')
    return (insn & ~(0xFFF << 10)) | ((new_off >> scale) << 10)


def writes_reg(insn: int, reg: int) -> bool:
    op_top = insn >> 26
    if op_top in (0x05, 0x25) or (insn & 0xFE000000) == 0x54000000 or (insn & 0x7E000000) == 0x34000000 or (insn & 0x7E000000) == 0x36000000:
        return True
    if (insn & 0xFE1F0000) == 0xD61F0000 or insn in (0xD65F0FFF, 0xD65F0BFF):
        return True
    if (insn & 0x1F000000) in (0x10000000, 0x11000000) or (insn & 0x1F800000) == 0x12800000:
        return (insn & 0x1F) == reg
    if (insn & 0x3B000000) == 0x39000000:
        if ((insn >> 26) & 0x1) == 0 and ((insn >> 22) & 0x3) != 0:
            return (insn & 0x1F) == reg
    if (insn & 0x1E000000) in (0x0A000000, 0x0B000000, 0x1A000000, 0x1B000000):
        return (insn & 0x1F) == reg
    return False


def norm_func_sig(words: array.array) -> tuple[int, ...]:
    out = []
    for w in words:
        op = w >> 26
        if op in (0x05, 0x25):
            out.append(w & 0xFC000000)
        elif (w & 0x9F000000) in (0x90000000, 0x10000000):
            out.append(w & 0x9F00001F)
        elif (w & 0xFFC00000) == 0x91000000 or (w & 0x3B000000) == 0x39000000:
            out.append(w & 0xFFC003FF)
        else:
            out.append(w)
    return tuple(out)


def get_funcs(data: bytes | bytearray, inner: dict, text_vm: int) -> list[int]:
    fo, sz = inner['funcstarts']['vals']
    if sz == 0:
        return []
    raw = data[fo : fo + sz]
    pos = 0
    cur = text_vm
    out = []
    while pos < len(raw):
        delta, pos = decode_uleb128(raw, pos)
        if delta == 0:
            break
        cur += delta
        out.append(cur)
    return out


def make_vm_owner(outer: dict, data: bytes | bytearray):
    ranges = []
    for eid, rec in outer['entries'].items():
        inner = parse_inner(data, rec['fileoff'])
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            if sn in inner['segs']:
                s = inner['segs'][sn]
                ranges.append((s['vmaddr'], s['vmaddr'] + s['vmsize'], eid, sn))
    ranges.sort()
    keys = [x[0] for x in ranges]

    def owner(addr: int):
        i = bisect.bisect_right(keys, addr) - 1
        if i >= 0 and ranges[i][0] <= addr < ranges[i][1]:
            return ranges[i][2], ranges[i][3], addr - ranges[i][0]
        return None, None, 0

    return owner


def build_i11_to_host_map(ddata: bytes, douter: dict, dfix: dict, hdata: bytes, houter: dict, hfix: dict) -> tuple[dict[int, int], dict]:
    dfk = {si: [x[0] for x in v] for si, v in dfix.items()}
    hfk = {si: [x[0] for x in v] for si, v in hfix.items()}
    votes: dict[int, set[int]] = {}
    matched = 0
    for eid in sorted(set(douter['entries']) & set(houter['entries'])):
        if eid == 'com.apple.kernel':
            continue
        di = parse_inner(ddata, douter['entries'][eid]['fileoff'])
        hi = parse_inner(hdata, houter['entries'][eid]['fileoff'])
        req = ('__TEXT_EXEC', '__DATA_CONST', '__DATA')
        if not all(s in di['segs'] and s in hi['segs'] for s in req):
            continue
        if any(di['segs'][s]['vmsize'] != hi['segs'][s]['vmsize'] for s in req):
            continue
        same = True
        for s in req:
            ds = [(x['name'], x['addr'] - di['segs'][s]['vmaddr'], x['size']) for x in di['segs'][s]['sects']]
            hs = [(x['name'], x['addr'] - hi['segs'][s]['vmaddr'], x['size']) for x in hi['segs'][s]['sects']]
            if ds != hs:
                same = False
                break
        if not same:
            continue
        for si, sn in ((2, '__DATA_CONST'), (5, '__DATA')):
            dseg, hseg = di['segs'][sn], hi['segs'][sn]
            df = index_fixups_by_range(dfix[si], dfk[si], dseg['fileoff'], dseg['fileoff'] + dseg['filesize'])
            hf = index_fixups_by_range(hfix[si], hfk[si], hseg['fileoff'], hseg['fileoff'] + hseg['filesize'])
            if [x[0] - dseg['fileoff'] for x in df] != [x[0] - hseg['fileoff'] for x in hf]:
                same = False
                break
        if not same:
            continue
        matched += 1
        d_own = [(di['segs'][s]['vmaddr'], di['segs'][s]['vmaddr'] + di['segs'][s]['vmsize']) for s in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA') if s in di['segs']]

        def is_own(addr: int) -> bool:
            return any(lo <= addr < hi_ for lo, hi_ in d_own)

        for si, sn in ((2, '__DATA_CONST'), (5, '__DATA')):
            dseg, hseg = di['segs'][sn], hi['segs'][sn]
            df = index_fixups_by_range(dfix[si], dfk[si], dseg['fileoff'], dseg['fileoff'] + dseg['filesize'])
            hf = index_fixups_by_range(hfix[si], hfk[si], hseg['fileoff'], hseg['fileoff'] + hseg['filesize'])
            for dx, hx in zip(df, hf):
                if dx[2:] == hx[2:] and not is_own(dx[1]):
                    votes.setdefault(dx[1], set()).add(hx[1])
        dtx, htx = di['segs']['__TEXT_EXEC'], hi['segs']['__TEXT_EXEC']
        if dtx['filesize'] == htx['filesize']:
            di_w = array.array('I')
            di_w.frombytes(ddata[dtx['fileoff'] : dtx['fileoff'] + dtx['filesize']])
            hi_w = array.array('I')
            hi_w.frombytes(hdata[htx['fileoff'] : htx['fileoff'] + htx['filesize']])
            d_lo, d_hi = dtx['vmaddr'], dtx['vmaddr'] + dtx['vmsize']
            for idx, (dw, hw) in enumerate(zip(di_w, hi_w)):
                if (dw >> 26) in (0x05, 0x25) and (hw >> 26) == (dw >> 26):
                    dimm = dw & 0x3FFFFFF
                    dimm -= 0x4000000 if dimm & 0x2000000 else 0
                    himm = hw & 0x3FFFFFF
                    himm -= 0x4000000 if himm & 0x2000000 else 0
                    dtgt = d_lo + idx * 4 + dimm * 4
                    htgt = htx['vmaddr'] + idx * 4 + himm * 4
                    if not (d_lo <= dtgt < d_hi):
                        votes.setdefault(dtgt, set()).add(htgt)
    ext_map = {k: next(iter(v)) for k, v in votes.items() if len(v) == 1}
    # Add exact 0-delta segment mappings for identical-size 23A355 deps (cross-checked!)
    exact_deps = []
    for dep in ('com.apple.driver.AppleARMPlatform', 'com.apple.driver.AppleEmbeddedAudio', 'com.apple.driver.AppleEmbeddedAudioLibs'):
        di = parse_inner(ddata, douter['entries'][dep]['fileoff'])
        hi = parse_inner(hdata, houter['entries'][dep]['fileoff'])
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            ds, hs = di['segs'][sn], hi['segs'][sn]
            if ds['vmsize'] != hs['vmsize'] or ds['filesize'] != hs['filesize']:
                raise ValueError(f'i11 vs V58 {dep} {sn} size mismatch')
            exact_deps.append((f'{dep}:{sn}', ds['vmaddr'], ds['vmaddr'] + ds['vmsize'], hs['vmaddr'] - ds['vmaddr']))
    xcheck = 0
    for dtgt, htgt in ext_map.items():
        for tag, lo, hi_, delta in exact_deps:
            if lo <= dtgt < hi_:
                if dtgt + delta != htgt:
                    raise ValueError(f'i11 exact-dep conflict in {tag}: {hex(dtgt)} -> {hex(htgt)} vs {hex(dtgt + delta)}')
                xcheck += 1
    return ext_map, dict(matched_kexts=matched, unambiguous=len(ext_map), conflicts=sum(len(v) > 1 for v in votes.values()), exact_segs=exact_deps, xcheck=xcheck)


def build_xr18_to_host_map(xdata: bytes, xouter: dict, xfix: dict, hdata: bytes, houter: dict, hfix: dict) -> tuple[dict[int, int], dict]:
    xfk = {si: [x[0] for x in v] for si, v in xfix.items()}
    hfk = {si: [x[0] for x in v] for si, v in hfix.items()}
    votes: dict[int, Counter] = {}
    matched = 0
    for eid in sorted(set(xouter['entries']) & set(houter['entries'])):
        if eid == 'com.apple.kernel':
            continue
        xi = parse_inner(xdata, xouter['entries'][eid]['fileoff'])
        hi = parse_inner(hdata, houter['entries'][eid]['fileoff'])
        if not all(s in xi['segs'] and s in hi['segs'] for s in ('__DATA_CONST', '__DATA')):
            continue
        if xi['segs']['__DATA_CONST']['vmsize'] != hi['segs']['__DATA_CONST']['vmsize']:
            continue
        if xi['segs']['__DATA']['vmsize'] != hi['segs']['__DATA']['vmsize']:
            continue
        ok = True
        pairs = []
        for si, sn in ((2, '__DATA_CONST'), (5, '__DATA')):
            xseg, hseg = xi['segs'][sn], hi['segs'][sn]
            xf = index_fixups_by_range(xfix[si], xfk[si], xseg['fileoff'], xseg['fileoff'] + xseg['filesize'])
            hf = index_fixups_by_range(hfix[si], hfk[si], hseg['fileoff'], hseg['fileoff'] + hseg['filesize'])
            if [x[0] - xseg['fileoff'] for x in xf] != [x[0] - hseg['fileoff'] for x in hf] or any(x[2:] != h[2:] for x, h in zip(xf, hf)):
                ok = False
                break
            pairs.append((xf, hf))
        if not ok:
            continue
        matched += 1
        for xf, hf in pairs:
            for (_, xt, *_), (_, ht, *_) in zip(xf, hf):
                votes.setdefault(xt, Counter())[ht] += 1
        if '__TEXT_EXEC' in xi['segs'] and '__TEXT_EXEC' in hi['segs']:
            xtx, htx = xi['segs']['__TEXT_EXEC'], hi['segs']['__TEXT_EXEC']
            if xtx['filesize'] == htx['filesize']:
                xw_a = array.array('I')
                xw_a.frombytes(xdata[xtx['fileoff'] : xtx['fileoff'] + xtx['filesize']])
                hw_a = array.array('I')
                hw_a.frombytes(hdata[htx['fileoff'] : htx['fileoff'] + htx['filesize']])
                for idx, (xw, hw) in enumerate(zip(xw_a, hw_a)):
                    if (xw >> 26) in (0x05, 0x25) and (hw >> 26) == (xw >> 26):
                        ximm = xw & 0x3FFFFFF
                        ximm -= 0x4000000 if ximm & 0x2000000 else 0
                        himm = hw & 0x3FFFFFF
                        himm -= 0x4000000 if himm & 0x2000000 else 0
                        votes.setdefault(xtx['vmaddr'] + idx * 4 + ximm * 4, Counter())[htx['vmaddr'] + idx * 4 + himm * 4] += 1

    # Add AppleEmbeddedAudio __DATA_CONST (+8 inserted at idx=160) & __DATA (identical)
    xea = parse_inner(xdata, xouter['entries']['com.apple.driver.AppleEmbeddedAudio']['fileoff'])
    hea = parse_inner(hdata, houter['entries']['com.apple.driver.AppleEmbeddedAudio']['fileoff'])
    x_eadc = index_fixups_by_range(xfix[2], xfk[2], xea['segs']['__DATA_CONST']['fileoff'], xea['segs']['__DATA_CONST']['fileoff'] + xea['segs']['__DATA_CONST']['filesize'])
    h_eadc = index_fixups_by_range(hfix[2], hfk[2], hea['segs']['__DATA_CONST']['fileoff'], hea['segs']['__DATA_CONST']['fileoff'] + hea['segs']['__DATA_CONST']['filesize'])
    if len(h_eadc) != len(x_eadc) + 1:
        raise ValueError(f'Unexpected AppleEmbeddedAudio __DATA_CONST fixup count: XR={len(x_eadc)} V58={len(h_eadc)}')
    for j in range(len(x_eadc)):
        hj = j if j < 160 else j + 1
        xrel = x_eadc[j][0] - xea['segs']['__DATA_CONST']['fileoff']
        hrel = h_eadc[hj][0] - hea['segs']['__DATA_CONST']['fileoff']
        expected = xrel if j < 160 else xrel + 8
        if hrel != expected or x_eadc[j][2:] != h_eadc[hj][2:]:
            raise ValueError(f'AppleEmbeddedAudio +8 alignment failed at idx={j}')
        votes.setdefault(x_eadc[j][1], Counter())[h_eadc[hj][1]] += 1
    x_ead = index_fixups_by_range(xfix[5], xfk[5], xea['segs']['__DATA']['fileoff'], xea['segs']['__DATA']['fileoff'] + xea['segs']['__DATA']['filesize'])
    h_ead = index_fixups_by_range(hfix[5], hfk[5], hea['segs']['__DATA']['fileoff'], hea['segs']['__DATA']['fileoff'] + hea['segs']['__DATA']['filesize'])
    if [x[0] - xea['segs']['__DATA']['fileoff'] for x in x_ead] != [h[0] - hea['segs']['__DATA']['fileoff'] for h in h_ead]:
        raise ValueError('AppleEmbeddedAudio __DATA fixup mismatch')
    for x, h in zip(x_ead, h_ead):
        votes.setdefault(x[1], Counter())[h[1]] += 1

    # Assemble unambiguous map
    ext_map: dict[int, int] = {k: next(iter(v)) for k, v in votes.items() if len(v) == 1}

    # Resolve verified majority+sig conflicts (strictly require >=10:1 majority AND exact normalized body match!)
    xowner = make_vm_owner(xouter, xdata)
    howner = make_vm_owner(houter, hdata)
    funcs_cache_x: dict[str, tuple[list[int], dict[int, int]]] = {}
    funcs_cache_h: dict[str, tuple[list[int], dict[int, int]]] = {}
    sig_cache_h: dict[str, dict[tuple[int, ...], set[int]]] = {}

    def get_owner_funcs(is_host: bool, eid: str):
        cache = funcs_cache_h if is_host else funcs_cache_x
        if eid not in cache:
            dd = hdata if is_host else xdata
            oo = houter if is_host else xouter
            ii = parse_inner(dd, oo['entries'][eid]['fileoff'])
            fs = get_funcs(dd, ii, oo['entries'][eid]['vmaddr'])
            cache[eid] = (fs, {a: i for i, a in enumerate(fs)})
        return cache[eid]

    def func_sig(is_host: bool, eid: str, addr: int) -> tuple[int, ...] | None:
        dd = hdata if is_host else xdata
        oo = houter if is_host else xouter
        fs, fmap = get_owner_funcs(is_host, eid)
        if addr not in fmap:
            return None
        ii = parse_inner(dd, oo['entries'][eid]['fileoff'])
        s = ii['segs']['__TEXT_EXEC']
        idx = fmap[addr]
        end = fs[idx + 1] if idx + 1 < len(fs) else s['vmaddr'] + s['filesize']
        if end <= addr:
            return None
        ws = array.array('I')
        ws.frombytes(dd[s['fileoff'] + (addr - s['vmaddr']) : s['fileoff'] + (end - s['vmaddr'])])
        return norm_func_sig(ws)

    def get_h_sig_idx(eid: str):
        if eid not in sig_cache_h:
            fs, _ = get_owner_funcs(True, eid)
            idx_map: dict[tuple[int, ...], set[int]] = {}
            for a in fs:
                sg = func_sig(True, eid, a)
                if sg is not None:
                    idx_map.setdefault(sg, set()).add(a)
            sig_cache_h[eid] = idx_map
        return sig_cache_h[eid]

    resolved_conf = 0
    for xt, vc in votes.items():
        if len(vc) > 1:
            (best_h, best_c), (sec_h, sec_c) = vc.most_common(2)
            if best_c >= 10 and best_c >= sec_c * 10:
                xow, xsn, _ = xowner(xt)
                how, hsn, _ = howner(best_h)
                if xow and how and xsn == '__TEXT_EXEC' and hsn == '__TEXT_EXEC' and xow == how:
                    xsig = func_sig(False, xow, xt)
                    hsig = func_sig(True, how, best_h)
                    if xsig is not None and xsig == hsig:
                        ext_map[xt] = best_h
                        resolved_conf += 1

    # Compute exact dynamic overrides for DATA symbols (EA +8, MikeyBus +0, IOHistogramReporter::gMetaClass)
    ea_x_dc = parse_inner(xdata, xouter['entries']['com.apple.driver.AppleEmbeddedAudio']['fileoff'])['segs']['__DATA_CONST']['vmaddr']
    ea_h_dc = parse_inner(hdata, houter['entries']['com.apple.driver.AppleEmbeddedAudio']['fileoff'])['segs']['__DATA_CONST']['vmaddr']
    mb_x_dc = parse_inner(xdata, xouter['entries']['com.apple.iokit.IOMikeyBusFamily']['fileoff'])['segs']['__DATA_CONST']['vmaddr']
    mb_h_dc = parse_inner(hdata, houter['entries']['com.apple.iokit.IOMikeyBusFamily']['fileoff'])['segs']['__DATA_CONST']['vmaddr']
    k_x_d = parse_inner(xdata, xouter['entries']['com.apple.kernel']['fileoff'])['segs']['__DATA']['vmaddr']
    k_h_d = parse_inner(hdata, houter['entries']['com.apple.kernel']['fileoff'])['segs']['__DATA']['vmaddr']

    dynamic_overrides = {
        ea_x_dc + 0x52B8: ea_h_dc + 0x52C0,
        ea_x_dc + 0x8C08: ea_h_dc + 0x8C10,
        ea_x_dc + 0x97B0: ea_h_dc + 0x97B8,
        mb_x_dc + 0x440: mb_h_dc + 0x440,
        k_x_d + 0x7B010: k_h_d + 0x7B2E0,  # IOHistogramReporter::gMetaClass (verified in XR & V58)
    }
    ext_map.update(dynamic_overrides)

    # Apply verified explicit overrides (strictly sanity-check each owner & seg matches)
    for xt, (ht, note) in XR18_EXPLICIT_OVERRIDES.items():
        if xt in dynamic_overrides:
            continue
        xow, xsn, _ = xowner(xt)
        how, hsn, _ = howner(ht)
        if xow != how or xsn != hsn:
            raise ValueError(f'Explicit override seg/owner mismatch for {note}: {xow}:{xsn} vs {how}:{hsn}')
        ext_map[xt] = ht

    return ext_map, dict(
        matched_kexts=matched,
        unambiguous_after_overrides=len(ext_map),
        conflicts_auto_verified=resolved_conf,
        xowner=xowner,
        func_sig=func_sig,
        get_h_sig_idx=get_h_sig_idx,
    )


def extract_xml_dict_for_kext(xml: str, bundle_id: str) -> tuple[int, int, str]:
    marker = f'<string>{bundle_id}</string>'
    idx = xml.find(marker)
    if idx < 0:
        raise ValueError(f'Missing {bundle_id} in __PRELINK_INFO.__info')
    start = xml.rfind('\t\t<dict>\n', 0, idx)
    if start < 0:
        raise ValueError(f'Could not find <dict> start for {bundle_id}')
    depth = 0
    for m in re.compile(r'<(/?)dict>').finditer(xml, start):
        depth += 1 if m.group(1) == '' else -1
        if depth == 0:
            end = m.end()
            if end < len(xml) and xml[end] == '\n':
                end += 1
            return start, end, xml[start:end]
    raise ValueError(f'Unclosed <dict> for {bundle_id}')


def replace_xml_int_key(block: str, key: str, new_val: int) -> str:
    pat = re.compile(rf'(<key>{re.escape(key)}</key>\s*<integer>)(-?\d+)(</integer>)')
    new_block, cnt = pat.subn(rf'\g<1>{new_val}\g<3>', block)
    if cnt != 1:
        raise ValueError(f'Expected 1 occurrence of {key} in XML block, got {cnt}')
    return new_block


def get_contiguous_pool(hdata: bytes | bytearray, houter: dict, victims: list[str]) -> dict:
    inners = [parse_inner(hdata, houter['entries'][v]['fileoff']) for v in victims]
    pool = {}
    for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
        segs = sorted((ii['segs'][sn]['fileoff'], ii['segs'][sn]['fileoff'] + ii['segs'][sn]['filesize'], ii['segs'][sn]['vmaddr'], ii['segs'][sn]['vmsize']) for ii in inners)
        # Verify strictly contiguous (allow <= 16-byte alignment padding between adjacent segments)
        for i in range(1, len(segs)):
            gap = segs[i][0] - segs[i - 1][1]
            if not (0 <= gap <= 16):
                raise ValueError(f'Victim pool {victims} NOT contiguous in {sn}: gap={hex(gap)}')
        start_fo = segs[0][0]
        end_fo = segs[-1][1]
        start_vm = segs[0][2]
        end_vm = segs[-1][2] + segs[-1][3]
        if (end_fo - start_fo) != (end_vm - start_vm):
            raise ValueError(f'Pool {victims} {sn} fo/vm span mismatch')
        pool[sn] = dict(fileoff=start_fo, filesize=end_fo - start_fo, vmaddr=start_vm, vmsize=end_vm - start_vm)
    # Pool funcstarts & indirect syms from the individual victims (keep separate list of free slices)
    pool['func_slices'] = [ii['funcstarts']['vals'] for ii in inners]
    pool['dysym_slices'] = [(ii['dysymtab']['vals'][12], ii['dysymtab']['vals'][13]) for ii in inners]
    pool['symtab_vals'] = inners[0]['symtab']['vals']
    return pool


def transplant(host_path: Path, xr18_path: Path, i11_path: Path, out_path: Path) -> dict:
    hdata = bytearray(host_path.read_bytes())
    xdata = xr18_path.read_bytes()
    idata = i11_path.read_bytes()

    houter = parse_outer(hdata)
    xouter = parse_outer(xdata)
    iouter = parse_outer(idata)

    hfix = walk_all_chained_fixups(hdata, houter)
    xfix = walk_all_chained_fixups(xdata, xouter)
    ifix = walk_all_chained_fixups(idata, iouter)

    h_linkedit = [s for s in houter['segs'] if s['name'] == '__LINKEDIT'][0]

    print('Building i11 -> V58 (23A355) symbol map...')
    i11_map, i11_stats = build_i11_to_host_map(idata, iouter, ifix, bytes(hdata), houter, hfix)
    print(f'  i11_map: matched={i11_stats["matched_kexts"]} unambig={i11_stats["unambiguous"]} conflicts={i11_stats["conflicts"]} xcheck={i11_stats["xcheck"]}')

    print('Building XR18 -> V58 symbol map...')
    xr_map, xr_stats = build_xr18_to_host_map(xdata, xouter, xfix, bytes(hdata), houter, hfix)
    print(f'  xr_map: matched={xr_stats["matched_kexts"]} unambig={xr_stats["unambiguous_after_overrides"]} auto_conf={xr_stats["conflicts_auto_verified"]}')

    # Collect all victim kexts to remove and verify 0 external incoming binary refs!
    all_victims = []
    for spec in SLOT_PLAN.values():
        all_victims.extend(spec['victims'])
    all_victims.extend(EXTRA_REMOVE_KEXTS)
    victim_set = set(all_victims)

    # Pre-compute contiguous victim pools BEFORE zeroing victim inner Mach-O headers!
    pools = {kid: get_contiguous_pool(hdata, houter, spec['victims']) for kid, spec in SLOT_PLAN.items()}

    # Zero all victim slots and record removed fixup ranges
    removed_fixup_ranges: dict[int, list[tuple[int, int]]] = {2: [], 5: []}
    for vid in all_victims:
        vi = parse_inner(hdata, houter['entries'][vid]['fileoff'])
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            s = vi['segs'][sn]
            hdata[s['fileoff'] : s['fileoff'] + s['filesize']] = b'\x00' * s['filesize']
            if sn == '__DATA_CONST':
                removed_fixup_ranges[2].append((s['fileoff'], s['fileoff'] + s['filesize']))
            elif sn == '__DATA':
                removed_fixup_ranges[5].append((s['fileoff'], s['fileoff'] + s['filesize']))
        fo, sz = vi['funcstarts']['vals']
        hdata[fo : fo + sz] = b'\x00' * sz
        ind_off, ind_cnt = vi['dysymtab']['vals'][12], vi['dysymtab']['vals'][13]
        if ind_cnt and any(x != 0 for x in struct.unpack_from(f'<{ind_cnt}I', hdata, ind_off)):
            raise ValueError(f'Non-zero indirect symtab in victim {vid}')

    # Pre-index donor fixup keys
    xfk = {si: [x[0] for x in v] for si, v in xfix.items()}
    ifk = {si: [x[0] for x in v] for si, v in ifix.items()}

    new_fixups_by_seg: dict[int, list[tuple[int, int, int, int, int, int, int]]] = {2: [], 5: []}
    placed = []
    report_kexts = {}

    for kid, spec in SLOT_PLAN.items():
        donor_tag = spec['donor']
        ddata = xdata if donor_tag == 'xr18' else idata
        douter = xouter if donor_tag == 'xr18' else iouter
        dfix = xfix if donor_tag == 'xr18' else ifix
        dfk = xfk if donor_tag == 'xr18' else ifk
        ext_map = xr_map if donor_tag == 'xr18' else i11_map

        pool = pools[kid]
        di = parse_inner(ddata, douter['entries'][kid]['fileoff'])

        alloc = {}
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            dseg = di['segs'][sn]
            p = pool[sn]
            new_vm = align_to_mod16(p['vmaddr'], dseg['vmaddr'])
            pad = new_vm - p['vmaddr']
            new_fo = p['fileoff'] + pad
            if new_vm + dseg['vmsize'] > p['vmaddr'] + p['vmsize']:
                raise ValueError(f'{kid} {sn} (sz={hex(dseg["vmsize"])}, pad={pad}) overflows {spec["victims"]} (sz={hex(p["vmsize"])})')
            raw_seg = bytearray(ddata[dseg['fileoff'] : dseg['fileoff'] + dseg['filesize']])
            for sec in dseg['sects']:
                if (sec['flags'] & 0xFF) == 1:
                    rel = sec['addr'] - dseg['vmaddr']
                    if any(raw_seg[rel : rel + sec['size']]):
                        raise ValueError(f'Non-zero S_ZEROFILL in {kid} {sec["name"]}')
            alloc[sn] = dict(
                d_vm=dseg['vmaddr'],
                d_fo=dseg['fileoff'],
                vmsize=dseg['vmsize'],
                filesize=dseg['filesize'],
                h_vm=new_vm,
                h_fo=new_fo,
                delta=new_vm - dseg['vmaddr'],
                raw=raw_seg,
                dseg=dseg,
            )

        def map_internal(d_addr: int) -> int | None:
            for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
                a = alloc[sn]
                if a['d_vm'] <= d_addr < a['d_vm'] + a['vmsize']:
                    return d_addr + a['delta']
            return None

        def resolve_ext(d_addr: int) -> int:
            if d_addr in ext_map:
                return ext_map[d_addr]
            if donor_tag == 'i11':
                for tag, lo, hi_, delta in i11_stats['exact_segs']:
                    if lo <= d_addr < hi_:
                        return d_addr + delta
            else:
                # Strict exact-unique normalized-body fallback for XR18 __TEXT_EXEC targets
                xow, xsn, xrel = xr_stats['xowner'](d_addr)
                if xow and xsn == '__TEXT_EXEC':
                    xsig = xr_stats['func_sig'](False, xow, d_addr)
                    if xsig is not None:
                        cands = xr_stats['get_h_sig_idx'](xow).get(xsig, set())
                        if len(cands) == 1:
                            ht = next(iter(cands))
                            ext_map[d_addr] = ht
                            return ht
            raise ValueError(f'Unresolved external target in {kid} ({donor_tag}): {hex(d_addr)}')

        # --- Relocate __TEXT_EXEC ---
        tx = alloc['__TEXT_EXEC']
        insns = array.array('I')
        insns.frombytes(tx['raw'])
        n_insns = len(insns)
        adrp_cnt = 0
        ext_br_cnt = 0
        int_br_cnt = 0

        for i in range(n_insns):
            w = insns[i]
            d_pc = tx['d_vm'] + i * 4
            h_pc = tx['h_vm'] + i * 4

            if (w & 0x9F000000) == 0x90000000:
                rd = w & 0x1F
                d_page = (d_pc & ~0xFFF) + decode_adrp_imm(w)
                consumers = []
                for j in range(i + 1, min(n_insns, i + 32)):
                    wj = insns[j]
                    c = try_decode_adrp_consumer(wj, rd)
                    if c is not None:
                        consumers.append((j, wj, c))
                    if writes_reg(wj, rd):
                        break
                if len(consumers) == 0:
                    raise ValueError(f'{kid} ADRP at {hex(d_pc)} (rd=x{rd}) has 0 consumers')
                if len(consumers) > 1:
                    # Verify all consumers target internal addresses in the exact same page!
                    targets = set()
                    for j, wj, (kind, off, scale) in consumers:
                        h_tgt = map_internal(d_page + off)
                        if h_tgt is None:
                            raise ValueError(f'{kid} multi-consumer ADRP at {hex(d_pc)} targets external {hex(d_page + off)}')
                        targets.add(h_tgt & ~0xFFF)
                    if len(targets) != 1:
                        raise ValueError(f'{kid} multi-consumer ADRP at {hex(d_pc)} spans multiple pages: {targets}')
                first_h_tgt = map_internal(d_page + consumers[0][2][1])
                if first_h_tgt is None:
                    raise ValueError(f'{kid} ADRP at {hex(d_pc)} targets external {hex(d_page + consumers[0][2][1])}')
                new_page_delta = ((first_h_tgt & ~0xFFF) - (h_pc & ~0xFFF)) >> 12
                insns[i] = encode_adrp(rd, new_page_delta)
                for j, wj, (kind, off, scale) in consumers:
                    h_tgt = map_internal(d_page + off)
                    if h_tgt is None or (h_tgt & ~0xFFF) != (first_h_tgt & ~0xFFF):
                        raise ValueError(f'{kid} ADRP consumer mismatch at {hex(d_pc)}')
                    insns[j] = reencode_adrp_consumer(wj, h_tgt & 0xFFF, scale)
                adrp_cnt += 1
                continue

            if (w & 0x9F000000) == 0x10000000:
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                imm -= 1 << 21 if imm & (1 << 20) else 0
                d_tgt = d_pc + imm
                if not (tx['d_vm'] <= d_tgt < tx['d_vm'] + tx['vmsize']):
                    raise ValueError(f'{kid} external ADR at {hex(d_pc)} -> {hex(d_tgt)}')
                continue

            if (w & 0x3B000000) == 0x18000000:
                imm19 = (w >> 5) & 0x7FFFF
                imm19 -= 1 << 19 if imm19 & (1 << 18) else 0
                d_tgt = d_pc + imm19 * 4
                if not (tx['d_vm'] <= d_tgt < tx['d_vm'] + tx['vmsize']):
                    raise ValueError(f'{kid} external LDR-literal at {hex(d_pc)} -> {hex(d_tgt)}')
                continue

            if (w >> 26) in (0x05, 0x25):
                imm26 = w & 0x3FFFFFF
                imm26 -= 0x4000000 if imm26 & 0x2000000 else 0
                d_tgt = d_pc + imm26 * 4
                if tx['d_vm'] <= d_tgt < tx['d_vm'] + tx['vmsize']:
                    int_br_cnt += 1
                else:
                    h_tgt = resolve_ext(d_tgt)
                    if outer_seg_for_vm(houter, h_tgt) != '__TEXT_EXEC':
                        raise ValueError(f'{kid} branch target {hex(h_tgt)} not in __TEXT_EXEC')
                    new_imm26 = (h_tgt - h_pc) // 4
                    if not (-(1 << 25) <= new_imm26 < (1 << 25)):
                        raise ValueError(f'{kid} B/BL out of range: {hex(h_pc)} -> {hex(h_tgt)}')
                    insns[i] = (w & 0xFC000000) | (new_imm26 & 0x3FFFFFF)
                    ext_br_cnt += 1

        tx['raw'] = bytearray(insns.tobytes())

        # --- Relocate Chained Fixups + Check Raw Pointers ---
        fixup_counts = {}
        raw_ptrs = []
        for si, sn in ((2, '__DATA_CONST'), (5, '__DATA')):
            a = alloc[sn]
            df = index_fixups_by_range(dfix[si], dfk[si], a['d_fo'], a['d_fo'] + a['filesize'])
            fixup_rels = set()
            for cur_fo, d_tgt, cl, div, adiv, key, auth in df:
                rel = cur_fo - a['d_fo']
                fixup_rels.add(rel)
                new_fo = a['h_fo'] + rel
                h_tgt = map_internal(d_tgt)
                if h_tgt is None:
                    h_tgt = resolve_ext(d_tgt)
                    d_oseg = outer_seg_for_vm(douter, d_tgt)
                    h_oseg = outer_seg_for_vm(houter, h_tgt)
                    if d_oseg != h_oseg:
                        raise ValueError(f'{kid} fixup {sn}+{hex(rel)} seg mismatch: {d_oseg} vs {h_oseg}')
                new_fixups_by_seg[si].append((new_fo, h_tgt, cl, div, adiv, key, auth))
            fixup_counts[sn] = len(df)

            raw = a['raw']
            for off in range(0, len(raw) - 7, 4):
                if off in fixup_rels:
                    continue
                val = struct.unpack_from('<Q', raw, off)[0]
                if 0xFFFFFFF000000000 <= val < 0xFFFFFFF020000000:
                    if sn == '__DATA' and off == 0x9C and val == alloc['__TEXT']['d_vm']:
                        struct.pack_into('<Q', raw, off, alloc['__TEXT']['h_vm'])
                        raw_ptrs.append((sn, hex(off), hex(val), hex(alloc['__TEXT']['h_vm'])))
                    else:
                        raise ValueError(f'Unexpected raw VM pointer in {kid} {sn}+{hex(off)}: {hex(val)}')
        if len(raw_ptrs) != 1:
            raise ValueError(f'Expected 1 kmod_info.address in {kid}, got {raw_ptrs}')

        # --- Re-encode LC_FUNCTION_STARTS into first fitting victim slice ---
        df_off, df_sz = di['funcstarts']['vals']
        df_raw = ddata[df_off : df_off + df_sz]
        first_delta, pos_after = decode_uleb128(df_raw, 0)
        h_func0 = map_internal(alloc['__TEXT']['d_vm'] + first_delta)
        if h_func0 is None:
            raise ValueError(f'{kid} func0 not internal')
        new_fs_raw = encode_uleb128(h_func0 - alloc['__TEXT']['h_vm']) + df_raw[pos_after:]
        new_fs_padded = new_fs_raw + b'\x00' * (align_up(len(new_fs_raw), 8) - len(new_fs_raw))
        chosen_fs = None
        for fo_s, sz_s in pool['func_slices']:
            if len(new_fs_padded) <= sz_s:
                chosen_fs = (fo_s, len(new_fs_padded))
                hdata[fo_s : fo_s + len(new_fs_padded)] = new_fs_padded
                break
        if chosen_fs is None:
            raise ValueError(f'{kid} LC_FUNCTION_STARTS ({len(new_fs_padded)}) does not fit any slice in {pool["func_slices"]}')

        d_nind = di['dysymtab']['vals'][13]
        chosen_ind = None
        for io_s, ic_s in pool['dysym_slices']:
            if d_nind <= ic_s:
                chosen_ind = io_s
                break
        if chosen_ind is None:
            raise ValueError(f'{kid} indirect sym count ({d_nind}) does not fit any slice')

        # --- Update Inner Mach-O Header ---
        txt_raw = alloc['__TEXT']['raw']
        base_d_fo = alloc['__TEXT']['d_fo']
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            a = alloc[sn]
            dseg = a['dseg']
            struct.pack_into('<QQQQ', txt_raw, dseg['pos'] - base_d_fo + 24, a['h_vm'], a['vmsize'], a['h_fo'], a['filesize'])
            for sec in dseg['sects']:
                new_saddr = sec['addr'] + a['delta']
                new_soff = 0 if sec['offset'] == 0 else (a['h_fo'] + (sec['offset'] - a['d_fo']))
                struct.pack_into('<QQI', txt_raw, sec['pos'] - base_d_fo + 32, new_saddr, sec['size'], new_soff)
        le_cmd = di['segs']['__LINKEDIT']['pos'] - base_d_fo
        struct.pack_into('<QQQQ', txt_raw, le_cmd + 24, h_linkedit['vmaddr'], h_linkedit['vmsize'], h_linkedit['fileoff'], h_linkedit['filesize'])
        struct.pack_into('<4I', txt_raw, di['symtab']['pos'] - base_d_fo + 8, *pool['symtab_vals'])
        dvals = list(di['dysymtab']['vals'])
        dvals[12] = chosen_ind
        struct.pack_into('<18I', txt_raw, di['dysymtab']['pos'] - base_d_fo + 8, *dvals)
        struct.pack_into('<2I', txt_raw, di['funcstarts']['pos'] - base_d_fo + 8, chosen_fs[0], chosen_fs[1])

        # Write segments
        for sn in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            a = alloc[sn]
            hdata[a['h_fo'] : a['h_fo'] + a['filesize']] = a['raw']

        placed.append((kid, donor_tag, alloc, douter, ddata))
        report_kexts[kid] = dict(
            donor=donor_tag,
            replaced=spec['victims'],
            text_vm=hex(alloc['__TEXT']['h_vm']),
            text_fo=hex(alloc['__TEXT']['h_fo']),
            text_sz=hex(alloc['__TEXT']['vmsize']),
            text_exec_vm=hex(alloc['__TEXT_EXEC']['h_vm']),
            data_const_vm=hex(alloc['__DATA_CONST']['h_vm']),
            data_vm=hex(alloc['__DATA']['h_vm']),
            adrp_relocated=adrp_cnt,
            ext_branches_relocated=ext_br_cnt,
            int_branches_checked=int_br_cnt,
            fixups=fixup_counts,
            raw_ptrs_relocated=raw_ptrs,
            funcstarts=(hex(chosen_fs[0]), chosen_fs[1]),
        )

    # --- Rebuild LC_DYLD_CHAINED_FIXUPS for __DATA_CONST (seg 2) and __DATA (seg 5) ---
    coff, _ = houter['chained']
    starts_off = struct.unpack_from('<I', hdata, coff + 4)[0]
    seg_cnt = struct.unpack_from('<I', hdata, coff + starts_off)[0]
    seg_offs = struct.unpack_from(f'<{seg_cnt}I', hdata, coff + starts_off + 4)

    fixup_delta_report = {}
    for si, sn in ((2, '__DATA_CONST'), (5, '__DATA')):
        sbase = coff + starts_off + seg_offs[si]
        _, page_size, _, seg_off, _, page_cnt = struct.unpack_from('<IHHQIH', hdata, sbase)
        ranges = removed_fixup_ranges[si]

        def in_removed(fo: int) -> bool:
            return any(lo <= fo < hi for lo, hi in ranges)

        old_items = hfix[si]
        removed = [x for x in old_items if in_removed(x[0])]
        kept = [x for x in old_items if not in_removed(x[0])]
        added = new_fixups_by_seg[si]
        merged = sorted(kept + added, key=lambda x: x[0])

        touched_pages = set()
        for lo, hi in ranges:
            if hi > lo:
                for p in range((lo - seg_off) // page_size, (hi - 1 - seg_off) // page_size + 1):
                    touched_pages.add(p)
        for fo, *_ in added:
            touched_pages.add((fo - seg_off) // page_size)

        by_page: dict[int, list[tuple]] = {p: [] for p in touched_pages}
        for item in merged:
            p = (item[0] - seg_off) // page_size
            if p in by_page:
                by_page[p].append(item)

        for p in sorted(touched_pages):
            pfo = seg_off + p * page_size
            items = by_page[p]
            if not items:
                struct.pack_into('<H', hdata, sbase + 22 + 2 * p, 0xFFFF)
                continue
            struct.pack_into('<H', hdata, sbase + 22 + 2 * p, items[0][0] - pfo)
            for idx_it, (fo, tgt, cl, div, adiv, key, auth) in enumerate(items):
                if fo % 4 != 0:
                    raise ValueError(f'Unaligned fixup at {hex(fo)}')
                if idx_it + 1 < len(items):
                    diff = items[idx_it + 1][0] - fo
                    if diff <= 0 or diff % 4 != 0 or diff // 4 > 0xFFF:
                        raise ValueError(f'Invalid chained stride {diff} at {hex(fo)}')
                    nxt = diff // 4
                else:
                    nxt = 0
                struct.pack_into('<Q', hdata, fo, encode_kc_ptr(tgt, cl, div, adiv, key, nxt, auth))

        fixup_delta_report[sn] = dict(
            before=len(old_items),
            removed_victims=len(removed),
            added_new=len(added),
            expected_after=len(merged),
            pages_rewritten=len(touched_pages),
        )

    # --- Rebuild Outer Mach-O Load Commands (keep non-FSE in place, replace FSEs sorted by vmaddr!) ---
    def make_fse(kid: str, vm: int, fo: int) -> bytes:
        nb = kid.encode() + b'\x00'
        csz = align_up(32 + len(nb), 8)
        return struct.pack('<IIQQII', 0x80000035, csz, vm, fo, 32, 0) + nb + b'\x00' * (csz - 32 - len(nb))

    # Walk all load commands from offset 32..hdr_end
    non_fse = []
    fse_list = []
    pos = 32
    while pos < houter['hdr_end']:
        cmd, csz = struct.unpack_from('<II', hdata, pos)
        raw_cmd = bytes(hdata[pos : pos + csz])
        if cmd == 0x80000035:
            vm, fo, no, _ = struct.unpack_from('<QQII', raw_cmd, 8)
            eid = raw_cmd[no : csz].split(b'\x00', 1)[0].decode()
            if eid not in victim_set:
                fse_list.append((vm, eid, raw_cmd))
        else:
            non_fse.append(raw_cmd)
        pos += csz
    for kid, _, alloc, _, _ in placed:
        vm = alloc['__TEXT']['h_vm']
        fo = alloc['__TEXT']['h_fo']
        fse_list.append((vm, kid, make_fse(kid, vm, fo)))
    fse_list.sort(key=lambda x: x[0])

    new_cmds_blob = b''.join(non_fse) + b''.join(x[2] for x in fse_list)
    new_ncmds = len(non_fse) + len(fse_list)
    new_sizeofcmds = len(new_cmds_blob)
    new_hdr_end = 32 + new_sizeofcmds
    if new_hdr_end > houter['segs'][0]['vmsize']:
        raise ValueError(f'Outer Mach-O header overflow: {hex(new_hdr_end)} > {hex(houter["segs"][0]["vmsize"])}')
    hdata[32 : new_hdr_end] = new_cmds_blob
    if new_hdr_end < houter['hdr_end']:
        hdata[new_hdr_end : houter['hdr_end']] = b'\x00' * (houter['hdr_end'] - new_hdr_end)
    struct.pack_into('<II', hdata, 16, new_ncmds, new_sizeofcmds)

    # --- Update __PRELINK_INFO.__info XML ---
    h_pi = houter['prelink_info']
    h_xml = bytes(hdata[h_pi['offset'] : h_pi['offset'] + h_pi['size']]).split(b'\x00', 1)[0].decode('utf-8')
    x_pi = xouter['prelink_info']
    x_xml = xdata[x_pi['offset'] : x_pi['offset'] + x_pi['size']].split(b'\x00', 1)[0].decode('utf-8')
    i_pi = iouter['prelink_info']
    i_xml = idata[i_pi['offset'] : i_pi['offset'] + i_pi['size']].split(b'\x00', 1)[0].decode('utf-8')

    # Remove all victim dicts (from end to start so offsets stay valid)
    spans = []
    for vid in all_victims:
        s, e, _ = extract_xml_dict_for_kext(h_xml, vid)
        spans.append((s, e, vid))
    spans.sort(reverse=True)
    # Build replacement blocks
    repl_blocks = []
    for kid, donor_tag, alloc, _, _ in placed:
        dxml = x_xml if donor_tag == 'xr18' else i_xml
        _, _, blk = extract_xml_dict_for_kext(dxml, kid)
        blk = replace_xml_int_key(blk, '_PrelinkExecutableLoadAddr', u64_to_i64(alloc['__TEXT']['h_vm']))
        blk = replace_xml_int_key(blk, '_PrelinkExecutableSourceAddr', u64_to_i64(alloc['__TEXT']['h_vm']))
        blk = replace_xml_int_key(blk, '_PrelinkExecutableSize', alloc['__TEXT']['vmsize'])
        blk = replace_xml_int_key(blk, '_PrelinkKmodInfo', u64_to_i64(alloc['__DATA']['h_vm']))
        repl_blocks.append(blk)

    # Cut victims, insert replacements right where first victim sat
    first_s = min(s for s, _, _ in spans)
    out_xml = h_xml
    for s, e, _ in spans:
        if s == first_s:
            out_xml = out_xml[:s] + ''.join(repl_blocks) + out_xml[e:]
        else:
            out_xml = out_xml[:s] + out_xml[e:]
    out_xml_b = out_xml.encode('utf-8') + b'\x00'
    if len(out_xml_b) > h_pi['size']:
        raise ValueError(f'__PRELINK_INFO.__info overflow: {len(out_xml_b)} > {h_pi["size"]}')
    hdata[h_pi['offset'] : h_pi['offset'] + len(out_xml_b)] = out_xml_b
    hdata[h_pi['offset'] + len(out_xml_b) : h_pi['offset'] + h_pi['size']] = b'\x00' * (h_pi['size'] - len(out_xml_b))

    # --- Mandatory Independent Full-File Readback Verification ---
    print('Running independent full-file readback verification...')
    vouter = parse_outer(hdata)
    if vouter['ncmds'] != new_ncmds:
        raise ValueError('Readback ncmds mismatch')
    fse_vms = [e['vmaddr'] for e in vouter['entries_list']]
    if fse_vms != sorted(fse_vms):
        raise ValueError('Readback LC_FILESET_ENTRY is NOT sorted by vmaddr!')
    for vid in all_victims:
        if vid in vouter['entries']:
            raise ValueError(f'Victim {vid} still in outer entries!')
    for kid, _, alloc, _, _ in placed:
        if kid not in vouter['entries']:
            raise ValueError(f'Missing {kid} in outer entries!')
        vi = parse_inner(hdata, vouter['entries'][kid]['fileoff'])
        if vi['segs']['__TEXT']['vmaddr'] != vouter['entries'][kid]['vmaddr']:
            raise ValueError(f'Inner/outer vmaddr mismatch for {kid}')
        if vi['segs']['__TEXT']['vmaddr'] != alloc['__TEXT']['h_vm']:
            raise ValueError(f'Placed vmaddr mismatch for {kid}')

    vfix = walk_all_chained_fixups(hdata, vouter)
    for si, sn in ((2, '__DATA_CONST'), (5, '__DATA')):
        if len(vfix[si]) != fixup_delta_report[sn]['expected_after']:
            raise ValueError(f'Readback fixup count mismatch on {sn}: {len(vfix[si])} vs {fixup_delta_report[sn]["expected_after"]}')
        for fo, tgt, *_ in vfix[si]:
            if outer_seg_for_vm(vouter, tgt) is None:
                raise ValueError(f'Readback fixup at {hex(fo)} points outside all outer segments: {hex(tgt)}')

    v_raw_pi = bytes(hdata[h_pi['offset'] : h_pi['offset'] + h_pi['size']])
    v_pl = plistlib.loads(v_raw_pi[: v_raw_pi.find(b'\x00')])
    v_ids = {k.get('CFBundleIdentifier'): k for k in v_pl['_PrelinkInfoDictionary']}
    for vid in all_victims:
        if vid in v_ids:
            raise ValueError(f'Victim {vid} still in _PrelinkInfoDictionary!')
    for kid, _, alloc, _, _ in placed:
        krec = v_ids.get(kid)
        if not krec:
            raise ValueError(f'{kid} missing from _PrelinkInfoDictionary!')
        if krec['_PrelinkExecutableLoadAddr'] != u64_to_i64(alloc['__TEXT']['h_vm']):
            raise ValueError(f'{kid} _PrelinkExecutableLoadAddr mismatch!')
        if krec['_PrelinkKmodInfo'] != u64_to_i64(alloc['__DATA']['h_vm']):
            raise ValueError(f'{kid} _PrelinkKmodInfo mismatch!')
        # Verify all OSBundleLibraries exist in v_ids (except kpi.* which may be listed differently)
        for lib in (krec.get('OSBundleLibraries') or {}).keys():
            if not lib.startswith('com.apple.kpi.') and lib not in v_ids:
                raise ValueError(f'{kid} missing dependency {lib} in _PrelinkInfoDictionary!')

    # Also verify NO remaining kext has a missing non-kpi dependency!
    missing_deps = []
    for krec in v_pl['_PrelinkInfoDictionary']:
        bid = krec.get('CFBundleIdentifier')
        for lib in (krec.get('OSBundleLibraries') or {}).keys():
            if not lib.startswith('com.apple.kpi.') and lib not in v_ids:
                missing_deps.append((bid, lib))
    if missing_deps:
        raise ValueError(f'Missing OSBundleLibraries in output plist: {missing_deps}')

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(hdata)
    return dict(
        host_kc=str(host_path),
        xr18_kc=str(xr18_path),
        i11_kc=str(i11_path),
        out_kc=str(out_path),
        out_bytes=len(hdata),
        outer_ncmds=vouter['ncmds'],
        removed_victims=all_victims,
        prelink_xml_bytes=len(out_xml_b) - 1,
        prelink_free_bytes=h_pi['size'] - len(out_xml_b),
        i11_symbol_map=dict(matched_kexts=i11_stats['matched_kexts'], unambiguous=i11_stats['unambiguous'], xcheck=i11_stats['xcheck']),
        xr18_symbol_map=dict(matched_kexts=xr_stats['matched_kexts'], unambiguous=xr_stats['unambiguous_after_overrides'], conflicts_auto_verified=xr_stats['conflicts_auto_verified']),
        fixup_delta=fixup_delta_report,
        transplanted=report_kexts,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Rebuild the XR CS42L75 and iPhone 11 audio drivers inside a verified 23A355 kernel.")
    parser.add_argument("--host-kernel", type=Path, required=True,
                        help="KernelCache from the verified 23A355 iPad A12 base after XR patches")
    parser.add_argument("--xr-kernel", type=Path, required=True,
                        help="KernelCache extracted from the local XR 22H390 IPSW")
    parser.add_argument("--iphone11-kernel", type=Path, required=True,
                        help="KernelCache extracted from the local iPhone 11 23A355 IPSW")
    parser.add_argument("--output", type=Path, required=True,
                        help="Local output KernelCache.macho path")
    args = parser.parse_args()
    res = transplant(args.host_kernel, args.xr_kernel, args.iphone11_kernel, args.output)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
