#!/usr/bin/env python3
"""Transplant AppleChestnutDisplayPMU and ApplePinotLCD from donor iPhone12,1 iOS 26.0.1 (23A355)
KernelCache into host XR26 (iPad11 23A355) KernelCache, replacing unused eDP kext AppleDPDisplay.

Strict fail-closed engineering:
- Builds 1-to-1 conflict-free external symbol map from shared identical-layout kexts + exact
  0-delta AppleARMPlatform segment mapping; fails if ANY external target is unresolved or ambiguous.
- Preserves exact (vmaddr % 16) alignment for every transplanted segment.
- Relocates every ADRP+ADD/LDR/STR pair (asserting 100% coverage & scaled alignment), every
  external B/BL branch, raw kmod_info.address pointer, inner Mach-O headers, LC_FUNCTION_STARTS,
  outer LC_DYLD_CHAINED_FIXUPS (4-byte stride, ptr_fmt=8), outer sorted LC_FILESET_ENTRY table,
  and __PRELINK_INFO.__info XML.
- Performs full-file independent readback validation across all 530 chained-fixup pages and
  re-parses _PrelinkInfoDictionary with plistlib.
"""
from __future__ import annotations

import array
import json
import plistlib
import re
import struct
from pathlib import Path

BASE_VM = 0xFFFFFFF007004000
TARGET_KEXTS = (
    'com.apple.driver.AppleChestnutDisplayPMU',
    'com.apple.driver.ApplePinotLCD',
)
VICTIM_KEXT = 'com.apple.driver.AppleDPDisplay'


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def align_to_mod16(cur: int, ref: int) -> int:
    rem = (ref - cur) & 0xF
    return cur + rem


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


def decode_uleb128(data: bytes, pos: int) -> tuple[int, int]:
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
    target = val & ((1 << 30) - 1)
    cache_lvl = (val >> 30) & 0x3
    diversity = (val >> 32) & 0xFFFF
    addr_div = (val >> 48) & 0x1
    key = (val >> 49) & 0x3
    nxt = (val >> 51) & 0xFFF
    is_auth = (val >> 63) & 0x1
    return base_vm + target, cache_lvl, diversity, addr_div, key, nxt, is_auth


def encode_kc_ptr(
    target_vm: int,
    cache_lvl: int,
    diversity: int,
    addr_div: int,
    key: int,
    nxt: int,
    is_auth: int,
    base_vm: int = BASE_VM,
) -> int:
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
    magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, res = struct.unpack_from('<8I', data, 0)
    if magic != 0xFEEDFACF or ftype != 12:
        raise ValueError(f'Not an arm64e MH_FILESET kernelcache: magic={hex(magic)} ftype={ftype}')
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
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                '<QQQQIIII', data, pos + 24
            )
            sects = []
            spos = pos + 72
            for _ in range(nsects):
                sname = data[spos : spos + 16].split(b'\x00', 1)[0].decode()
                segname = data[spos + 16 : spos + 32].split(b'\x00', 1)[0].decode()
                saddr, ssize, soff, align, reloff, nreloc, sfl = struct.unpack_from('<QQIIIII', data, spos + 32)
                sects.append(dict(name=sname, seg=segname, addr=saddr, size=ssize, offset=soff, align=align, flags=sfl))
                if name == '__PRELINK_INFO' and sname == '__info':
                    prelink_info = dict(addr=saddr, size=ssize, offset=soff)
                spos += 80
            segs.append(
                dict(name=name, vmaddr=vmaddr, vmsize=vmsize, fileoff=fileoff, filesize=filesize, sects=sects, pos=pos)
            )
        elif cmd == 0x80000035:
            vmaddr, fileoff, stroff, rsv = struct.unpack_from('<QQII', data, pos + 8)
            eid = data[pos + stroff : pos + cmdsize].split(b'\x00', 1)[0].decode()
            rec = dict(id=eid, vmaddr=vmaddr, fileoff=fileoff, pos=pos, cmdsize=cmdsize, idx=idx)
            entries[eid] = rec
            entries_list.append(rec)
        elif cmd == 0x80000034:
            chained = struct.unpack_from('<II', data, pos + 8)
        pos += cmdsize
    if chained is None or prelink_info is None:
        raise ValueError('Missing LC_DYLD_CHAINED_FIXUPS or __PRELINK_INFO.__info')
    return dict(
        ncmds=ncmds,
        sizeofcmds=sizeofcmds,
        hdr_end=pos,
        segs=segs,
        entries=entries,
        entries_list=entries_list,
        chained=chained,
        prelink_info=prelink_info,
    )


def parse_inner(data: bytes | bytearray, foff: int) -> dict:
    magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, res = struct.unpack_from('<8I', data, foff)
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
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                '<QQQQIIII', data, pos + 24
            )
            sects = []
            spos = pos + 72
            for _ in range(nsects):
                sname = data[spos : spos + 16].split(b'\x00', 1)[0].decode()
                segname = data[spos + 16 : spos + 32].split(b'\x00', 1)[0].decode()
                saddr, ssize, soff, align, reloff, nreloc, sfl = struct.unpack_from('<QQIIIII', data, spos + 32)
                sects.append(
                    dict(
                        name=sname,
                        seg=segname,
                        addr=saddr,
                        size=ssize,
                        offset=soff,
                        align=align,
                        flags=sfl,
                        pos=spos,
                    )
                )
                spos += 80
            segs[name] = dict(
                name=name,
                vmaddr=vmaddr,
                vmsize=vmsize,
                fileoff=fileoff,
                filesize=filesize,
                sects=sects,
                pos=pos,
            )
        elif cmd == 0x2:
            symtab = dict(pos=pos, vals=struct.unpack_from('<4I', data, pos + 8))
        elif cmd == 0xB:
            dysymtab = dict(pos=pos, vals=struct.unpack_from('<18I', data, pos + 8))
        elif cmd == 0x26:
            funcstarts = dict(pos=pos, vals=struct.unpack_from('<2I', data, pos + 8))
        pos += cmdsize
    return dict(foff=foff, ncmds=ncmds, sizeofcmds=sizeofcmds, segs=segs, symtab=symtab, dysymtab=dysymtab, funcstarts=funcstarts)


def walk_all_chained_fixups(data: bytes | bytearray, outer: dict) -> dict[int, list[tuple[int, int, int, int, int, int, int]]]:
    """Return {seg_idx: [(fo, target_vm, cache_lvl, diversity, addr_div, key, is_auth), ...]} sorted by fo."""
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
        size, page_size, ptr_fmt, seg_off, max_valid, page_cnt = struct.unpack_from('<IHHQIH', data, sbase)
        if ptr_fmt != 8 or page_size != 0x4000:
            raise ValueError(f'Unexpected chained fixup seg[{si}] format: ptr_fmt={ptr_fmt} page_size={hex(page_size)}')
        items = []
        for p in range(page_cnt):
            pstart = struct.unpack_from('<H', data, sbase + 22 + 2 * p)[0]
            if pstart == 0xFFFF:
                continue
            pfo = seg_off + p * page_size
            cur = pfo + pstart
            while True:
                if not (pfo <= cur < pfo + page_size):
                    raise ValueError(f'Chained fixup jumped out of page {p}: cur={hex(cur)}')
                val = struct.unpack_from('<Q', data, cur)[0]
                tgt, cl, div, adiv, key, nxt, auth = decode_kc_ptr(val)
                items.append((cur, tgt, cl, div, adiv, key, auth))
                if nxt == 0:
                    break
                cur += nxt * 4
        out[si] = items
    return out


def index_fixups_by_range(fixups: list[tuple], lo: int, hi: int) -> list[tuple]:
    # Binary search on sorted fixups
    import bisect

    keys = [x[0] for x in fixups]
    i0 = bisect.bisect_left(keys, lo)
    i1 = bisect.bisect_left(keys, hi)
    return fixups[i0:i1]


def build_external_symbol_map(
    ddata: bytes,
    douter: dict,
    dfix: dict[int, list[tuple]],
    hdata: bytes,
    houter: dict,
    hfix: dict[int, list[tuple]],
) -> tuple[dict[int, int], dict]:
    """Build verified conflict-free donor_vm -> host_vm external symbol map."""
    votes: dict[int, set[int]] = {}
    matched_kexts = 0

    shared_ids = sorted(set(douter['entries']) & set(houter['entries']))
    for eid in shared_ids:
        if eid == 'com.apple.kernel':
            continue
        di = parse_inner(ddata, douter['entries'][eid]['fileoff'])
        hi = parse_inner(hdata, houter['entries'][eid]['fileoff'])
        req = ('__TEXT_EXEC', '__DATA_CONST', '__DATA')
        if not all(s in di['segs'] and s in hi['segs'] for s in req):
            continue
        if any(di['segs'][s]['vmsize'] != hi['segs'][s]['vmsize'] for s in req):
            continue
        # Verify identical section layouts inside __DATA_CONST and __DATA
        same_layout = True
        for s in ('__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            ds = [(x['name'], x['addr'] - di['segs'][s]['vmaddr'], x['size']) for x in di['segs'][s]['sects']]
            hs = [(x['name'], x['addr'] - hi['segs'][s]['vmaddr'], x['size']) for x in hi['segs'][s]['sects']]
            if ds != hs:
                same_layout = False
                break
        if not same_layout:
            continue

        # 1. Match chained fixups at identical relative offsets in __DATA_CONST (seg 2) and __DATA (seg 5)
        d_own_ranges = [(di['segs'][s]['vmaddr'], di['segs'][s]['vmaddr'] + di['segs'][s]['vmsize']) for s in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA') if s in di['segs']]

        def is_d_own(addr: int) -> bool:
            return any(lo <= addr < hi_ for lo, hi_ in d_own_ranges)

        for seg_idx, sname in ((2, '__DATA_CONST'), (5, '__DATA')):
            dseg = di['segs'][sname]
            hseg = hi['segs'][sname]
            df = index_fixups_by_range(dfix[seg_idx], dseg['fileoff'], dseg['fileoff'] + dseg['filesize'])
            hf = index_fixups_by_range(hfix[seg_idx], hseg['fileoff'], hseg['fileoff'] + hseg['filesize'])
            if [x[0] - dseg['fileoff'] for x in df] != [x[0] - hseg['fileoff'] for x in hf]:
                same_layout = False
                break
        if not same_layout:
            continue

        matched_kexts += 1
        for seg_idx, sname in ((2, '__DATA_CONST'), (5, '__DATA')):
            dseg = di['segs'][sname]
            hseg = hi['segs'][sname]
            df = index_fixups_by_range(dfix[seg_idx], dseg['fileoff'], dseg['fileoff'] + dseg['filesize'])
            hf = index_fixups_by_range(hfix[seg_idx], hseg['fileoff'], hseg['fileoff'] + hseg['filesize'])
            for dx, hx in zip(df, hf):
                # Must also have same PAC attributes
                if dx[2:] == hx[2:] and not is_d_own(dx[1]):
                    votes.setdefault(dx[1], set()).add(hx[1])

        # 2. Match external B/BL instructions at identical relative offsets in __TEXT_EXEC
        dtx = di['segs']['__TEXT_EXEC']
        htx = hi['segs']['__TEXT_EXEC']
        d_insns = array.array('I')
        d_insns.frombytes(ddata[dtx['fileoff'] : dtx['fileoff'] + dtx['filesize']])
        h_insns = array.array('I')
        h_insns.frombytes(hdata[htx['fileoff'] : htx['fileoff'] + htx['filesize']])
        if len(d_insns) == len(h_insns):
            d_lo, d_hi = dtx['vmaddr'], dtx['vmaddr'] + dtx['vmsize']
            for idx, (di_w, hi_w) in enumerate(zip(d_insns, h_insns)):
                dop = di_w >> 26
                if dop in (0x05, 0x25) and (hi_w >> 26) == dop:
                    dimm = di_w & 0x3FFFFFF
                    if dimm & 0x2000000:
                        dimm -= 0x4000000
                    himm = hi_w & 0x3FFFFFF
                    if himm & 0x2000000:
                        himm -= 0x4000000
                    dtgt = d_lo + idx * 4 + dimm * 4
                    htgt = htx['vmaddr'] + idx * 4 + himm * 4
                    if not (d_lo <= dtgt < d_hi):
                        votes.setdefault(dtgt, set()).add(htgt)

    # Keep only strictly 1-to-1 unambiguous entries
    ext_map = {k: next(iter(v)) for k, v in votes.items() if len(v) == 1}
    conflicts = {k: sorted(v) for k, v in votes.items() if len(v) > 1}

    # Add exact 0-delta AppleARMPlatform segment mapping (and verify 100% agreement with ext_map!)
    d_arm = parse_inner(ddata, douter['entries']['com.apple.driver.AppleARMPlatform']['fileoff'])
    h_arm = parse_inner(hdata, houter['entries']['com.apple.driver.AppleARMPlatform']['fileoff'])
    arm_segs = []
    for sname in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
        ds = d_arm['segs'][sname]
        hs = h_arm['segs'][sname]
        if ds['vmsize'] != hs['vmsize'] or ds['filesize'] != hs['filesize']:
            raise ValueError(f'AppleARMPlatform {sname} size mismatch: {ds["vmsize"]} vs {hs["vmsize"]}')
        arm_segs.append((sname, ds['vmaddr'], ds['vmaddr'] + ds['vmsize'], hs['vmaddr'] - ds['vmaddr']))

    # Cross-check every AppleARMPlatform address already in ext_map
    arm_checked = 0
    for dtgt, htgt in list(ext_map.items()):
        for sname, lo, hi, delta in arm_segs:
            if lo <= dtgt < hi:
                if dtgt + delta != htgt:
                    raise ValueError(
                        f'AppleARMPlatform delta conflict in {sname}: {hex(dtgt)} -> map {hex(htgt)} vs delta {hex(dtgt + delta)}'
                    )
                arm_checked += 1
    stats = dict(
        matched_shared_kexts=matched_kexts,
        unambiguous_symbols=len(ext_map),
        conflicting_symbols=len(conflicts),
        arm_platform_crosschecked=arm_checked,
        arm_platform_segs=arm_segs,
    )
    return ext_map, stats


def resolve_external(addr: int, ext_map: dict[int, int], arm_segs: list[tuple]) -> tuple[int, str]:
    if addr in ext_map:
        return ext_map[addr], 'shared_map'
    for sname, lo, hi, delta in arm_segs:
        if lo <= addr < hi:
            return addr + delta, f'AppleARMPlatform:{sname}'
    raise ValueError(f'Unresolved external donor target: {hex(addr)}')


def decode_adrp_imm(insn: int) -> int:
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return imm << 12


def encode_adrp(rd: int, page_delta_pages: int) -> int:
    if not (-(1 << 20) <= page_delta_pages < (1 << 20)):
        raise ValueError(f'ADRP page delta out of range: {page_delta_pages}')
    u = page_delta_pages & ((1 << 21) - 1)
    immlo = u & 0x3
    immhi = (u >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def try_decode_adrp_consumer(insn: int, reg: int) -> tuple[str, int, int] | None:
    """If insn consumes `reg` as base with a page offset, return (kind, byte_offset, scale_shift)."""
    # ADD (immediate) 64-bit: 1001 0001 sh(1) imm12(12) Rn(5) Rd(5)
    if (insn & 0xFFC00000) == 0x91000000:
        rn = (insn >> 5) & 0x1F
        if rn == reg:
            sh = (insn >> 22) & 0x1
            if sh != 0:
                raise ValueError(f'Unexpected shifted ADD imm12 consuming ADRP: {hex(insn)}')
            imm12 = (insn >> 10) & 0xFFF
            return ('ADD', imm12, 0)
    # LDR/STR unsigned offset (integer & FP/SIMD):
    # size(2) 111 V(1) 01 opc(2) imm12(12) Rn(5) Rt(5)
    # Mask bits 29..27 == 111, 25..24 == 01 -> (insn & 0x3B000000) == 0x39000000
    if (insn & 0x3B000000) == 0x39000000:
        rn = (insn >> 5) & 0x1F
        if rn == reg:
            size = (insn >> 30) & 0x3
            v = (insn >> 26) & 0x1
            opc = (insn >> 22) & 0x3
            if v == 1 and size == 0 and (opc & 0x2) == 0x2:
                scale = 4  # 128-bit Q register load/store
            else:
                scale = size
            imm12 = (insn >> 10) & 0xFFF
            return ('MEM', imm12 << scale, scale)
    return None


def reencode_adrp_consumer(insn: int, kind: str, new_off: int, scale: int) -> int:
    if not (0 <= new_off < 0x1000):
        raise ValueError(f'Page offset out of range: {hex(new_off)}')
    if new_off & ((1 << scale) - 1):
        raise ValueError(f'Unaligned page offset {hex(new_off)} for scale {scale} in insn {hex(insn)}')
    new_imm12 = new_off >> scale
    return (insn & ~(0xFFF << 10)) | (new_imm12 << 10)


def writes_reg(insn: int, reg: int) -> bool:
    """Conservative check whether insn overwrites X<reg>/W<reg> or is a branch/ret barrier."""
    op_top = insn >> 26
    # Unconditional/conditional branches, calls, ret
    if op_top in (0x05, 0x25) or (insn & 0xFE000000) == 0x54000000 or (insn & 0x7E000000) == 0x34000000 or (insn & 0x7E000000) == 0x36000000:
        return True
    if (insn & 0xFE1F0000) == 0xD61F0000:  # BR/BLR/RET/BRAA/BLRAA/RETAA
        return True
    if insn in (0xD65F0FFF, 0xD65F0BFF):  # RETAA / RETAB
        return True
    # ADRP/ADR write Rd
    if (insn & 0x1F000000) == 0x10000000:
        return (insn & 0x1F) == reg
    # ADD/SUB imm write Rd
    if (insn & 0x1F000000) == 0x11000000:
        return (insn & 0x1F) == reg
    # MOVZ/MOVN/MOVK write Rd
    if (insn & 0x1F800000) == 0x12800000:
        return (insn & 0x1F) == reg
    # LDR unsigned offset (not STR) writes Rt
    if (insn & 0x3B000000) == 0x39000000:
        opc = (insn >> 22) & 0x3
        v = (insn >> 26) & 0x1
        if v == 0 and opc != 0:
            return (insn & 0x1F) == reg
    # Data processing register (ORR/MOV/ADD/SUB reg etc.)
    if (insn & 0x1E000000) in (0x0A000000, 0x0B000000, 0x1A000000, 0x1B000000):
        return (insn & 0x1F) == reg
    return False


def outer_seg_for_vm(outer: dict, vm: int) -> str | None:
    for s in outer['segs']:
        if s['vmaddr'] <= vm < s['vmaddr'] + s['vmsize']:
            return s['name']
    return None


def extract_xml_dict_for_kext(xml: str, bundle_id: str) -> tuple[int, int, str]:
    marker = f'<string>{bundle_id}</string>'
    idx = xml.find(marker)
    if idx < 0:
        raise ValueError(f'Missing {bundle_id} in __PRELINK_INFO.__info')
    start = xml.rfind('\t\t<dict>\n', 0, idx)
    if start < 0:
        raise ValueError(f'Could not find <dict> start for {bundle_id}')
    # Match nested <dict> ... </dict> accurately
    depth = 0
    pos = start
    tag_re = re.compile(r'<(/?)dict>')
    for m in tag_re.finditer(xml, start):
        if m.group(1) == '':
            depth += 1
        else:
            depth -= 1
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


def transplant(host_path: Path, donor_path: Path, out_path: Path) -> dict:
    hdata = bytearray(host_path.read_bytes())
    ddata = donor_path.read_bytes()

    houter = parse_outer(hdata)
    douter = parse_outer(ddata)

    hfix = walk_all_chained_fixups(hdata, houter)
    dfix = walk_all_chained_fixups(ddata, douter)

    ext_map, map_stats = build_external_symbol_map(ddata, douter, dfix, bytes(hdata), houter, hfix)

    # Parse victim (AppleDPDisplay) slots in host
    dp_entry = houter['entries'][VICTIM_KEXT]
    dp_inner = parse_inner(hdata, dp_entry['fileoff'])
    dp_segs = {s: dp_inner['segs'][s] for s in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA')}
    dp_func_off, dp_func_sz = dp_inner['funcstarts']['vals']
    dp_dysym_off, dp_dysym_cnt = dp_inner['dysymtab']['vals'][12], dp_inner['dysymtab']['vals'][13]
    dp_symtab_vals = dp_inner['symtab']['vals']
    h_linkedit = [s for s in houter['segs'] if s['name'] == '__LINKEDIT'][0]

    # Assert victim indirect syms are all 0 (clean to reuse)
    if any(x != 0 for x in struct.unpack_from(f'<{dp_dysym_cnt}I', hdata, dp_dysym_off)):
        raise ValueError('Victim indirect symbol table is non-zero')

    # Zero out entire victim slots in host
    for sname, s in dp_segs.items():
        hdata[s['fileoff'] : s['fileoff'] + s['filesize']] = b'\x00' * s['filesize']
    hdata[dp_func_off : dp_func_off + dp_func_sz] = b'\x00' * dp_func_sz

    # Allocate sequential placement inside AppleDPDisplay slots preserving vmaddr % 16
    cursors = {
        sname: (s['vmaddr'], s['fileoff'], s['vmaddr'] + s['vmsize'])
        for sname, s in dp_segs.items()
    }
    func_cursor = dp_func_off
    func_end = dp_func_off + dp_func_sz
    dysym_cursor = dp_dysym_off
    dysym_end = dp_dysym_off + dp_dysym_cnt * 4

    placed = []
    new_fixups_by_seg: dict[int, list[tuple[int, int, int, int, int, int, int]]] = {2: [], 5: []}
    report_kexts = {}

    for kid in TARGET_KEXTS:
        di = parse_inner(ddata, douter['entries'][kid]['fileoff'])
        alloc = {}
        for sname in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            dseg = di['segs'][sname]
            cur_vm, cur_fo, limit_vm = cursors[sname]
            new_vm = align_to_mod16(cur_vm, dseg['vmaddr'])
            pad = new_vm - cur_vm
            new_fo = cur_fo + pad
            if new_vm + dseg['vmsize'] > limit_vm:
                raise ValueError(f'{kid} {sname} overflows {VICTIM_KEXT} slot!')
            # Copy raw segment bytes from donor
            raw_seg = bytearray(ddata[dseg['fileoff'] : dseg['fileoff'] + dseg['filesize']])
            # Verify __common (S_ZEROFILL) region is zero in copied bytes
            for sec in dseg['sects']:
                if (sec['flags'] & 0xFF) == 1:  # S_ZEROFILL
                    rel = sec['addr'] - dseg['vmaddr']
                    if any(raw_seg[rel : rel + sec['size']]):
                        raise ValueError(f'Non-zero S_ZEROFILL in {kid} {sec["name"]}')
            alloc[sname] = dict(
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
            # Advance cursor by vmsize + 16-byte safety padding
            step = align_up(dseg['vmsize'], 16) + 16
            cursors[sname] = (new_vm + step, new_fo + step, limit_vm)

        def map_internal(d_addr: int) -> int | None:
            for sname in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
                a = alloc[sname]
                if a['d_vm'] <= d_addr < a['d_vm'] + a['vmsize']:
                    return d_addr + a['delta']
            return None

        # --- Relocate __TEXT_EXEC instructions ---
        tx = alloc['__TEXT_EXEC']
        insns = array.array('I')
        insns.frombytes(tx['raw'])
        n_insns = len(insns)
        adrp_reloc = 0
        ext_br_reloc = 0
        int_br_checked = 0
        arm_fallback_used = set()

        for i in range(n_insns):
            w = insns[i]
            d_pc = tx['d_vm'] + i * 4
            h_pc = tx['h_vm'] + i * 4

            # ADRP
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
                if len(consumers) != 1:
                    raise ValueError(f'{kid} ADRP at {hex(d_pc)} (rd=x{rd}) has {len(consumers)} consumers: {consumers}')
                j, wj, (kind, off, scale) = consumers[0]
                d_tgt = d_page + off
                h_tgt = map_internal(d_tgt)
                if h_tgt is None:
                    raise ValueError(f'{kid} ADRP+{kind} at {hex(d_pc)} targets external addr {hex(d_tgt)}')
                new_page_delta = ((h_tgt & ~0xFFF) - (h_pc & ~0xFFF)) >> 12
                insns[i] = encode_adrp(rd, new_page_delta)
                insns[j] = reencode_adrp_consumer(wj, kind, h_tgt & 0xFFF, scale)
                adrp_reloc += 1
                continue

            # ADR
            if (w & 0x9F000000) == 0x10000000:
                immlo = (w >> 29) & 0x3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                d_tgt = d_pc + imm
                if not (tx['d_vm'] <= d_tgt < tx['d_vm'] + tx['vmsize']):
                    raise ValueError(f'{kid} external ADR at {hex(d_pc)} -> {hex(d_tgt)}')
                continue

            # LDR (literal)
            if (w & 0x3B000000) == 0x18000000:
                imm19 = (w >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                d_tgt = d_pc + imm19 * 4
                if not (tx['d_vm'] <= d_tgt < tx['d_vm'] + tx['vmsize']):
                    raise ValueError(f'{kid} external LDR-literal at {hex(d_pc)} -> {hex(d_tgt)}')
                continue

            # B / BL
            op = w >> 26
            if op in (0x05, 0x25):
                imm26 = w & 0x3FFFFFF
                if imm26 & 0x2000000:
                    imm26 -= 0x4000000
                d_tgt = d_pc + imm26 * 4
                if tx['d_vm'] <= d_tgt < tx['d_vm'] + tx['vmsize']:
                    int_br_checked += 1
                else:
                    h_tgt, src_tag = resolve_external(d_tgt, ext_map, map_stats['arm_platform_segs'])
                    if outer_seg_for_vm(houter, h_tgt) != '__TEXT_EXEC':
                        raise ValueError(f'{kid} branch target {hex(h_tgt)} not in __TEXT_EXEC')
                    if src_tag != 'shared_map':
                        arm_fallback_used.add((hex(d_tgt), hex(h_tgt), src_tag))
                    new_imm26 = (h_tgt - h_pc) // 4
                    if not (-(1 << 25) <= new_imm26 < (1 << 25)):
                        raise ValueError(f'{kid} B/BL out of range: {hex(h_pc)} -> {hex(h_tgt)}')
                    insns[i] = (w & 0xFC000000) | (new_imm26 & 0x3FFFFFF)
                    ext_br_reloc += 1

        tx['raw'] = bytearray(insns.tobytes())

        # --- Relocate Chained Fixups + Check Raw Unchained Pointers in __DATA_CONST and __DATA ---
        fixup_counts = {}
        raw_ptrs_reloc = []
        for seg_idx, sname in ((2, '__DATA_CONST'), (5, '__DATA')):
            a = alloc[sname]
            df = index_fixups_by_range(dfix[seg_idx], a['d_fo'], a['d_fo'] + a['filesize'])
            fixup_rels = set()
            for cur_fo, d_tgt, cl, div, adiv, key, auth in df:
                rel = cur_fo - a['d_fo']
                fixup_rels.add(rel)
                new_fo = a['h_fo'] + rel
                h_tgt = map_internal(d_tgt)
                if h_tgt is None:
                    h_tgt, src_tag = resolve_external(d_tgt, ext_map, map_stats['arm_platform_segs'])
                    if src_tag != 'shared_map':
                        arm_fallback_used.add((hex(d_tgt), hex(h_tgt), src_tag))
                    # Verify same outer segment class
                    d_oseg = outer_seg_for_vm(douter, d_tgt)
                    h_oseg = outer_seg_for_vm(houter, h_tgt)
                    if d_oseg != h_oseg:
                        raise ValueError(f'{kid} fixup {sname}+{hex(rel)} seg class mismatch: {d_oseg} vs {h_oseg}')
                new_fixups_by_seg[seg_idx].append((new_fo, h_tgt, cl, div, adiv, key, auth))
            fixup_counts[sname] = len(df)

            # Audit ALL 4-byte-aligned 64-bit words NOT covered by chained fixups!
            raw = a['raw']
            covered = set()
            for r in fixup_rels:
                covered.add(r)
                covered.add(r + 4)
            for off in range(0, len(raw) - 7, 4):
                if off in fixup_rels:
                    continue
                val = struct.unpack_from('<Q', raw, off)[0]
                if 0xFFFFFFF000000000 <= val < 0xFFFFFFF020000000:
                    # Must be kmod_info.address at __DATA+0x9c pointing to donor __TEXT vmaddr
                    if sname == '__DATA' and off == 0x9C and val == alloc['__TEXT']['d_vm']:
                        struct.pack_into('<Q', raw, off, alloc['__TEXT']['h_vm'])
                        raw_ptrs_reloc.append((sname, hex(off), hex(val), hex(alloc['__TEXT']['h_vm'])))
                    else:
                        raise ValueError(f'Unexpected raw VM pointer in {kid} {sname}+{hex(off)}: {hex(val)}')

        if len(raw_ptrs_reloc) != 1:
            raise ValueError(f'Expected exactly 1 raw kmod_info.address in {kid}, got {raw_ptrs_reloc}')

        # --- Re-encode LC_FUNCTION_STARTS ---
        df_off, df_sz = di['funcstarts']['vals']
        df_raw = ddata[df_off : df_off + df_sz]
        first_delta, pos_after = decode_uleb128(df_raw, 0)
        d_func0 = alloc['__TEXT']['d_vm'] + first_delta
        h_func0 = map_internal(d_func0)
        if h_func0 is None:
            raise ValueError(f'{kid} func0 {hex(d_func0)} not internal')
        new_first_delta = h_func0 - alloc['__TEXT']['h_vm']
        new_fs_raw = encode_uleb128(new_first_delta) + df_raw[pos_after:]
        # Pad to 8 bytes with zeros
        new_fs_padded = new_fs_raw + b'\x00' * (align_up(len(new_fs_raw), 8) - len(new_fs_raw))
        if func_cursor + len(new_fs_padded) > func_end:
            raise ValueError(f'{kid} LC_FUNCTION_STARTS overflows victim slot')
        new_fs_off = func_cursor
        new_fs_sz = len(new_fs_padded)
        hdata[new_fs_off : new_fs_off + new_fs_sz] = new_fs_padded
        func_cursor += new_fs_sz

        # Reserve indirect sym slice inside victim's zeroed dysymtab slice
        d_nind = di['dysymtab']['vals'][13]
        if dysym_cursor + d_nind * 4 > dysym_end:
            raise ValueError(f'{kid} indirect sym slice overflows victim slot')
        new_ind_off = dysym_cursor
        dysym_cursor += d_nind * 4

        # --- Update Inner Mach-O Header inside alloc['__TEXT']['raw'] ---
        txt_raw = alloc['__TEXT']['raw']
        base_d_fo = alloc['__TEXT']['d_fo']
        for sname in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            a = alloc[sname]
            dseg = a['dseg']
            rel_cmd = dseg['pos'] - base_d_fo
            struct.pack_into('<QQQQ', txt_raw, rel_cmd + 24, a['h_vm'], a['vmsize'], a['h_fo'], a['filesize'])
            for sec in dseg['sects']:
                rel_sec = sec['pos'] - base_d_fo
                new_saddr = sec['addr'] + a['delta']
                new_soff = 0 if sec['offset'] == 0 else (a['h_fo'] + (sec['offset'] - a['d_fo']))
                struct.pack_into('<QQI', txt_raw, rel_sec + 32, new_saddr, sec['size'], new_soff)

        # Update inner __LINKEDIT segment to match host outer __LINKEDIT
        le_cmd = di['segs']['__LINKEDIT']['pos'] - base_d_fo
        struct.pack_into(
            '<QQQQ',
            txt_raw,
            le_cmd + 24,
            h_linkedit['vmaddr'],
            h_linkedit['vmsize'],
            h_linkedit['fileoff'],
            h_linkedit['filesize'],
        )
        # Update inner LC_SYMTAB
        sym_cmd = di['symtab']['pos'] - base_d_fo
        struct.pack_into('<4I', txt_raw, sym_cmd + 8, *dp_symtab_vals)
        # Update inner LC_DYSYMTAB indirectsymoff
        dys_cmd = di['dysymtab']['pos'] - base_d_fo
        dvals = list(di['dysymtab']['vals'])
        dvals[12] = new_ind_off
        struct.pack_into('<18I', txt_raw, dys_cmd + 8, *dvals)
        # Update inner LC_FUNCTION_STARTS
        fs_cmd = di['funcstarts']['pos'] - base_d_fo
        struct.pack_into('<2I', txt_raw, fs_cmd + 8, new_fs_off, new_fs_sz)

        # Write all 4 segments into host buffer
        for sname in ('__TEXT', '__TEXT_EXEC', '__DATA_CONST', '__DATA'):
            a = alloc[sname]
            hdata[a['h_fo'] : a['h_fo'] + a['filesize']] = a['raw']

        placed.append((kid, alloc))
        report_kexts[kid] = dict(
            text_vm=hex(alloc['__TEXT']['h_vm']),
            text_fo=hex(alloc['__TEXT']['h_fo']),
            text_sz=hex(alloc['__TEXT']['vmsize']),
            text_exec_vm=hex(alloc['__TEXT_EXEC']['h_vm']),
            data_const_vm=hex(alloc['__DATA_CONST']['h_vm']),
            data_vm=hex(alloc['__DATA']['h_vm']),
            adrp_relocated=adrp_reloc,
            ext_branches_relocated=ext_br_reloc,
            int_branches_checked=int_br_checked,
            fixups=fixup_counts,
            raw_ptrs_relocated=raw_ptrs_reloc,
            arm_platform_direct_resolutions=sorted(arm_fallback_used),
            funcstarts=(hex(new_fs_off), new_fs_sz),
        )

    # --- Rebuild LC_DYLD_CHAINED_FIXUPS for outer __DATA_CONST (seg 2) and __DATA (seg 5) ---
    coff, _ = houter['chained']
    starts_off = struct.unpack_from('<I', hdata, coff + 4)[0]
    seg_cnt = struct.unpack_from('<I', hdata, coff + starts_off)[0]
    seg_offs = struct.unpack_from(f'<{seg_cnt}I', hdata, coff + starts_off + 4)

    fixup_delta_report = {}
    for seg_idx, sname in ((2, '__DATA_CONST'), (5, '__DATA')):
        sbase = coff + starts_off + seg_offs[seg_idx]
        size, page_size, ptr_fmt, seg_off, max_valid, page_cnt = struct.unpack_from('<IHHQIH', hdata, sbase)
        dp_lo = dp_segs[sname]['fileoff']
        dp_hi = dp_lo + dp_segs[sname]['filesize']

        old_items = hfix[seg_idx]
        dp_removed = [x for x in old_items if dp_lo <= x[0] < dp_hi]
        kept = [x for x in old_items if not (dp_lo <= x[0] < dp_hi)]
        added = new_fixups_by_seg[seg_idx]
        merged = sorted(kept + added, key=lambda x: x[0])

        # Group by page and determine which pages changed (all pages overlapping victim slot)
        p_first = (dp_lo - seg_off) // page_size
        p_last = (dp_hi - 1 - seg_off) // page_size
        by_page: dict[int, list[tuple]] = {p: [] for p in range(p_first, p_last + 1)}
        for item in merged:
            p = (item[0] - seg_off) // page_size
            if p_first <= p <= p_last:
                by_page[p].append(item)

        for p, items in by_page.items():
            pfo = seg_off + p * page_size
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
                encoded = encode_kc_ptr(tgt, cl, div, adiv, key, nxt, auth)
                struct.pack_into('<Q', hdata, fo, encoded)

        fixup_delta_report[sname] = dict(
            before=len(old_items),
            removed_dp=len(dp_removed),
            added_new=len(added),
            expected_after=len(merged),
            pages_rewritten=list(range(p_first, p_last + 1)),
        )

    # --- Update Outer Mach-O Load Commands (keep LC_FILESET_ENTRY strictly sorted by vmaddr!) ---
    def make_fileset_entry(kid: str, vm: int, fo: int) -> bytes:
        name_b = kid.encode() + b'\x00'
        cmdsize = align_up(32 + len(name_b), 8)
        pad = b'\x00' * (cmdsize - 32 - len(name_b))
        return struct.pack('<IIQQII', 0x80000035, cmdsize, vm, fo, 32, 0) + name_b + pad

    new_fse_blob = b''.join(
        make_fileset_entry(kid, alloc['__TEXT']['h_vm'], alloc['__TEXT']['h_fo']) for kid, alloc in placed
    )
    dp_pos = dp_entry['pos']
    dp_sz = dp_entry['cmdsize']
    old_hdr_end = houter['hdr_end']
    tail_cmds = bytes(hdata[dp_pos + dp_sz : old_hdr_end])
    new_sizeofcmds = houter['sizeofcmds'] - dp_sz + len(new_fse_blob)
    new_hdr_end = 32 + new_sizeofcmds
    if new_hdr_end > houter['segs'][0]['vmsize']:
        raise ValueError(f'Outer Mach-O header overflow: {hex(new_hdr_end)} > {hex(houter["segs"][0]["vmsize"])}')
    # Ensure existing slack is all zero
    if any(hdata[old_hdr_end:new_hdr_end]):
        raise ValueError('Non-zero bytes in outer Mach-O header slack!')

    hdata[dp_pos : dp_pos + len(new_fse_blob)] = new_fse_blob
    hdata[dp_pos + len(new_fse_blob) : new_hdr_end] = tail_cmds
    if new_hdr_end < old_hdr_end:
        hdata[new_hdr_end:old_hdr_end] = b'\x00' * (old_hdr_end - new_hdr_end)
    struct.pack_into('<II', hdata, 16, houter['ncmds'] + 1, new_sizeofcmds)

    # --- Update __PRELINK_INFO.__info XML ---
    h_pi = houter['prelink_info']
    d_pi = douter['prelink_info']
    h_raw_pi = bytes(hdata[h_pi['offset'] : h_pi['offset'] + h_pi['size']])
    h_xml = h_raw_pi[: h_raw_pi.find(b'\x00')].decode('utf-8')
    d_raw_pi = ddata[d_pi['offset'] : d_pi['offset'] + d_pi['size']]
    d_xml = d_raw_pi[: d_raw_pi.find(b'\x00')].decode('utf-8')

    dp_xs, dp_xe, _ = extract_xml_dict_for_kext(h_xml, VICTIM_KEXT)
    new_xml_blocks = []
    for kid, alloc in placed:
        _, _, blk = extract_xml_dict_for_kext(d_xml, kid)
        blk = replace_xml_int_key(blk, '_PrelinkExecutableLoadAddr', u64_to_i64(alloc['__TEXT']['h_vm']))
        blk = replace_xml_int_key(blk, '_PrelinkExecutableSourceAddr', u64_to_i64(alloc['__TEXT']['h_vm']))
        blk = replace_xml_int_key(blk, '_PrelinkExecutableSize', alloc['__TEXT']['vmsize'])
        blk = replace_xml_int_key(blk, '_PrelinkKmodInfo', u64_to_i64(alloc['__DATA']['h_vm']))
        new_xml_blocks.append(blk)

    out_xml = h_xml[:dp_xs] + ''.join(new_xml_blocks) + h_xml[dp_xe:]
    out_xml_b = out_xml.encode('utf-8') + b'\x00'
    if len(out_xml_b) > h_pi['size']:
        raise ValueError(f'__PRELINK_INFO.__info overflow: {len(out_xml_b)} > {h_pi["size"]}')
    hdata[h_pi['offset'] : h_pi['offset'] + len(out_xml_b)] = out_xml_b
    hdata[h_pi['offset'] + len(out_xml_b) : h_pi['offset'] + h_pi['size']] = b'\x00' * (h_pi['size'] - len(out_xml_b))

    # --- Mandatory Independent Full-File Readback Verification ---
    vouter = parse_outer(hdata)
    if vouter['ncmds'] != houter['ncmds'] + 1:
        raise ValueError('Readback ncmds mismatch')
    fse_vms = [e['vmaddr'] for e in vouter['entries_list']]
    if fse_vms != sorted(fse_vms):
        raise ValueError('Readback LC_FILESET_ENTRY is NOT sorted by vmaddr!')
    if VICTIM_KEXT in vouter['entries']:
        raise ValueError('Victim kext still present in outer entries!')
    for kid in TARGET_KEXTS:
        if kid not in vouter['entries']:
            raise ValueError(f'Missing {kid} in outer entries!')
        vi = parse_inner(hdata, vouter['entries'][kid]['fileoff'])
        if vi['segs']['__TEXT']['vmaddr'] != vouter['entries'][kid]['vmaddr']:
            raise ValueError(f'Inner/outer vmaddr mismatch for {kid}')

    vfix = walk_all_chained_fixups(hdata, vouter)
    for seg_idx, sname in ((2, '__DATA_CONST'), (5, '__DATA')):
        if len(vfix[seg_idx]) != fixup_delta_report[sname]['expected_after']:
            raise ValueError(
                f'Readback fixup count mismatch on {sname}: {len(vfix[seg_idx])} vs {fixup_delta_report[sname]["expected_after"]}'
            )
        for fo, tgt, cl, div, adiv, key, auth in vfix[seg_idx]:
            if outer_seg_for_vm(vouter, tgt) is None:
                raise ValueError(f'Readback fixup at {hex(fo)} points outside all outer segments: {hex(tgt)}')

    v_raw_pi = bytes(hdata[h_pi['offset'] : h_pi['offset'] + h_pi['size']])
    v_pl = plistlib.loads(v_raw_pi[: v_raw_pi.find(b'\x00')])
    v_ids = {k.get('CFBundleIdentifier'): k for k in v_pl['_PrelinkInfoDictionary']}
    if VICTIM_KEXT in v_ids:
        raise ValueError('Victim kext still in _PrelinkInfoDictionary!')
    for kid, alloc in placed:
        krec = v_ids.get(kid)
        if not krec:
            raise ValueError(f'{kid} missing from _PrelinkInfoDictionary!')
        if krec['_PrelinkExecutableLoadAddr'] != u64_to_i64(alloc['__TEXT']['h_vm']):
            raise ValueError(f'{kid} _PrelinkExecutableLoadAddr mismatch!')
        if krec['_PrelinkKmodInfo'] != u64_to_i64(alloc['__DATA']['h_vm']):
            raise ValueError(f'{kid} _PrelinkKmodInfo mismatch!')

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(hdata)
    return dict(
        host_kc=str(host_path),
        donor_kc=str(donor_path),
        out_kc=str(out_path),
        out_bytes=len(hdata),
        outer_ncmds=vouter['ncmds'],
        prelink_xml_bytes=len(out_xml_b) - 1,
        prelink_free_bytes=h_pi['size'] - len(out_xml_b),
        symbol_map=dict(
            matched_shared_kexts=map_stats['matched_shared_kexts'],
            unambiguous_symbols=map_stats['unambiguous_symbols'],
            arm_platform_crosschecked=map_stats['arm_platform_crosschecked'],
        ),
        fixup_delta=fixup_delta_report,
        transplanted=report_kexts,
    )


