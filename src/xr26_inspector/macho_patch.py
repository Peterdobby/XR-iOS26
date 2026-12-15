"""Mach-O arm64e dylib compilation, weak-linking, and DER-entitlement re-signing."""
from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_DATA_IN_CODE = 0x29
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
HEADER_SIZE = 32


def _u32(b: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def _u64(b: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<Q", b, off)[0]


def add_weak_dylib(src: Path, dst: Path, dylib_path: str, drop_empty_dic: bool = True) -> dict:
    """Append LC_LOAD_WEAK_DYLIB into Mach-O header slack without moving any section."""
    blob = bytearray(src.read_bytes())
    if _u32(blob, 0) != MAGIC_64 or _u32(blob, 12) != MH_EXECUTE:
        raise ValueError(f"{src} is not a thin 64-bit Mach-O executable")

    name_bytes = dylib_path.encode("utf-8") + b"\x00"
    cmd_size = (24 + len(name_bytes) + 7) & ~7

    ncmds = _u32(blob, 16)
    sizeofcmds = _u32(blob, 20)
    cmd_end = HEADER_SIZE + sizeofcmds

    pos = HEADER_SIZE
    first_section = None
    cmds: list[tuple[int, int, bytes]] = []
    for _ in range(ncmds):
        cmd, csize = struct.unpack_from("<II", blob, pos)
        raw = bytes(blob[pos:pos + csize])
        cmds.append((cmd, csize, raw))
        if cmd == LC_SEGMENT_64:
            nsects = _u32(blob, pos + 64)
            secpos = pos + 72
            for j in range(nsects):
                so = secpos + 80 * j
                size = _u64(blob, so + 40)
                off = _u32(blob, so + 48)
                if off and size:
                    first_section = off if first_section is None else min(first_section, off)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            nameoff = _u32(blob, pos + 8)
            nm = raw[nameoff:].split(b"\x00", 1)[0]
            if nm == name_bytes[:-1]:
                raise ValueError(f"{dylib_path} already linked in {src}")
        pos += csize

    if pos != cmd_end or first_section is None or first_section < cmd_end:
        raise ValueError(f"Invalid Mach-O header layout in {src}")
    if any(blob[cmd_end:first_section]):
        raise ValueError(f"Non-zero header slack in {src}")

    slack = first_section - cmd_end
    new_cmds: list[bytes] = []
    dropped_dic = False
    for cmd, _, raw in cmds:
        if slack < cmd_size and drop_empty_dic and not dropped_dic and cmd == LC_DATA_IN_CODE and _u32(raw, 12) == 0:
            dropped_dic = True
            slack += len(raw)
            continue
        new_cmds.append(raw)

    if slack < cmd_size:
        raise ValueError(f"Insufficient header slack in {src}: {slack} < {cmd_size}")

    newcmd = bytearray(cmd_size)
    struct.pack_into("<IIIIII", newcmd, 0, LC_LOAD_WEAK_DYLIB, cmd_size, 24, 0, 0x10000, 0x10000)
    newcmd[24:24 + len(name_bytes)] = name_bytes
    new_cmds.append(bytes(newcmd))

    packed = b"".join(new_cmds)
    blob[HEADER_SIZE:first_section] = packed.ljust(first_section - HEADER_SIZE, b"\x00")
    struct.pack_into("<I", blob, 16, len(new_cmds))
    struct.pack_into("<I", blob, 20, len(packed))
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(blob)
    return {
        "dst": str(dst),
        "ncmds": len(new_cmds),
        "sizeofcmds": len(packed),
        "dropped_empty_dic": dropped_dic,
        "slack_remaining": first_section - (HEADER_SIZE + len(packed)),
    }


def build_dylib(
    src_m: Path,
    out_dylib: Path,
    install_name: str,
    identifier: str,
    frameworks: tuple[str, ...] = ("Foundation",),
    link_inputs: tuple[Path, ...] = (),
    linker_flags: tuple[str, ...] = (),
) -> Path:
    """Compile an arm64e ObjC dylib against the installed iphoneos SDK and adhoc-sign it."""
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    out_dylib.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "xcrun", "--sdk", "iphoneos", "clang",
        "-target", "arm64e-apple-ios18.0",
        "-isysroot", sdk,
        "-dynamiclib", "-fobjc-arc", "-Os",
        "-install_name", install_name,
    ]
    for fw in frameworks:
        cmd.extend(["-framework", fw])
    cmd.extend(linker_flags)
    cmd.extend(str(path) for path in link_inputs)
    cmd.extend([str(src_m), "-o", str(out_dylib)])
    subprocess.run(cmd, check=True)
    subprocess.run(["codesign", "-s", "-", "-f", "--identifier", identifier, str(out_dylib)], check=True)
    return out_dylib


def resign_with_entitlements(orig_bin: Path, patched_bin: Path, identifier: str, ldid_bin: str | None = None) -> Path:
    """Extract entitlements from orig_bin via ldid -e and re-sign patched_bin with DER entitlements."""
    ldid = ldid_bin or shutil.which("ldid") or "/opt/local/bin/ldid"
    ent_xml = subprocess.check_output([ldid, "-e", str(orig_bin)])
    with tempfile.NamedTemporaryFile(suffix=".plist", delete=False) as tf:
        ent_path = Path(tf.name)
        tf.write(ent_xml)
    try:
        subprocess.run(
            [
                "codesign", "-s", "-", "-f",
                "--identifier", identifier,
                "--entitlements", str(ent_path),
                "--generate-entitlement-der",
                str(patched_bin),
            ],
            check=True,
        )
    finally:
        ent_path.unlink(missing_ok=True)
    return patched_bin
