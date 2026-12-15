"""TrustCache v2 CDHash management and rtsc IM4P packaging."""
from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import uuid
from pathlib import Path

from .config import load, save


def get_cdhash(binary: Path) -> bytes:
    """Return the 20-byte SHA-256 CDHash of a signed Mach-O binary."""
    out = subprocess.check_output(["codesign", "-dvvv", str(binary)], stderr=subprocess.STDOUT, text=True)
    m = re.search(r"^CDHash=([0-9a-fA-F]{40})$", out, re.M)
    if not m:
        raise ValueError(f"No CDHash found for {binary}")
    return bytes.fromhex(m.group(1))


def missing_cdhashes(tc_bin: Path, binaries: dict[str, Path]) -> list[str]:
    """List signed binaries absent from a local TrustCache v2 payload."""
    raw = tc_bin.read_bytes()
    if len(raw) < 24:
        raise ValueError(f"TrustCache 过短: {tc_bin}")
    version, _, count = struct.unpack_from("<I16sI", raw)
    if version != 2 or len(raw) != 24 + 24 * count:
        raise ValueError(f"TrustCache v2 格式错误: {tc_bin}")
    entries = {raw[24 + 24 * index:44 + 24 * index] for index in range(count)}
    return [name for name, path in binaries.items() if get_cdhash(path) not in entries]


def update_trustcache(src_tc: Path, dst_tc: Path, extra_binaries: dict[str, Path]) -> dict:
    """Merge extra binary CDHashes into a TrustCache v2 file (sorted) and write dst_tc."""
    raw = src_tc.read_bytes()
    ver, _, cnt = struct.unpack_from("<I16sI", raw, 0)
    if ver != 2 or len(raw) != 24 + 24 * cnt:
        raise ValueError(f"Unexpected TrustCache v2 format in {src_tc}")

    tc_map: dict[bytes, bytes] = {}
    for i in range(cnt):
        off = 24 + i * 24
        tc_map[raw[off:off + 20]] = raw[off + 20:off + 24]

    added: dict[str, str] = {}
    for name, path in extra_binaries.items():
        cd = get_cdhash(path)
        tc_map[cd] = bytes([2, 0, 0, 0])
        added[name] = cd.hex()

    ordered = sorted(tc_map.keys())
    new_raw = struct.pack("<I16sI", 2, uuid.uuid4().bytes, len(ordered)) + b"".join(k + tc_map[k] for k in ordered)
    dst_tc.parent.mkdir(parents=True, exist_ok=True)
    dst_tc.write_bytes(new_raw)
    return {
        "entries": len(ordered),
        "added": added,
        "sha256": hashlib.sha256(new_raw).hexdigest(),
    }


def pack_im4p(tc_bin: Path, dst_im4p: Path, version_desc: str, ipsw_bin: str, img4_bin: str) -> None:
    """Pack TrustCache.bin into an rtsc IM4P and verify exact SHA-256 readback."""
    subprocess.run(
        [
            ipsw_bin, "img4", "im4p", "create", str(tc_bin),
            "--type", "rtsc", "--version", version_desc,
            "--output", str(dst_im4p), "--no-color",
        ],
        check=True,
    )
    verify = dst_im4p.with_suffix(".verify.bin")
    try:
        subprocess.run([img4_bin, "-i", str(dst_im4p), "-o", str(verify)], check=True)
        if hashlib.sha256(verify.read_bytes()).hexdigest() != hashlib.sha256(tc_bin.read_bytes()).hexdigest():
            raise ValueError("RestoreTrustCache IM4P readback mismatch")
    finally:
        verify.unlink(missing_ok=True)


def build_candidate(source_tc: Path, binaries: dict[str, Path], output_dir: Path,
                    ipsw_tool: Path, img4_tool: Path, *, force: bool = False) -> dict:
    """Build a local offline TrustCache candidate without changing a boot bundle."""
    for path in (source_tc, ipsw_tool, img4_tool, *binaries.values()):
        if not path.is_file():
            raise FileNotFoundError(path)
    output_dir.mkdir(parents=True, exist_ok=True)
    def digest(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
                h.update(chunk)
        return h.hexdigest()
    inputs = {str(path.resolve()): digest(path) for path in (source_tc, ipsw_tool, img4_tool, *binaries.values())}
    report_path = output_dir / "candidate.json"
    tc_out = output_dir / "RestoreTrustCache.bin"
    im4p_out = output_dir / "RestoreTrustCache.im4p"
    old = load(report_path) if not force else {}
    if (old.get("inputs") == inputs and tc_out.is_file() and im4p_out.is_file()
            and old.get("sha256") == {"bin": digest(tc_out), "im4p": digest(im4p_out)}
            and not missing_cdhashes(tc_out, binaries)):
        return {**old, "reused": True}
    absent = missing_cdhashes(source_tc, binaries)
    extra = {name: binaries[name] for name in absent}
    updated = update_trustcache(source_tc, tc_out, extra)
    if missing_cdhashes(tc_out, binaries):
        raise ValueError("生成后的 TrustCache 仍缺少组件")
    pack_im4p(tc_out, im4p_out, "2", str(ipsw_tool), str(img4_tool))
    report = {"source_bundle_trustcache": str(source_tc), "inputs": inputs,
              "added": updated["added"], "entry_count": updated["entries"],
              "sha256": {"bin": digest(tc_out), "im4p": digest(im4p_out)},
              "offline_payload_verified": True,
              "boot_package_created": False, "device_tested": False}
    save(report_path, report)
    return {**report, "reused": False}
