"""Build and stage a guarded, single-job app registration launchd cache.

Only source and generated reports belong in the repository. The cache and its
detached signature are built locally from the selected official phone IPSW.
The device stage requires the original 23A355 cache and retains both originals
next to the installed pair for a maintenance-ramdisk rollback.
"""
from __future__ import annotations

import hashlib
import plistlib
import re
import struct
import subprocess
from pathlib import Path

from .image_provenance import verify_mounted_phone_os
from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts
from .config import load, save

SOURCE_CACHE_SHA256 = "6e2860b048e4add21ac2f6db1b0114bbb8ac1b413d7733a42fcef390f330ccfa"
SOURCE_SIG_SHA256 = "58cc65def3f240a1f1f5df38d0f96eef8f9e5a4a88af4a69920df1b37cc7f5bc"
STOCK_JOB_COUNT = 678
JOB_KEY = "/System/Library/LaunchDaemons/local.xr26.appregistration.once.plist"
JOB = {
    "Label": "local.xr26.appregistration.once",
    # Match the launchd job shape used by XRa1n's jbboot installer.  Running a
    # small shell wrapper gives us a durable result log and avoids launchd's
    # direct-exec path rejecting a Procursus binary before its XPC session is
    # established.
    "ProgramArguments": ["/var/jb/bin/sh", "/private/var/root/xr26-appregister.sh"],
    "POSIXSpawnType": "Interactive",
    "RunAtLoad": True,
    "KeepAlive": {"SuccessfulExit": False},
    "StandardOutPath": "/private/var/root/xr26-uicache-launchd.log",
    "StandardErrorPath": "/private/var/root/xr26-uicache-launchd.log",
    "UserName": "root",
    "EnableTransactions": False,
    "EnablePressuredExit": False,
}
SYSTEM_DEVICE = "/dev/disk1s9"
SYSTEM_MOUNT = "/mnt9"
PARENT = SYSTEM_MOUNT + "/System/Library/xpc"
CACHE = PARENT + "/launchd.plist"
SIGNATURE = CACHE + ".sig"
BACKUP_SUFFIX = ".xr26-before-appreg"
STAGE_SUFFIX = ".xr26-appreg-staging"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _local_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _provenance(root: Path, ipsw: Path, prior: dict | None) -> dict:
    if prior is None:
        return verify_mounted_phone_os(root, ipsw)
    if (prior.get("manifest_sha384_verified") is not True
            or prior.get("component") != "OS"
            or prior.get("mount_root") != str(root)
            or prior.get("ipsw") != str(ipsw)
            or not re.fullmatch(r"[0-9a-f]{96}", prior.get("image_sha384", ""))):
        raise ValueError("Saved phone OS provenance differs")
    image = Path(prior.get("image", "/nonexistent")).resolve(strict=True)
    info = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))
    matches = [Path(item["image-path"]).resolve(strict=True)
               for item in info.get("images", [])
               for volume in item.get("system-entities", [])
               if volume.get("mount-point") and Path(volume["mount-point"]).resolve() == root]
    if matches != [image] or not image.is_file():
        raise ValueError("Mounted phone OS image differs from verified source")
    return prior


def _patched_document(source: bytes, *, stock_count: int) -> bytes:
    original = plistlib.loads(source)
    if (not isinstance(original, dict) or original.get("VersionNumber") != 7
            or not isinstance(original.get("LaunchDaemons"), dict)):
        raise ValueError("Official launchd cache has an unexpected shape")
    jobs = original["LaunchDaemons"]
    if len(jobs) != stock_count or JOB_KEY in jobs:
        raise ValueError("Official launchd job count or target job differs")
    saved_jobs = dict(jobs)
    saved_other = {key: value for key, value in original.items() if key != "LaunchDaemons"}
    jobs[JOB_KEY] = dict(JOB)
    encoded = plistlib.dumps(original, fmt=plistlib.FMT_BINARY, sort_keys=False)
    check = plistlib.loads(encoded)
    if (check.get("LaunchDaemons", {}).get(JOB_KEY) != JOB
            or len(check["LaunchDaemons"]) != stock_count + 1
            or {key: value for key, value in check.items() if key != "LaunchDaemons"} != saved_other
            or any(check["LaunchDaemons"].get(key) != value for key, value in saved_jobs.items())):
        raise ValueError("Repacked launchd cache changed an existing entry")
    return encoded


def _signature_hashes(cache: bytes, signature: bytes) -> dict[int, bytes]:
    """Independently check every detached CodeDirectory page hash."""
    if len(signature) < 12:
        raise ValueError("Detached launchd signature is truncated")
    magic, length, count = struct.unpack_from(">III", signature)
    if magic != 0xFADE0CC0 or length != len(signature) or count < 2 or 12 + 8 * count > length:
        raise ValueError("Detached launchd SuperBlob is malformed")
    result: dict[int, bytes] = {}
    for index in range(count):
        kind, offset = struct.unpack_from(">II", signature, 12 + 8 * index)
        if offset + 8 > length:
            raise ValueError("Detached signature blob offset is invalid")
        cd_magic, cd_length = struct.unpack_from(">II", signature, offset)
        if cd_magic != 0xFADE0C02:
            continue
        if offset + 44 > length:
            raise ValueError("Detached CodeDirectory offset is invalid")
        if offset + cd_length > length:
            raise ValueError("Detached CodeDirectory length is invalid")
        version, flags, hashes, _identifier, special, slots, limit = struct.unpack_from(
            ">7I", signature, offset + 8)
        hash_size, hash_type, _platform, page_log2 = struct.unpack_from(
            ">4B", signature, offset + 36)
        if (version != 0x20500 or flags != 0x10002 or limit != len(cache)
                or special != 2 or slots != (len(cache) + 4095) // 4096
                or page_log2 != 12 or (hash_type, hash_size) not in ((1, 20), (2, 32))
                or offset + hashes + slots * hash_size > offset + cd_length):
            raise ValueError("Detached CodeDirectory format differs from reviewed 23A355")
        algorithm = hashlib.sha1 if hash_type == 1 else hashlib.sha256
        for page in range(slots):
            expected = signature[offset + hashes + page * hash_size:
                                 offset + hashes + (page + 1) * hash_size]
            actual = algorithm(cache[page * 4096:(page + 1) * 4096]).digest()
            if expected != actual:
                raise ValueError(f"Detached launchd page hash differs: type={hash_type} page={page}")
        if hash_type in result:
            raise ValueError("Duplicate detached CodeDirectory hash type")
        result[hash_type] = algorithm(signature[offset:offset + cd_length]).digest()[:20]
    if set(result) != {1, 2}:
        raise ValueError("Detached signature lacks SHA-1 or SHA-256 CodeDirectory")
    return result


def verify_candidate(cache: Path, signature: Path) -> dict:
    for path in (cache, signature):
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(path)
    body = cache.read_bytes()
    signed = signature.read_bytes()
    hashes = _signature_hashes(body, signed)
    subprocess.run(["codesign", "--verify", "--strict", "--detached", str(signature), str(cache)],
                   check=True, capture_output=True)
    details = subprocess.check_output(["codesign", "-dvvv", "--detached",
                                       str(signature), str(cache)],
                                      stderr=subprocess.STDOUT, text=True)
    if ("Runtime Version=11.0.0" not in details
            or "hashes=" + str((len(body) + 4095) // 4096) + "+2" not in details):
        raise ValueError("Detached signature runtime or page layout differs")
    return {"cache_sha256": _sha(body), "signature_sha256": _sha(signed),
            "cache_bytes": len(body), "signature_bytes": len(signed),
            "cdhashes": {"sha1": hashes[1].hex(), "sha256": hashes[2].hex()},
            "pages_verified": (len(body) + 4095) // 4096}


def build(mounted_phone_os: Path, phone_ipsw: Path, output_dir: Path, *,
          provenance: dict | None = None, stock_count: int = STOCK_JOB_COUNT) -> dict:
    root = Path(mounted_phone_os).resolve(strict=True)
    ipsw = Path(phone_ipsw).resolve(strict=True)
    verified = _provenance(root, ipsw, provenance)
    source = root / "System/Library/xpc/launchd.plist"
    source_sig = source.with_suffix(".plist.sig")
    if (_local_sha(source) != SOURCE_CACHE_SHA256
            or _local_sha(source_sig) != SOURCE_SIG_SHA256):
        raise ValueError("Official 23A355 launchd cache or signature differs")
    subprocess.run(["codesign", "--verify", "--strict", "--detached",
                    str(source_sig), str(source)], check=True, capture_output=True)
    wanted = _patched_document(source.read_bytes(), stock_count=stock_count)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    cache = output_dir / "launchd.plist"
    signature = output_dir / "launchd.plist.sig"
    report_path = output_dir / "report.json"
    existing = load(report_path)
    if existing and cache.is_file() and signature.is_file():
        current = verify_candidate(cache, signature)
        if (cache.read_bytes() == wanted and existing.get("source_sha256") == SOURCE_CACHE_SHA256
                and existing.get("candidate") == current):
            return {**existing, "reused": True}
        raise ValueError("Existing launchd registration candidate differs; use another output directory")
    if cache.exists() or signature.exists():
        raise ValueError("Unreported launchd registration candidate exists")
    try:
        cache.write_bytes(wanted)
        subprocess.run(["codesign", "-s", "-", "-f", "-o", "runtime",
                        "--runtime-version", "11.0.0", "-P", "4096", "-D",
                        str(signature), str(cache)], check=True, capture_output=True)
        proof = verify_candidate(cache, signature)
    except BaseException:
        cache.unlink(missing_ok=True)
        signature.unlink(missing_ok=True)
        raise
    report = {"source_sha256": SOURCE_CACHE_SHA256,
              "source_signature_sha256": SOURCE_SIG_SHA256,
              "source_jobs": stock_count, "patched_jobs": stock_count + 1,
              "job_key": JOB_KEY, "job": JOB,
              "provenance": verified, "candidate": proof,
              "device_tested": False}
    save(report_path, report)
    return {**report, "reused": False}


def merge_trustcache(source: Path, destination: Path, candidate: dict) -> dict:
    """Add both detached CodeDirectory hashes to a TrustCache v2 file."""
    if not isinstance(candidate.get("candidate"), dict):
        raise ValueError("Missing verified launchd candidate report")
    hashes = candidate["candidate"].get("cdhashes", {})
    raw = Path(source).read_bytes()
    if len(raw) < 24:
        raise ValueError("Source TrustCache is too short")
    version, _uuid, count = struct.unpack_from("<I16sI", raw)
    if version != 2 or len(raw) != 24 + 24 * count:
        raise ValueError("Expected a complete TrustCache v2")
    entries = {raw[24 + 24 * i:44 + 24 * i]: raw[44 + 24 * i:48 + 24 * i]
               for i in range(count)}
    for kind, name in ((1, "sha1"), (2, "sha256")):
        value = hashes.get(name)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
            raise ValueError("Missing detached launchd CDHash")
        entries[bytes.fromhex(value)] = bytes((kind, 0, 0, 0))
    ordered = sorted(entries)
    body = b"".join(key + entries[key] for key in ordered)
    merged = struct.pack("<I16sI", 2, hashlib.sha256(body).digest()[:16], len(ordered)) + body
    destination = Path(destination)
    if destination.exists():
        if destination.read_bytes() != merged:
            raise ValueError("Existing merged TrustCache differs")
        return {"entries": len(ordered), "sha256": _sha(merged), "reused": True}
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(merged)
    return {"entries": len(ordered), "sha256": _sha(merged), "reused": False}


def _kind(remote, path: str) -> str:
    result = remote.run(f"if [ -L {path} ]; then echo LINK; "
                        f"elif [ -f {path} ]; then echo FILE; else echo ABSENT; fi").strip()
    if result not in {"LINK", "FILE", "ABSENT"}:
        raise ValueError(f"Cannot inspect launchd path: {path}")
    return result


def _remote_bytes(remote, path: str) -> bytes:
    return remote.run_bytes(f"/bin/cat {path}", timeout=180)


def _metadata(remote, name: str, size: int) -> None:
    spec = (". type=dir\n"
            f"{name} type=file uid=0 gid=80 mode=0644 flags=none size={size}\n"
            "..\n").encode()
    check = f'/usr/sbin/mtree -e -p {PARENT} || [ "$?" -eq 2 ]'
    if remote.run(check, spec).strip():
        remote.run(f"/usr/sbin/mtree -U -e -p {PARENT} >/dev/null", spec)
    if remote.run(check, spec).strip():
        raise ValueError(f"launchd metadata differs after repair: {name}")


def stage(remote, ecid: int, candidate_dir: Path, tc_bin: Path, *, execute: bool = False) -> dict:
    """Stage a verified pair on writable disk1s9, retaining the exact stock pair."""
    candidate_dir = Path(candidate_dir)
    report = load(candidate_dir / "report.json")
    cache_path = candidate_dir / "launchd.plist"
    sig_path = candidate_dir / "launchd.plist.sig"
    proof = verify_candidate(cache_path, sig_path)
    if (report.get("candidate") != proof or report.get("source_sha256") != SOURCE_CACHE_SHA256
            or report.get("source_signature_sha256") != SOURCE_SIG_SHA256
            or report.get("job") != JOB):
        raise ValueError("Launchd candidate and signed report differ")
    if not Path(tc_bin).is_file() or Path(tc_bin).is_symlink():
        raise FileNotFoundError(tc_bin)
    tc = Path(tc_bin).read_bytes()
    if len(tc) < 24:
        raise ValueError("Disk TrustCache v2 is too short")
    version, _, count = struct.unpack_from("<I16sI", tc)
    if version != 2 or len(tc) != 24 + 24 * count:
        raise ValueError("Disk TrustCache v2 is incomplete")
    entries = {(tc[24 + 24 * i:44 + 24 * i], tc[44 + 24 * i]) for i in range(count)}
    if any((bytes.fromhex(proof["cdhashes"][name]), kind) not in entries
           for kind, name in ((1, "sha1"), (2, "sha256"))):
        raise ValueError("Disk TrustCache lacks the detached launchd CDHashes")
    verify_identity(remote, ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-System") != SYSTEM_DEVICE:
        raise ValueError("XR26-System differs from disk1s9")
    internal = [(dev, mount, flags) for dev, mount, flags in
                parse_mounts(remote.run("/sbin/mount")) if dev.startswith("/dev/disk1s")]
    if (len(internal) != 1 or internal[0][:2] != (SYSTEM_DEVICE, SYSTEM_MOUNT)
            or {"ro", "read-only"} & internal[0][2]):
        raise ValueError("XR26-System must be the sole writable internal mount")
    remote.run(f"[ -d {PARENT} ] && [ ! -L {PARENT} ]")
    originals = {CACHE: SOURCE_CACHE_SHA256, SIGNATURE: SOURCE_SIG_SHA256}
    wanted = {CACHE: cache_path.read_bytes(), SIGNATURE: sig_path.read_bytes()}
    backup = {path: path + BACKUP_SUFFIX for path in originals}
    staging = {path: path + STAGE_SUFFIX for path in originals}
    status = {path: _kind(remote, path) for path in (*originals, *backup.values(), *staging.values())}
    if any(kind == "LINK" for kind in status.values()):
        raise ValueError("Symlink in launchd cache path; preserved")
    installed = {path: _sha(_remote_bytes(remote, path)) if status[path] == "FILE" else None
                 for path in originals}
    saved = {path: _sha(_remote_bytes(remote, backup[path]))
             if status[backup[path]] == "FILE" else None for path in originals}
    staged = {path: _sha(_remote_bytes(remote, staging[path]))
              if status[staging[path]] == "FILE" else None for path in originals}
    if any(staged[path] not in (None, _sha(wanted[path])) for path in originals):
        raise ValueError("Unknown launchd staging file preserved")
    stock = all(installed[path] == originals[path] and saved[path] is None
                for path in originals)
    reused = all(installed[path] == _sha(wanted[path]) and saved[path] == originals[path]
                 for path in originals)
    if not (stock or reused):
        raise ValueError("Installed launchd cache or backup differs; preserved")
    result = {"ecid_verified": True, "target_device": SYSTEM_DEVICE,
              "stock_verified": stock, "backup_verified": reused,
              "candidate": proof, "device_write_performed": False,
              "dry_run": not execute}
    if not execute or reused:
        return result
    for path in originals:
        if staged[path] is None:
            remote.run(f"/bin/cat > {staging[path]}", wanted[path], timeout=180)
        if _remote_bytes(remote, staging[path]) != wanted[path]:
            raise ValueError(f"launchd staging readback differs: {path}")
        _metadata(remote, Path(staging[path]).name, len(wanted[path]))
    for path in originals:
        if _sha(_remote_bytes(remote, path)) != originals[path]:
            raise ValueError(f"launchd source changed before backup: {path}")
    for path in originals:
        remote.run(f"/bin/mv {path} {backup[path]}")
    for path in originals:
        remote.run(f"/bin/mv {staging[path]} {path}")
        if _remote_bytes(remote, path) != wanted[path]:
            raise ValueError(f"launchd installed readback differs: {path}")
        _metadata(remote, Path(path).name, len(wanted[path]))
    return {**result, "backup_verified": True, "device_write_performed": True}
