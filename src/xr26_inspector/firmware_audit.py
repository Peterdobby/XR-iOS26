import hashlib
import plistlib
import zipfile
from pathlib import Path

from .checkpoints import fingerprint, matches_fingerprint
from .config import TARGETS, load, save


def inventory(path: Path) -> dict:
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(set(archive.namelist())) != len(entries):
            raise ValueError(f"{path.name} contains duplicate entries")
        try:
            info = archive.getinfo("BuildManifest.plist")
            if info.file_size > 32 * 1024**2:
                raise ValueError("BuildManifest is too large")
            manifest = plistlib.loads(archive.read(info))
            products = manifest["SupportedProductTypes"]
            version = manifest["ProductVersion"]
            build = manifest["ProductBuildVersion"]
            if not isinstance(products, list) or not all(isinstance(p, str) for p in products):
                raise ValueError("Invalid supported product list")
            roles = [k for k, (_, v, b, ids) in TARGETS.items()
                     if (version, build) == (v, b) and ids.intersection(products)]
        except Exception as exc:
            raise ValueError(f"Cannot parse BuildManifest.plist in {path.name} ({exc})") from exc
        if len(roles) != 1:
            raise ValueError(f"{path.name} does not match a required target: {products} {version} ({build})")
        return dict(role=roles[0], version=version, build=build, products=products,
                    entries=[dict(name=e.filename, size=e.file_size, crc32=f"{e.CRC:08x}")
                             for e in entries])


def discover(folder: Path) -> dict:
    found = {}
    for path in sorted(folder.glob("*.ipsw")):
        if path.name.startswith(".") or not path.is_file():
            continue
        try:
            key = inventory(path)["role"]
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            continue
        found.setdefault(key, []).append(path.resolve())
    return {k: str(v[0]) for k, v in found.items() if len(v) == 1}


def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(8 * 1024**2), b""):
            sha.update(chunk)
    return sha.hexdigest()


def audit(config: dict, log, *, full=False, force=False, prepared=False):
    root = Path(config["workspace"]) / "xr26-inspector"
    state = root / "checkpoint.json"
    cache = {} if force else load(state)
    if prepared:
        report = load(root / "verified.json")
        for key in TARGETS:
            stamp = fingerprint(Path(config[key]))
            old = report.get(key, {})
            if (not matches_fingerprint(old.get("fingerprint"), stamp, prepared=True)
                    or old.get("crc_ok") is not True or not old.get("sha256")):
                raise ValueError(f"Saved firmware path/size or completed verification does not match {key}: "
                                 f"{config[key]}; prepare the changed IPSW first")
        return report
    report = {}
    for key in TARGETS:
        path = Path(config[key])
        stamp = fingerprint(path)
        item = inventory(path)
        if item["role"] != key:
            raise ValueError(f"Wrong firmware selected for {key}: {path.name}")
        item["fingerprint"] = stamp
        log.info("%s  %s (%s)  %d entries", path.name, item["version"], item["build"],
                 len(item["entries"]))
        old = cache.get(key)
        if not isinstance(old, dict) or not matches_fingerprint(old.get("fingerprint"), stamp):
            old = {}
        if full:
            if old.get("crc_ok") is True and isinstance(old.get("sha256"), str) and len(old["sha256"]) == 64:
                log.info("Reusing completed verification for %s", key)
                item.update(crc_ok=True, sha256=old["sha256"])
            else:
                if isinstance(old.get("sha256"), str) and len(old["sha256"]) == 64:
                    item["sha256"] = old["sha256"]
                else:
                    log.info("Calculating SHA-256 for %s", key)
                    item["sha256"] = digest(path)
                    if fingerprint(path) != stamp:
                        raise ValueError("Firmware changed during read; retry")
                    cache[key] = dict(fingerprint=stamp, sha256=item["sha256"])
                    save(state, cache)
                log.info("Checking ZIP CRC for %s", key)
                with zipfile.ZipFile(path) as archive:
                    bad = archive.testzip()
                    if bad is not None:
                        raise ValueError(f"CRC check failed for {path.name}: {bad}")
                item["crc_ok"] = True
        if fingerprint(path) != stamp:
            raise ValueError(f"{path.name} changed during read")
        if full:
            cache[key] = {k: item[k] for k in ("fingerprint", "sha256", "crc_ok")}
            save(state, cache)
        report[key] = item
    output = root / ("verified.json" if full else "inventory.json")
    save(output, report)
    log.info("Report saved to %s", output)
    return report
