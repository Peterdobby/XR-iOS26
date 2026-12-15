import platform
import shutil
import subprocess
from pathlib import Path


def _which(name: str) -> str:
    extra = ["/opt/local/bin", "/opt/homebrew/bin", "/usr/local/bin"]
    found = shutil.which(name)
    if found:
        return found
    for d in extra:
        p = Path(d) / name
        if p.is_file():
            return str(p)
    return "未发现"


def check(folder: Path) -> dict:
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent
    tools = {name: _which(name) for name in
             "xcodebuild clang codesign ldid ipsw img4 irecovery iproxy ssh tsschecker usbliter8ctl mtree idevice_id ideviceinfo".split()}
    sdk = "未发现"
    if platform.system() == "Darwin" and shutil.which("xcrun"):
        try:
            result = subprocess.run(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
                                    capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                sdk = result.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            sdk = "检测失败"
    return {"系统": platform.platform(), "磁盘路径": folder,
            "可用空间": f"{shutil.disk_usage(folder).free / 1024**3:.1f} GiB",
            "iOS SDK": sdk, **tools}
