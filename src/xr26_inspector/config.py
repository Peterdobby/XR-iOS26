import json
import os
import tempfile
from pathlib import Path

HOME = Path.home() / "Library/Application Support/xr26-inspector"
CONFIG = HOME / "config.json"
# Display name, marketing version, build, acceptable product identifiers
TARGETS = {
    "xr": ("iPhone XR", "18.7.12", "22H390", {"iPhone11,8"}),
    "ipad": ("iPad A12", "26.0.1", "23A355", {f"iPad11,{i}" for i in range(1, 5)}),
    "phone": ("iPhone 11", "26.0.1", "23A355", {"iPhone12,1"}),
}


def save(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        name = Path(temp.name)
    try:
        name.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
        os.replace(name, path)
    finally:
        name.unlink(missing_ok=True)


def load(path: Path) -> dict:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid JSON object: {path}")
    return data


def settings(path: Path) -> dict:
    data = load(path)
    if data and any(not isinstance(data.get(k), str) or not Path(data[k]).is_absolute()
                    for k in (*TARGETS, "workspace")):
        raise ValueError(f"Invalid configuration {path}; use menu option 2 to configure again")
    return data


def firmware_folder(config: dict) -> Path:
    """Locate a shared parent for the three selected local IPSWs."""
    folders = {Path(config[key]).resolve().parent for key in TARGETS}
    if len(folders) != 1:
        raise ValueError("The three IPSWs are in different directories; provide explicit staging and tool paths")
    return folders.pop()
