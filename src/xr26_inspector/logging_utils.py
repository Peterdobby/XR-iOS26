import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


def setup(folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("xr26")
    log.setLevel(logging.INFO)
    for handler in log.handlers[:]:
        log.removeHandler(handler)
        handler.close()
    file = RotatingFileHandler(folder / "audit.log", maxBytes=1024**2,
                               backupCount=3, encoding="utf8")
    file.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(file)
    log.addHandler(logging.StreamHandler())
    log.propagate = False
    return log
