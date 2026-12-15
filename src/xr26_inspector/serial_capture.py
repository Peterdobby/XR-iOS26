"""Capture optional DCSD UART bytes and host timestamps using the standard library."""
from __future__ import annotations

import argparse
import json
import os
import select
import signal
import termios
import time
from datetime import datetime, timezone
from pathlib import Path

RUNNING = True


def _stop(_signum, _frame):
    global RUNNING
    RUNNING = False


def _event(name: str, **details) -> dict:
    return {"event": name, "utc": datetime.now(timezone.utc).isoformat(),
            "monotonic_ns": time.monotonic_ns(), **details}


def _configure(fd: int) -> None:
    settings = termios.tcgetattr(fd)
    settings[0] = settings[1] = settings[3] = 0
    settings[2] = termios.CS8 | termios.CLOCAL | termios.CREAD
    settings[4] = settings[5] = termios.B115200
    settings[6][termios.VMIN] = 1
    settings[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, settings)


def capture(device: Path, output: Path, index: Path, ready: Path, parent_pid: int) -> None:
    global RUNNING
    RUNNING = True
    output.parent.mkdir(parents=True, exist_ok=True)
    ready.unlink(missing_ok=True)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    with output.open("ab", buffering=0) as raw, index.open("a", buffering=1) as events:
        offset = raw.tell()
        def record(name, **details):
            events.write(json.dumps(_event(name, **details)) + "\n")
        record("capture_started", offset=offset, device=str(device))
        try:
            while RUNNING and os.getppid() == parent_pid:
                fd = None
                try:
                    fd = os.open(device, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
                    _configure(fd)
                    ready.write_text(str(os.getpid()) + "\n")
                    record("serial_open", offset=offset)
                    while RUNNING and os.getppid() == parent_pid:
                        readable, _, _ = select.select([fd], [], [], 1)
                        if not readable:
                            continue
                        data = os.read(fd, 65536)
                        if not data:
                            raise OSError("serial EOF")
                        start = offset
                        raw.write(data)
                        offset += len(data)
                        record("bytes", start=start, end=offset, length=len(data))
                except (OSError, termios.error) as error:
                    record("serial_retry", reason=type(error).__name__, offset=offset)
                    if RUNNING and os.getppid() == parent_pid:
                        time.sleep(0.25)
                finally:
                    ready.unlink(missing_ok=True)
                    if fd is not None:
                        os.close(fd)
        finally:
            record("capture_stopped", offset=offset)
            raw.flush()
            os.fsync(raw.fileno())
            events.flush()
            os.fsync(events.fileno())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--ready-file", type=Path, required=True)
    parser.add_argument("--parent-pid", type=int, required=True)
    args = parser.parse_args(argv)
    capture(args.device, args.output, args.index, args.ready_file, args.parent_pid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
