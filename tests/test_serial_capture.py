import os
import pathlib
import platform
import pty
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(platform.system() == "Darwin", "DCSD termios probe runs on macOS")
class SerialCaptureTests(unittest.TestCase):
    def test_captures_pty_bytes_and_time_index(self):
        master, slave = pty.openpty()
        device = os.ttyname(slave)
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                output = root / "uart.log"
                index = root / "uart-index.jsonl"
                ready = root / "serial.ready"
                process = subprocess.Popen([sys.executable, "-B", "-m", "xr26_inspector.serial_capture",
                    "--device", device, "--output", str(output), "--index", str(index),
                    "--ready-file", str(ready), "--parent-pid", str(os.getpid())])
                try:
                    deadline = time.monotonic() + 3
                    while not ready.exists() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(ready.exists())
                    os.write(master, b"XR26_UART_TEST\n")
                    deadline = time.monotonic() + 3
                    while (not output.exists() or b"XR26_UART_TEST" not in output.read_bytes()) and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertIn(b"XR26_UART_TEST", output.read_bytes())
                finally:
                    process.terminate()
                    process.wait(timeout=3)
                self.assertIn('"event": "bytes"', index.read_text())
        finally:
            os.close(master)
            os.close(slave)


if __name__ == "__main__":
    unittest.main()
