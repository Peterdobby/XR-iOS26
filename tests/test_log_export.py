"""Protocol and source guards for read-only XR unified-log collection."""
from __future__ import annotations

import io
import plistlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from xr26_inspector import log_export_build, log_export_collect


def frame(path: bytes, data: bytes) -> bytes:
    return b"F" + struct.pack("<HQ", len(path), len(data)) + path + data


def stream(*files: tuple[bytes, bytes], trailer_count: int | None = None) -> bytes:
    return (b"XR26LOG1" + b"".join(frame(path, data) for path, data in files)
            + b"E" + struct.pack("<IQ", len(files) if trailer_count is None else trailer_count,
                                  sum(len(data) for _, data in files)))


class LogExportTests(unittest.TestCase):
    def test_checkout_and_packaged_source_match_and_roots_are_fixed(self):
        checkout = Path(__file__).resolve().parents[1] / "device/xr26_log_export.c"
        packaged = Path(log_export_build.__file__).resolve().parent / "device/xr26_log_export.c"
        self.assertEqual(checkout.read_bytes(), packaged.read_bytes())
        source = checkout.read_text()
        self.assertIn('export_root("/private/var/db/diagnostics", "diagnostics")', source)
        self.assertIn('export_root("/private/var/db/uuidtext", "uuidtext")', source)
        self.assertIn("if (argc != 1)", source)
        self.assertIn("O_NOFOLLOW", source)
        self.assertIn("#define COPY_BUFFER_BYTES (16U * 1024U)", source)

    @unittest.skipUnless(shutil.which("clang"), "host clang unavailable")
    def test_c_exporter_streams_a_large_binary_file(self):
        """Compile the real C walker for a temporary root; parse its stdout."""
        source_dir = Path(__file__).resolve().parents[1] / "device"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            diagnostic = root / "diagnostics"
            (diagnostic / "Persist").mkdir(parents=True)
            payload = bytes(range(256)) * 2048 + b"\x00TAIL"  # >32 copy buffers
            (diagnostic / "Persist" / "large.tracev3").write_bytes(payload)
            (diagnostic / "link").symlink_to(root / "outside")
            (root / "outside").write_bytes(b"must not export")
            harness = root / "harness.c"
            harness.write_text(
                '#define main xr26_export_main\n'
                '#include "xr26_log_export.c"\n'
                '#undef main\n'
                'int main(int argc, char **argv) {\n'
                '  if (argc != 2) return 2;\n'
                '  int fd = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW);\n'
                '  if (fd < 0 || send_bytes("XR26LOG1", 8) != 0 ||\n'
                '      walk(fd, "diagnostics", 0) != 0 ||\n'
                '      send_bytes("E", 1) != 0 || send_u32(file_count) != 0 ||\n'
                '      send_u64(total_bytes) != 0) return 1;\n'
                '  close(fd); return 0;\n'
                '}\n')
            executable = root / "harness"
            subprocess.run(["clang", "-O2", "-Wall", "-Wextra", "-Werror", "-I",
                            str(source_dir), str(harness), "-o", str(executable)],
                           check=True, capture_output=True)
            result = subprocess.run([str(executable), str(diagnostic)],
                                    check=True, capture_output=True)
            archive = root / "capture.logarchive"
            report = log_export_collect.extract_archive(io.BytesIO(result.stdout), archive)
            self.assertEqual(report["files"], 1)
            self.assertEqual(report["bytes"], len(payload))
            self.assertEqual((archive / "Persist" / "large.tracev3").read_bytes(), payload)
            self.assertFalse((archive / "link").exists())

    def test_binary_files_become_logarchive_with_exact_sizes(self):
        files = ((b"diagnostics/Persist/0001.tracev3", b"\x00\xffTRACE\x00"),
                 (b"uuidtext/AA/1234", b"abc\x00def"))
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "current.logarchive"
            result = log_export_collect.extract_archive(io.BytesIO(stream(*files)), archive)
            self.assertEqual(result["files"], 2)
            self.assertEqual(result["bytes"], sum(len(data) for _, data in files))
            self.assertEqual((archive / "Persist/0001.tracev3").read_bytes(), files[0][1])
            self.assertEqual((archive / "AA/1234").read_bytes(), files[1][1])
            self.assertEqual(plistlib.loads((archive / "Info.plist").read_bytes()),
                             {"EndOfLog": 0, "OSArchiveVersion": 4, "OSLogVersion": 4})

    def test_duplicate_source_root_markers_are_kept_separately(self):
        files = ((b"diagnostics/.migrated", b""),
                 (b"uuidtext/.migrated", b""))
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "markers.logarchive"
            result = log_export_collect.extract_archive(io.BytesIO(stream(*files)), archive)
            self.assertEqual(result["files"], 2)
            self.assertTrue((archive / "diagnostics/.migrated").is_file())
            self.assertTrue((archive / "uuidtext/.migrated").is_file())

    def test_truncated_stream_leaves_no_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "current.logarchive"
            payload = stream((b"diagnostics/Persist/0001.tracev3", b"abcdef"))
            with self.assertRaisesRegex(ValueError, "Truncated|trailer"):
                log_export_collect.extract_archive(io.BytesIO(payload[:-6]), archive)
            self.assertFalse(archive.exists())
            self.assertFalse(list(Path(temporary).glob(".xr26-log-export-*")))

    def test_path_escape_and_duplicate_rejected(self):
        bad_cases = (
            stream((b"diagnostics/../outside", b"x")),
            stream((b"/private/var/db/diagnostics/Persist/x", b"x")),
            stream((b"other/Persist/x", b"x")),
            stream((b"diagnostics/foo", b"x"), (b"uuidtext/foo", b"y")),
        )
        with tempfile.TemporaryDirectory() as temporary:
            for number, payload in enumerate(bad_cases):
                archive = Path(temporary) / f"case-{number}.logarchive"
                with self.assertRaises(ValueError):
                    log_export_collect.extract_archive(io.BytesIO(payload), archive)
                self.assertFalse(archive.exists())

    def test_trailer_mismatch_and_trailing_bytes_rejected(self):
        valid = stream((b"diagnostics/Persist/x", b"abc"))
        with tempfile.TemporaryDirectory() as temporary:
            for number, payload in enumerate((valid + b"extra", stream(
                    (b"diagnostics/Persist/x", b"abc"), trailer_count=2))):
                archive = Path(temporary) / f"case-{number}.logarchive"
                with self.assertRaisesRegex(ValueError, "trailer"):
                    log_export_collect.extract_archive(io.BytesIO(payload), archive)
                self.assertFalse(archive.exists())

    def test_existing_destination_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "current.logarchive"
            archive.mkdir()
            marker = archive / "keep"
            marker.write_text("unchanged")
            with self.assertRaises(FileExistsError):
                log_export_collect.extract_archive(io.BytesIO(stream()), archive)
            self.assertEqual(marker.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()
