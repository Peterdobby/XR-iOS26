import struct
import subprocess
import unittest
from unittest.mock import patch

from xr26_inspector.apfs_container import ContainerReader
from xr26_inspector.apfs_role import BLOCK_SIZE, fletcher64
from xr26_inspector.system_deploy import USBRemote


def container(xid, *, count=3):
    block = bytearray(BLOCK_SIZE)
    block[32:36] = b"NXSB"
    struct.pack_into("<Q", block, 16, xid)
    struct.pack_into("<I", block, 0x24, BLOCK_SIZE)
    struct.pack_into("<I", block, 0x68, count)
    struct.pack_into("<Q", block, 0x70, 1)
    struct.pack_into("<Q", block, 0, fletcher64(block))
    return bytes(block)


class CheckpointBulkTests(unittest.TestCase):
    def setUp(self):
        corrupt = bytearray(container(100))
        corrupt[128] ^= 1
        self.blocks = {0: container(1), 1: b"\x00" * BLOCK_SIZE, 2: container(2), 3: bytes(corrupt)}

    def test_bulk_and_serial_choose_the_same_valid_latest_checkpoint(self):
        serial = ContainerReader(self.blocks.__getitem__).latest_container()
        with patch("builtins.print"), patch.dict(self.blocks):
            reads = []
            def single(address):
                reads.append(address)
                return self.blocks[address]
            bulk_calls = []
            def bulk(address, count):
                bulk_calls.append((address, count))
                return b"".join(self.blocks[index] for index in range(address, address + count))
            result = ContainerReader(single, bulk).latest_container()
        self.assertEqual(result, serial)
        self.assertEqual(result, self.blocks[2])
        self.assertEqual(reads, [0])
        self.assertEqual(bulk_calls, [(1, 3)])

    def test_bound_remote_bulk_reader_is_discovered_and_every_scan_is_fresh(self):
        blocks = self.blocks
        class Remote:
            calls = 0
            def read_block(self, address):
                return blocks[address]
            def read_blocks(self, address, count):
                self.calls += 1
                return b"".join(blocks[index] for index in range(address, address + count))
        remote = Remote()
        reader = ContainerReader(remote.read_block)
        with patch("builtins.print"):
            self.assertEqual(reader.latest_container(), container(2))
            blocks[1] = container(3)
            self.assertEqual(reader.latest_container(), container(3))
        self.assertEqual(remote.calls, 2)

    def test_truncated_bulk_read_fails_without_silently_using_old_data(self):
        with self.assertRaisesRegex(ValueError, "bulk read is incomplete"):
            ContainerReader(self.blocks.__getitem__, lambda *_: b"short").latest_container()

    def test_unsupported_bulk_callback_retains_serial_compatibility(self):
        def unsupported(*_):
            raise NotImplementedError
        with patch("builtins.print"):
            self.assertEqual(ContainerReader(self.blocks.__getitem__, unsupported).latest_container(), self.blocks[2])


class BulkTransportTests(unittest.TestCase):
    def setUp(self):
        self.remote = object.__new__(USBRemote)
        self.remote.options = []

    def test_native_range_response_is_exact_and_not_cached_between_scans(self):
        first = b"a" * (3 * BLOCK_SIZE)
        second = b"b" * (3 * BLOCK_SIZE)
        with patch("builtins.print"), patch("xr26_inspector.system_deploy.subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0, first, b""),
                subprocess.CompletedProcess([], 0, second, b"")]) as run:
            self.assertEqual(self.remote.read_blocks(5, 3), first)
            self.assertEqual(self.remote.read_blocks(5, 3), second)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args.args[0][-1], "/usr/local/bin/xr26_roleblock read-range 5 3")

    def test_legacy_fallback_groups_ordered_reads_and_only_probes_once(self):
        import re
        chunks = []
        def read_bytes(command, **_):
            start, end = map(int, re.search(r"i=(\d+); while \[ \"\$i\" -lt (\d+)", command).groups())
            chunks.append((start, end))
            return b"".join(bytes([index % 256]) * BLOCK_SIZE for index in range(start, end))
        expected = b"".join(bytes([index]) * BLOCK_SIZE for index in range(10, 45))
        with patch("builtins.print"), patch("xr26_inspector.system_deploy.subprocess.run", return_value=
                subprocess.CompletedProcess([], 2, b"", b"usage: old helper")) as run, patch.object(
                self.remote, "run_bytes", side_effect=read_bytes):
            self.assertEqual(self.remote.read_blocks(10, 35), expected)
            self.assertEqual(self.remote.read_blocks(10, 35), expected)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(chunks, [(10, 26), (26, 42), (42, 45)] * 2)

    def test_native_read_error_and_short_response_do_not_trigger_legacy_fallback(self):
        for result in (subprocess.CompletedProcess([], 3, b"", b"disk read denied"),
                       subprocess.CompletedProcess([], 0, b"short", b"")):
            with self.subTest(result=result), patch("builtins.print"), patch(
                    "xr26_inspector.system_deploy.subprocess.run", return_value=result), patch.object(
                    self.remote, "run_bytes", side_effect=AssertionError("No hidden retry")):
                with self.assertRaises(RuntimeError):
                    self.remote.read_blocks(1, 3)

    def test_short_legacy_batch_and_invalid_ranges_fail(self):
        self.remote._range_supported = False
        with patch("builtins.print"), patch.object(self.remote, "run_bytes", return_value=b"short"):
            with self.assertRaisesRegex(RuntimeError, "grouped read is incomplete"):
                self.remote.read_blocks(1, 3)
        with patch("xr26_inspector.system_deploy.subprocess.run", side_effect=AssertionError("No remote command")):
            for address, count in ((-1, 1), (0, 0), (0, 4097)):
                with self.subTest(address=address, count=count), self.assertRaises(ValueError):
                    self.remote.read_blocks(address, count)
