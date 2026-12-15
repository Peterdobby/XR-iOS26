import hashlib
import plistlib
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from xr26_inspector import ticket_fetch


class TicketFetchTests(unittest.TestCase):
    def test_dfu_query_checks_xr_identity(self):
        text = ("MODEL: n841ap\nCPID: 0x8020\nBDID: 0x0c\nECID: 0x7b\n"
                "MODE: DFU\nPWND: usbliter8\nNONC: " + "aa" * 32 + "\nSNON: " + "bb" * 20)
        with patch.object(ticket_fetch.subprocess, "check_output", return_value=text):
            result = ticket_fetch.read_dfu(Path("irecovery"))
        self.assertEqual(result["ecid"], 123)
        self.assertEqual(result["nonce_sha256"], hashlib.sha256(bytes.fromhex("aa" * 32)).hexdigest())
        with patch.object(ticket_fetch.subprocess, "check_output", return_value=text.replace("n841ap", "n104ap")):
            with self.assertRaisesRegex(ValueError, "XR"):
                ticket_fetch.read_dfu(Path("irecovery"))

    def test_fetch_writes_only_valid_matching_ticket_and_reuses_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            irecovery = root / "irecovery"
            tsschecker = root / "tsschecker"
            irecovery.write_bytes(b"tool")
            tsschecker.write_bytes(b"tool")
            nonce_hash = hashlib.sha256(bytes.fromhex("aa" * 32)).hexdigest()
            device = {"ecid": 123, "apnonce": "aa" * 32, "sepnonce": "bb" * 20,
                      "nonce_sha256": nonce_hash}
            raw_ticket = b"test-ticket"
            meta = {"ECID": 123, "apnonce_sha256": nonce_hash,
                    "ticket_sha256": hashlib.sha256(raw_ticket).hexdigest()}
            def tss_run(command, **_):
                folder = Path(command[command.index("--save-path") + 1])
                (folder / "ticket.shsh2").write_bytes(plistlib.dumps({"ApImg4Ticket": raw_ticket}))
                return CompletedProcess(command, 0)
            with patch.object(ticket_fetch, "read_dfu", return_value=device), patch.object(
                    ticket_fetch, "_selected_manifest", return_value=b"manifest"), patch.object(
                    ticket_fetch, "parse_ticket", return_value=meta), patch.object(
                    ticket_fetch.subprocess, "run", side_effect=tss_run) as run:
                first = ticket_fetch.fetch({"xr": "xr.ipsw"}, irecovery, tsschecker, root / "tickets")
                second = ticket_fetch.fetch({"xr": "xr.ipsw"}, irecovery, tsschecker, root / "tickets")
            self.assertFalse(first["reused"])
            self.assertTrue(second["reused"])
            self.assertEqual(run.call_count, 1)
            self.assertEqual(Path(first["ticket"]).read_bytes(), raw_ticket)


if __name__ == "__main__":
    unittest.main()
