import hashlib
import unittest

from xr26_inspector.ticket_meta import parse_ticket


def tlv(tag, payload):
    size = len(payload)
    length = bytes((size,)) if size < 128 else b"\x81" + bytes((size,))
    return bytes((tag,)) + length + payload


def property_value(name, tag, value):
    return tlv(0x30, tlv(0x16, name.encode()) + tlv(tag, value))


class TicketMetaTests(unittest.TestCase):
    def test_extracts_xr_target_and_nonce_hash(self):
        nonce = bytes(range(32))
        data = tlv(0x30, b"".join((
            property_value("CHIP", 0x02, (0x8020).to_bytes(2, "big")),
            property_value("BORD", 0x02, b"\x0c"),
            property_value("ECID", 0x02, (123).to_bytes(8, "big")),
            property_value("BNCH", 0x04, nonce),
        )))
        result = parse_ticket(data)
        self.assertEqual((result["CHIP"], result["BORD"], result["ECID"]), (0x8020, 12, 123))
        self.assertEqual(result["apnonce_sha256"], hashlib.sha256(nonce).hexdigest())
        with self.assertRaisesRegex(ValueError, "截断"):
            parse_ticket(data[:-4])


if __name__ == "__main__":
    unittest.main()
