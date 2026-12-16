import subprocess
import unittest
from unittest.mock import patch

from xr26_inspector.ramdisk_deploy import select_usbmux_device


class USBMuxSelectionTests(unittest.TestCase):
    def test_uses_live_usbmux_id_instead_of_fixed_serial(self):
        device = "00008020-001C75C00C79002E"
        with patch("xr26_inspector.ramdisk_deploy.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, device + "\n", "")):
            self.assertEqual(select_usbmux_device(), device)

    def test_refuses_ambiguous_usb_devices(self):
        with patch("xr26_inspector.ramdisk_deploy.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, "device-a\ndevice-b\n", "")):
            with self.assertRaisesRegex(ValueError, "Multiple USB devices"):
                select_usbmux_device()


if __name__ == "__main__":
    unittest.main()
