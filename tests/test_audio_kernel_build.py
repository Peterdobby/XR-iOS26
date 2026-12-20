import unittest

from xr26_inspector import kernel_build


class AudioKernelBuildTests(unittest.TestCase):
    def test_v83_to_v85_audio_patch_anchors_and_replacements(self):
        size = max(offset + len(bytes.fromhex(expected))
                   for offset, expected, _ in kernel_build.AUDIO_RUNTIME_PATCHES)
        data = bytearray(size)
        for offset, expected, _ in kernel_build.AUDIO_RUNTIME_PATCHES:
            data[offset:offset + len(bytes.fromhex(expected))] = bytes.fromhex(expected)

        patched = kernel_build._apply(bytes(data), kernel_build.AUDIO_RUNTIME_PATCHES,
                                      "audio fixture")

        for offset, _, replacement in kernel_build.AUDIO_RUNTIME_PATCHES:
            actual = patched[offset:offset + len(bytes.fromhex(replacement))]
            self.assertEqual(actual, bytes.fromhex(replacement))
        self.assertEqual(len(kernel_build.AUDIO_RUNTIME_PATCHES), 10)

    def test_audio_patch_rejects_changed_input_bytes(self):
        offset, _, _ = kernel_build.AUDIO_RUNTIME_PATCHES[0]
        with self.assertRaisesRegex(ValueError, "audio fixture 补丁锚点不符"):
            kernel_build._apply(b"\0" * (offset + 4),
                                (kernel_build.AUDIO_RUNTIME_PATCHES[0],), "audio fixture")


if __name__ == "__main__":
    unittest.main()
