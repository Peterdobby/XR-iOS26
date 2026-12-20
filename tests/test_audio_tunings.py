import plistlib
import shlex
import unittest

from xr26_inspector import audio_tunings


def binary_plist(**values):
    return plistlib.dumps(values, fmt=plistlib.FMT_BINARY, sort_keys=False)


class FakeRemote:
    def __init__(self, files):
        self.files = dict(files)
        self.commands = []
        self.specs = []
        self.directories = {
            audio_tunings.NATIVE_LIBRARY,
            audio_tunings.NATIVE_LIBRARY + "/AU",
            audio_tunings.NATIVE_LIBRARY + "/VAD",
            audio_tunings.NATIVE_LIBRARY + "/VPV7",
            audio_tunings.NATIVE_SYSTEM + "/N841",
            audio_tunings.NATIVE_SYSTEM + "/N841/AU",
            audio_tunings.NATIVE_SYSTEM + "/IRs/N841",
            audio_tunings.DONOR_LIBRARY + "/AU",
            audio_tunings.DONOR_LIBRARY + "/VPV8",
            "/mnt10/mobile/Library",
        }

    def run(self, command, data=None, timeout=60):
        self.commands.append(command)
        if command.startswith("[ -d "):
            path = shlex.split(command)[2]
            if path not in self.directories:
                raise RuntimeError(f"Missing directory: {path}")
            return ""
        if command.startswith("for entry in "):
            directory = shlex.split(command.split("/*;", 1)[0])[3]
            names = [path[len(directory) + 1:] for path in self.files
                     if path.startswith(directory + "/") and
                     "/" not in path[len(directory) + 1:]]
            return "\n".join(sorted(names))
        if command.startswith("if [ -L "):
            path = shlex.split(command)[3]
            return "FILE" if path in self.files else "MISSING"
        if command.startswith("/usr/local/bin/xr26_fastcopy --sync-tree "):
            _, source, target = shlex.split(command)[1:]
            self.directories.add(target)
            for path, value in list(self.files.items()):
                if path.startswith(source + "/"):
                    self.files[target + path[len(source):]] = value
            return "FASTCOPY_DONE copied=3 errors=0"
        if command.startswith("/bin/mkdir -p "):
            self.directories.update(shlex.split(command)[2:])
            return ""
        if command.startswith("/bin/cat > "):
            self.files[shlex.split(command)[2]] = data
            return ""
        if command.startswith("/usr/sbin/mtree "):
            self.specs.append(data)
            return ""
        raise AssertionError(f"Unexpected remote command: {command}")

    def run_bytes(self, command, timeout=60):
        return self.files[shlex.split(command)[1]]


class AudioTuningTests(unittest.TestCase):
    def fixture(self):
        native = audio_tunings.NATIVE_LIBRARY
        system = audio_tunings.NATIVE_SYSTEM
        donor = audio_tunings.DONOR_LIBRARY
        original = binary_plist(name="n841_back_mic", displayname="N841 Back Mic",
                                nested={"name": "n841 keep nested"})
        remote = FakeRemote({
            native + "/AU/n841_lec.aupreset": binary_plist(name="LECv5"),
            native + "/VAD/n841_back_mic.austrip": original,
            native + "/VAD/n841_back_mic.dspg":
                b"; comment\ngraphName n841_back_mic\nkeep n841 elsewhere\n",
            native + "/VPV7/n841_voice.austrip": binary_plist(name="n841_voice"),
            system + "/IRs/N841/n841_XTCIR_default.ir": b"native impulse response",
            system + "/N841/AU/n841-aumx-3dem-appl.aupreset":
                binary_plist(name="N841 3D emitter"),
            donor + "/AU/n104_new.plist": binary_plist(name="N104 new"),
            donor + "/VPV8/n104_extra.austrip": binary_plist(name="N104 extra"),
            audio_tunings.SYSTEM_LIBRARY + "/VAD/n104_back_mic.austrip":
                binary_plist(name="n841_back_mic", displayname="N841 Back Mic"),
            audio_tunings.AUDIO_PREFERENCE: binary_plist(OtherSetting=True),
        })
        return remote, original

    def test_preserves_xr_tunings_and_repairs_stale_aliases(self):
        remote, original = self.fixture()
        result = audio_tunings.stage(remote)
        system = audio_tunings.SYSTEM_LIBRARY

        self.assertEqual(remote.files[system + "/VAD/n841_back_mic.austrip"], original)
        alias = plistlib.loads(remote.files[system + "/VAD/n104_back_mic.austrip"])
        self.assertEqual(alias["name"], "n104_back_mic")
        self.assertEqual(alias["displayname"], "N104 Back Mic")
        self.assertEqual(alias["nested"], {"name": "n841 keep nested"})
        self.assertEqual(result["alias_repaired"], 1)
        self.assertIn(system + "/VAD/n104_back_mic.austrip.xr26-original", remote.files)
        self.assertEqual(remote.files[system + "/VAD/n104_back_mic.dspg"],
                         b"; comment\ngraphName n104_back_mic\nkeep n841 elsewhere\n")
        self.assertEqual(plistlib.loads(remote.files[system + "/VPV8/n104_voice.austrip"])["name"],
                         "n104_voice")
        self.assertIn(system + "/AU/n104_new.plist", remote.files)
        self.assertIn(system + "/VPV8/n104_extra.austrip", remote.files)
        self.assertIn(audio_tunings.SYSTEM_SYSTEM + "/IRs/N841/n104_XTCIR_default.ir", remote.files)
        system_preset = plistlib.loads(remote.files[
            audio_tunings.SYSTEM_SYSTEM + "/N841/AU/n104-aumx-3dem-appl.aupreset"])
        self.assertEqual(system_preset["name"], "N104 3D emitter")
        pref = plistlib.loads(remote.files[audio_tunings.AUDIO_PREFERENCE])
        self.assertEqual(pref, {"OtherSetting": True, "ProductIDOverride": 46})
        self.assertTrue(any(b"uid=501 gid=501 mode=0644" in spec
                            for spec in remote.specs))
        self.assertTrue(all(spec.startswith(b". type=dir flags=none\n")
                            for spec in remote.specs))
        self.assertTrue(any(b"Preferences type=dir uid=501 gid=501 mode=0755" in spec
                            for spec in remote.specs))

        remote.commands.clear()
        rerun = audio_tunings.stage(remote)
        self.assertEqual(rerun["alias_repaired"], 0)
        self.assertFalse(any(command.startswith("/bin/cat > ") for command in remote.commands))

    def test_invalid_source_stops_before_audio_writes(self):
        remote, _ = self.fixture()
        source = audio_tunings.NATIVE_LIBRARY + "/VAD/n841_back_mic.austrip"
        remote.files[source] = b"broken plist"
        with self.assertRaisesRegex(ValueError, "Invalid XR audio tuning plist"):
            audio_tunings.stage(remote)
        self.assertFalse(any(command.startswith("/bin/cat > ") or "--sync-tree" in command
                             for command in remote.commands))

    def test_invalid_existing_preference_stops_before_audio_writes(self):
        remote, _ = self.fixture()
        remote.files[audio_tunings.AUDIO_PREFERENCE] = b"broken plist"
        with self.assertRaisesRegex(ValueError, "Invalid VirtualAudio preference plist"):
            audio_tunings.stage(remote)
        self.assertFalse(any(command.startswith("/bin/cat > ") or "--sync-tree" in command
                             for command in remote.commands))

    def test_dspg_changes_only_graph_name(self):
        source = b"; n841 comment\ngraphName n841_voice\nparam n841 calibration\n"
        self.assertEqual(audio_tunings.alias_bytes("n841_voice.dspg", source),
                         b"; n841 comment\ngraphName n104_voice\nparam n841 calibration\n")


if __name__ == "__main__":
    unittest.main()
