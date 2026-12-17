import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import cli
from xr26_inspector.cli import ssh_public_key_path
from xr26_inspector.config import save


class CliKeyTests(unittest.TestCase):
    def test_resume_menu_uses_existing_ssh_without_ticket_or_ram_upload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_file = root / "config.json"
            save(config_file, {"workspace": directory,
                **{role: str(root / f"{role}.ipsw") for role in ("xr", "ipad", "phone")}})
            key = root / "key"
            key.write_bytes(b"key fixture")
            with patch.object(cli, "CONFIG", config_file), patch.object(
                    cli, "ssh_private_key_path", return_value=key), patch.object(
                    cli.ticket_fetch, "fetch") as fetch, patch.object(
                    cli.workflow, "make_custom") as build, patch.object(
                    cli.workflow, "flash", return_value={"completed": []}) as flash, patch(
                    "builtins.input", side_effect=["r", "n", "0"]), patch("builtins.print"):
                self.assertEqual(cli.main([]), 0)
            self.assertTrue(flash.call_args.kwargs["execute"])
            self.assertTrue(flash.call_args.kwargs["maintenance_ready"])
            fetch.assert_not_called()
            build.assert_not_called()

    def test_flash_offers_ssh_resume_for_old_checkpoint_without_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_file = root / "config.json"
            save(config_file, {"workspace": directory,
                **{role: str(root / f"{role}.ipsw") for role in ("xr", "ipad", "phone")}})
            save(root / "xr26-inspector/flash-state.json", {"completed": ["maintenance_ram_upload"]})
            key = root / "key"
            key.write_bytes(b"key fixture")
            with patch.object(cli, "CONFIG", config_file), patch.object(
                    cli, "ssh_private_key_path", return_value=key), patch.object(
                    cli.ticket_fetch, "fetch") as fetch, patch.object(
                    cli.workflow, "flash", return_value={"completed": []}) as flash, patch(
                    "builtins.input", side_effect=["f", "y", "y", "n", "0"]) as inputs, patch("builtins.print"):
                self.assertEqual(cli.main([]), 0)
            self.assertTrue(flash.call_args.kwargs["maintenance_ready"])
            self.assertTrue(any("Continue through" in call.args[0] for call in inputs.call_args_list))
            fetch.assert_not_called()

    def test_maintenance_key_rejects_ed25519_and_generates_rsa(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ed25519 = root / "id_ed25519"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ed25519)],
                           check=True, stdout=subprocess.DEVNULL)
            with self.assertRaisesRegex(ValueError, "requires an unencrypted RSA"):
                cli.ssh_private_key_path({"workspace": directory}, ed25519)
            with patch.object(cli, "HOME", root / "app"), patch.object(Path, "home", return_value=root):
                generated = cli.ssh_private_key_path({"workspace": directory}, None)
            self.assertEqual(generated, root / "app/private/maintenance_rsa")
            self.assertTrue(ssh_public_key_path({"workspace": directory}, generated).read_text().startswith("ssh-rsa "))

    def test_flash_fetch_tickets_raw_bundles_before_install(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"workspace": directory, **{role: str(root / f"{role}.ipsw")
                                                  for role in ("xr", "ipad", "phone")}}
            config_file = root / "config.json"
            save(config_file, config)
            save(root / "xr26-inspector/make-custom.json", {
                "offline_prepared": True, "boot_candidates_ready": False,
                "source_bootchain": {"disk_raw": str(root / "disk"),
                                     "maintenance_raw": str(root / "maintenance")}})
            ticket = root / "ticket.im4m"
            ticket.write_bytes(b"ticket fixture")
            tool = root / "tool"
            tool.write_bytes(b"tool fixture")
            order = []
            def finalize(*_):
                order.append("finalize")
            def flash(*_, **__):
                order.append("flash")
                return {"completed": [], "planned_files": 1}
            with patch.object(cli, "CONFIG", config_file), patch.object(
                    cli, "_which", return_value=str(tool)), patch.object(
                    cli, "ssh_private_key_path", return_value=tool), patch.object(
                    cli.ticket_fetch, "fetch", return_value={"ticket": str(ticket)}), patch.object(
                    cli.workflow, "finalize_raw_candidates", side_effect=finalize), patch.object(
                    cli.workflow, "flash", side_effect=flash), patch(
                    "builtins.input", side_effect=["f", "y", "y", "n", "0"]), patch("builtins.print"):
                self.assertEqual(cli.main([]), 0)
            self.assertEqual(order, ["finalize", "flash"])

    def test_menu_make_custom_selects_local_ticket_and_matching_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"workspace": directory, **{role: str(root / f"{role}.ipsw")
                                                  for role in ("xr", "ipad", "phone")}}
            for role in ("xr", "ipad", "phone"):
                (root / f"{role}.ipsw").write_bytes(b"firmware fixture")
            ticket = root / "current.im4m"
            ticket.write_bytes(b"ticket fixture")
            tool = root / "tool"
            tool.write_bytes(b"tool fixture")
            private = root / "key"
            private.write_bytes(b"private key fixture")
            public = root / "key.pub"
            public.write_bytes(b"public key fixture")
            config_file = root / "config.json"
            save(config_file, config)
            result = {"runtime_files": 4, "component_files": 4, "assets": 210,
                      "boot_candidates_ready": True}
            with patch.object(cli, "CONFIG", config_file), patch.object(
                    cli, "_which", return_value=str(tool)), patch.object(
                    cli, "ssh_private_key_path", return_value=private), patch.object(
                    cli, "ssh_public_key_path", return_value=public), patch.object(
                    cli.boot, "resolve_boot_script", side_effect=FileNotFoundError), patch.object(
                    cli.workflow, "make_custom", return_value=result) as built, patch(
                    "builtins.input", side_effect=["m", "2", str(ticket), "0"]), patch("builtins.print"):
                self.assertEqual(cli.main([]), 0)
            self.assertEqual(built.call_args.kwargs["ticket"], ticket.resolve())
            self.assertEqual(built.call_args.kwargs["ssh_public_key"], public)

    def test_derives_public_key_from_private_key(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / "custom_ed25519"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)], check=True,
                           stdout=subprocess.DEVNULL)
            expected = Path(str(private) + ".pub").read_text().strip()
            Path(str(private) + ".pub").unlink()
            output = ssh_public_key_path({"workspace": directory}, private)
            self.assertIsNotNone(output)
            self.assertEqual(output.read_text().strip(), expected)


if __name__ == "__main__":
    unittest.main()
