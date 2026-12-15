# Installation route decision

The owner permits erasing the phone and changing native APFS metadata if needed. This removes the original preservation constraint. It does not establish that an erase restore to iOS 26.0.1 works on iPhone XR.

The current implementation follows the experimentally exercised volume route. The V41 device log records a clean 18.7.12 baseline, creation of `XR26-System`, `XR26-SysOS` and `XR26-AppOS`, and transfer of the donor system tree. Later V47 work added an unencrypted `XR26-Data` volume and changed the native Data role. V58 boot observations still have `boot_result: unknown`. The new CLI implements the first volume-population stage with a simulated SSH test and local image checks. It does not yet perform the later role change, Preboot preparation or a verified boot.

The local XRa1n `run_restore.py` is an erase-restore workflow for the 18.7.12 XR baseline. Its pinned profile and BuildManifest checks target `22H390`. It does not restore a bootable iOS 26.0.1 system to the XR. It also invokes host tools such as `lsusb` that are not a ready macOS CLI integration. A new full-erase iOS 26 route would require its own device-tested restore and recovery design.

The old V47 role editor's host-side APFS parser comes from a separate Refract checkout, and its ramdisk helper restricts the native Data change to one hard-coded physical block on the test phone. This repository now includes an independent read-only APFS checkpoint and volume locator, tested on a local iPad OS container. It also builds a new source-only maintenance helper that requires an exact before-block SHA-256 and allows only the reviewed Data-role transitions. The host fixture passed, but the new helper has not been trustcached into a ramdisk or exercised on the XR. No untested physical block address will be applied by the CLI.

The next end-to-end gate is a live maintenance-environment readback on the target XR, followed by a reviewed role/Preboot implementation and a current-ticket boot package. The device is not currently enumerated, so that gate remains open. Device writes and a final iOS 26 boot have not been exercised with this repository.
