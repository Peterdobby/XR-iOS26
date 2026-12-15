# Source and device-log audit, 15 December 2026

## Conclusion

The repository does not currently provide a verified install from a stock iPhone XR running iOS 18.7.12. `full` checks IPSW archives, builds four compatibility libraries and counts files in a previously populated workspace. It does not build a system volume, a boot bundle, patched components, or a trust cache. The CLI now derives its default artifact paths from the configured IPSW directory, while still requiring artifacts made by other scripts.

## Evidence reviewed

- `src/xr26_inspector/cli.py` now dispatches `prepare` and `full` to `firmware_audit.audit()` and the four-source `runtime_build.build_runtime()`. `full` also previews staged files. The Mach-O patching, trust-cache and asset staging helpers are still not invoked by those commands, and no system image or boot bundle is assembled.
- `src/xr26_inspector/ramdisk_deploy.py` refers by default to a prebuilt v12k `boot.sh`, a pre-existing SSH key and files under `work/tccd-debug`. This audit added CLI path options and a strict preflight that checks the eight named components, both asset manifests, declared file sizes, and SHA-256 where provided. A complete preflight still does not certify provenance from the selected IPSWs. The deployer writes selected files onto `/mnt9` and does not create or install the system volume.
- `src/xr26_inspector/boot.py` selects a prebuilt `boot.sh`. This audit added strict `readback.json` size and SHA-256 checking for every declared bundle file. The script's exit code still says nothing about successful device boot. The existing V58 `boot.sh` invokes `/Users/peterdobby/Documents/ChatGPT/old_iOS_projects/xr-xs-ios26/research` and `tools/boot_jailbreak_v28.py`, so it does not run on a clean machine with this repository alone.
- `XR-iOS26/logs/ram-tests/xr26-disk-boot-v58/20261214T135451Z/observed-result.json` and `20261215T094043Z/observed-result.json` both say `boot_result: unknown`, `apfs_root_mount: unknown`, `disk_userland: unknown`, `disk_heartbeat: unknown`, and `usb_initialization: unknown`. They record transport completion and observed `launchd` only. `bootx_transport_returncode: 0` is not proof of SpringBoard.
- `XR-iOS26/logs/ram-tests/xr26-role-maintenance-v12k/20261215T093113Z/observed-result.json` records ramdisk mount and diagnostic userland, while SSH remains `unknown` and USB enumeration is separately unverified.
- `XR-iOS26/reports/xr26-volume-layout-readiness.json` is a preparation report with `current_installed_version: 18.3`. It cannot establish a migration from 18.7.12. `XR-iOS26/reports/xr26-userland-repair-progress.json` documents observations from older V24–V27 packages and a remaining application registration problem. These reports do not establish V58 or V59 end-to-end success.
- On 15 December 2026 a read-only USB inventory listed one device, but `ideviceinfo` returned `Invalid HostID (-21)` for version and build queries. This does not establish its current installed version. No pairing or device write was attempted during this audit.

The new `device` command records a read-only normal-mode baseline in `device-baseline.json` and exits nonzero if the XR 18.7.12 build cannot be confirmed. The current connected device still fails that check because of `Invalid HostID`. This check does not substitute for a post-install device readback.

## Missing integration and verification

1. A reproducible builder must derive the system image and boot bundle from the selected three IPSWs and detected device state. The CLI now builds four local runtime libraries but has no path from `configure` to a newly built system image and boot bundle.
2. The Prepare command now verifies IPSWs, builds four runtime libraries and records source and output hashes. `stage-assets` can stage data from an already mounted iPad system root, but its provenance from the selected IPSW remains unverified. Mach-O component patching, image extraction and trust-cache packaging still need reproducible CLI integration and output checks.
3. The deployment command needs a provenance-bearing artifact manifest and device identity and volume-layout checks before any write. The new local preflight closes the missing-file gap for its current input set, but cannot tie those files to the configured IPSWs or identify a connected device.
4. Preservation of the original system, Preboot, Baseband, FDR and hardware calibration data needs a device readback and a restore test. Current evidence does not demonstrate these guarantees from a stock 18.7.12 baseline.
5. A new end-to-end device trial must record the starting build, installation steps, post-write file verification, boot stages and a post-boot build and functionality readback. V58's current `unknown` fields leave boot success unresolved.
6. Repository release hygiene needs a tracked source snapshot, tests covering the actual build and deployment path, and a clean-machine run. The previous `.gitignore` hid the launcher, docs, runtime sources and license from Git. This audit changes it so these files can be tracked. The repository has no commits yet.
7. The V58 boot package is derived from V57. Its builder lives in a separate local project and copies files from V57 before changing DeviceTree. A fresh installation needs the underlying build chain and a portable boot launcher in this repository. Copying only V58's `boot.sh` leaves an absolute dependency on the author's machine.

The inspected builder chain continues from V58 through V57, V56, V55, V54, V53, V52, V51 and V50 to V49. It is a sequence of revisions of existing local packages, not a builder that starts with the three selected IPSWs. `ram_boot.py` additionally imports `storage.py`, `prepare_ram_tests.py`, and device ticket handling from the separate project. Replacing its absolute paths alone would leave these dependencies unresolved.

The [6sp-iOS-16 reference](https://github.com/Peterdobby/6sp-iOS-16) has a top-level launcher and staged CLI guide. Its README describes a builder and installer for a different device. Similar command names and menu layout alone do not establish equivalent build coverage for this XR project.
