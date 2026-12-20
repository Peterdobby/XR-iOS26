# XR26 Full CLI Guide

## Main commands

For an interrupted installation with a live maintenance ramdisk, use menu `R` or `./xr26.sh resume`. It continues through USB SSH without obtaining a DFU ticket or re-uploading the maintenance ramdisk. The device ECID and N841 identity are checked before writes. Reuse the same workspace and SSH key. Completed volumes are skipped; saved DMGs are reused by size; `.partial` files are appended from the existing byte offset. Local firmware, image and candidate hashes from `M` are reused instead of rescanning files. Full image readback is disabled by default; add `--verify-transfers` to enable SHA-384 and prefix checks. Size-only reuse cannot detect changed bytes when the file size stays the same. If the XR has rebooted out of maintenance, use the regular `F` boot flow first.

`make-custom --firmware-dir /path/to/official-ipsws --ipsw-tool /path/to/ipsw --img4-tool /path/to/img4` builds the kernel, DeviceTrees, SSH maintenance ramdisk, TrustCaches and compatibility content from the three selected IPSWs. Add `--ticket` and `--maintenance-ticket`, or use `--fetch-ticket --tsschecker /path/to/tsschecker` with an XR in pwned DFU, to produce ticketed boot candidates. No V58/V12k source package is required. Without a ticket it records reproducible raw source bundles and `boot_candidates_ready: false`. A later `flash --execute --fetch-ticket` now requests a current ticket, finalizes both raw candidates, and validates them before device stages. No proprietary firmware or ticket is stored in Git.

`flash` verifies the offline candidates, three system images, eight signed binaries, 210 staged assets and the deployment TrustCache without connecting to the device. `flash --execute --loader /path/to/usbliter8ctl` first reads five same-device activation files from native iOS 18 Data into an ECID-bound private workspace backup. The set includes the four requested files and `mobileactivationd_data_ark.plist`, which the XRa1n same-device restore path also uses. It then populates XR26 volumes and restores those files to XR26-Data before the first boot. A missing or unreadable source file stops the flash before volume writes. The five restored files are locked with `uchg`; their parent directories retain `flags=none`. The device reboots at the end. A further pwned DFU and `boot-disk-candidate --execute` are required for tethered iOS 26 boot. Add `--boot-after-install` to perform that last upload after an interactive DFU prompt. The execute path completed its installation stages on the target XR; a current matching device ticket is required at each RAM boot.

Activation backup material is device-specific. Keep `workspace/xr26-inspector/private/activation-records/` on the same Mac and use the same workspace to resume. The repository ignores these records. The restore copies local activation state from the same ECID and does not guarantee server-side activation after an OS change. Details are in [activation record handling](ACTIVATION_RECORDS.md).

Add `--capture-serial --serial /dev/cu.usbserial-...` to record optional 115200-baud DCSD output and timestamps during each new RAM upload. The logger is checked before the first USB upload and stopped afterward. Without this option, no serial device is required.

`full` runs `make-custom` and then `flash` in the same invocation. Its default is an offline build plus a no-write deployment preflight. `full --execute` continues through the same experimental device stages as `flash --execute`.

## Required official IPSWs (local)

1. `iPhone11,8` — iOS 18.7.12 (`22H390`)
2. `iPad11,x` (iPad A12) — iPadOS 26.0.1 (`23A355`)
3. `iPhone12,1` (iPhone 11) — iOS 26.0.1 (`23A355`)

## Stage-by-stage commands

The first commands inspect local firmware. `make-custom` and `full` now produce raw and ticketed candidates from the three IPSWs and repository sources. No stock 18.7.12 to 26.0.1 installation has been verified with this repository. See [source and log audit](END_TO_END_AUDIT.md) for the evidence and remaining limits.

```sh
./xr26.sh env
./xr26.sh configure --firmware-dir /path/to/official-ipsws
./xr26.sh device
./xr26.sh verify
./xr26.sh ramdisk
./xr26.sh install
./xr26.sh boot
```

The last three commands default to a dry run. `--execute` invokes separate local artifacts and may write to a connected device. The dry run does not establish device compatibility or successful installation.

`install --staging-dir /path/to/prepared/files` checks the eight named components and both asset manifests. Optional `--ssh-key` and `--ramdisk-boot` override the local maintenance paths. These options make an existing prepared workspace selectable, but do not build it from the three IPSWs.

When all three IPSWs share a directory, the CLI can reuse a matching local public/private SSH key pair. The source builder uses the repository's generic Dropbear payload and does not require a historical research checkout. For other layouts, supply `--ssh-key`, `--ticket` and tool paths explicitly.

`prepare` compiles the four runtime libraries. If the iPad system image is already mounted, `stage-assets --ipad-root /path/to/mount --stage-output /path/to/staging/h11_stage` copies selected data assets and records hashes.
`stage-assets` now verifies the mounted image's SHA-384 against the selected iPad IPSW manifest before copying. It accepts main OS and System cryptex images. The user still supplies a mounted image path.

`extract-image --image ipad-os --ipsw-tool /path/to/ipsw` extracts and decrypts the selected local OS image, then hashes the DMG against the manifest. The options `ipad-system` and `phone-os` select other encrypted images. `phone-app` extracts the plain AppOS DMG without decryption. Mounting and unmounting are still separate steps.

`prepare-offline --image-path /path/to/decrypted/ipad-os.dmg` performs the local runtime, component and asset build in sequence. If `--image-path` is omitted, it first extracts the iPad OS image from the configured IPSW. It mounts read-only, checks the backing image against the manifest, and detaches mounts it creates. It leaves boot-package construction and device installation unfinished.

`make-custom --img4-tool /path/to/img4 --ticket /path/to/ticket.im4m --maintenance-ticket /path/to/ticket.im4m` is the complete source build. It extracts the selected IPSW boot inputs, reconstructs both kernels and DeviceTrees, builds the SSH maintenance ramdisk, creates both TrustCaches, and verifies the ticketed disk and maintenance containers. Use `--fetch-ticket --tsschecker /path/to/tsschecker` instead of supplying a ticket when the XR is in pwned DFU. The result is ready for the guarded `flash` and `boot` dry-runs.

With a configured existing boot bundle, add `--img4-tool /path/to/img4` to prepare a separate TrustCache candidate for the new binaries. `install --use-built` selects these new binaries and staged assets, then checks their CDHashes against the actual boot bundle. The candidate alone does not satisfy this check.

`boot-candidate` is retained for importing a historical V58-style source bundle. The normal source build creates `source-disk-bundle` and `boot-candidate-v59` directly from the selected IPSWs.

`finalize-candidate --ticket /path/to/ticket.im4m --img4-tool /path/to/img4` rewraps changed payloads and verifies all nine containers. It accepts the source package ticket by default. Add `--fresh-ticket` to replace the ticket in unchanged containers as well, after validating the new ticket targets the same XR. The candidate still needs a current nonce check at boot time.

`boot-disk-candidate` verifies the source-derived ticketed draft offline. `--execute --loader /path/to/usbliter8ctl --irecovery-tool /path/to/irecovery` is guarded by device identity, pwned DFU and nonce checks before RAM upload. The target XR has completed this upload and reached normal iOS 26 USB and SSH; a usable desktop remains unconfirmed.

`fetch-ticket --tsschecker /path/to/tsschecker` requires an XR in usbliter8-pwned DFU. It selects the `n841ap` erase identity from the local XR IPSW, sends the current ECID/ApNonce/SepNonce to Apple's TSS service, and accepts only one ticket whose DER fields match that device and nonce. `make-custom --fetch-ticket` can use this ticket at build time. `flash --execute --fetch-ticket` refreshes the maintenance candidate immediately before RAM upload and optionally refreshes the disk candidate after the user re-enters DFU. The old ICH reference's bundled A12 IM4M is tied to a different board/ECID and is not used here.

`system-plan --main-image /path/to/iphone11-os.dmg --sys-image /path/to/ipad-systemos.dmg --app-image /path/to/iphone11-appos.dmg` verifies all three system images against their respective IPSW manifests and writes a local read-only target-volume plan. It does not inspect or create volumes on the phone.

After the maintenance environment is reachable, `volume-check` reads device identity and APFS names over USB SSH. It requires the native eight volume names on their expected nodes. `install --execute` additionally requires `XR26-System` on `disk1s9` before mounting anything for write. This gate has run on the target XR.

`populate-volumes` plans the first installation stage without device writes. With `--execute`, it creates and fills only three XR26 volumes, preserving native volume contents and positions. It checks the layout before writing, transfers each image, syncs its tree, and records resume markers on the XR26 volumes. The target XR completed this stage and later resumed without retransmitting any of the three completed volumes. Later Preboot and Data-role work is outside this stage.

`apfs-role-audit --block-file /path/to/local-backup.bin` checks the APSB magic and Fletcher-64 checksum, then prints the saved name, role and encryption flag. It does not discover live physical block addresses or change a role.

`volume-check --apfs-raw` also reads the maintenance ramdisk's raw APFS container blocks. It locates volume superblocks through the current checkpoint, validates their checksums, and compares names to the BSD nodes. It requires the ramdisk's `xr26_roleblock read` helper. This read-only path has been exercised on the target XR.

`plan-data-role --native-data-block /path/to/Data-before.bin --xr26-data-block /path/to/XR26-Data-before.bin` creates an offline plan from two 4 KiB local backups. It validates expected names, roles, encryption flags and checksums. It does not write or verify current physical blocks on a device.

`plan-data-role --live-role` reads the current APFS checkpoint and stores byte-exact backups through the maintenance ramdisk's SSH block helper. It performs no role write. This branch has been exercised on the target XR.

`build-role-helper` compiles the hash-guarded arm64 helper. The complete source build embeds it in the maintenance ramdisk and adds its CodeDirectory hashes to TrustCache v1. The legacy `maintenance-candidate` and `finalize-maintenance` commands remain available for historical V12k bundles.

`boot-maintenance-candidate` performs an offline hash and ticket-metadata check. `--execute --loader /path/to/usbliter8ctl --irecovery-tool /path/to/irecovery` additionally requires a single matching pwned-DFU XR and an ApNonce matching the saved ticket before RAM upload. The target XR booted the maintenance environment and served USB SSH.

`apply-data-role` runs a read-only live plan by default. With `--execute`, it requires the helper's version and ECID responses, no mounted internal APFS volumes, fresh byte-exact local backups, and matching before-block hashes. It writes the two roles in order and verifies after-blocks and unrelated volumes. The guarded write and readback ran on the target XR.

`prepare-data` is an earlier maintenance step. The execute branch creates `XR26-Data` only after checking the `XR26-System` completion marker, confirms its nonencrypted `0x20` role, copies `/private/var_template` or `/private/var` from the new system volume, unmounts and checks the new filesystem. This stage completed on the target XR.

For a desktop that still contains only Phone and Settings after migration, use
the post-migration [userland app repair path](USERLAND_APP_REPAIR.md). It is
deliberately separate from the three-volume flash: it verifies and copies the
42 official staged apps, installs the user-supplied generic bootstrap, fixes
the `/var/jb/bin/sh` link, runs a launchd-context registration wrapper and
checks LaunchServices records. `migration_skip.stage` is an optional marker
step and reports that its screen-skipping effect is not guaranteed.

`stage-device-fixes` copies XR-specific camera, ISP and media resources from the phone's native volumes, prepares `CMCapture/D79`, and restores signed Multitouch firmware from the XR's own Preboot. Add `--audio-tunings` to its execute invocation only when using a separately validated audio-capable boot candidate. This opt-in audio step copies native N841 tunings and impulse responses, generates N104 filename aliases while changing internal routing names, fills AU/VPV8 gaps from the official iPhone 11 system, and sets `ProductIDOverride=46` on XR26-Data. Existing stale aliases are backed up and corrected. The step also initializes software Keychain state. It runs after Preboot preparation and before `apply-data-role`. Its default is a read-only identity/layout check. The base step ran on the target XR; the audio step has offline tests but has not run through this CLI on a device.

With the existing maintenance environment connected over USB SSH, run `./xr26.sh stage-device-fixes --audio-tunings --execute` to include the audio data step. Its result is saved to `device-fixes-result.json` in the local workspace.

`stage-boot-overlays` runs in the same interval. It installs the signed mount wrapper and patched `usermanagerd` built from the selected iPhone 11 OS image, then copies XR-native Wi-Fi and optional Bluetooth firmware from the original System volume. It verifies local binary hashes against build reports and their CDHashes against the disk candidate before writing. Its execute branch ran on the target XR.

`trustcache --ipsw-tool /path/to/ipsw --img4-tool /path/to/img4` builds an offline candidate with the currently staged signed components. It does not make the existing boot package ready for installation or boot.

`build-components --components-source /path/to/originals` builds four patched, signed binaries from local `.orig` files. `trustcache --use-built` then uses those four binaries plus the four newly compiled runtime libraries. Both commands record hashes, but the original binary source still needs to be matched against the selected IPSWs.

For a mounted iPad OS image, use `build-components --components-root /path/to/mount`. This verifies the backing image SHA-384 against the selected iPad IPSW's `BuildManifest.plist` before reading the four binaries. The mount must be visible to `hdiutil`.
