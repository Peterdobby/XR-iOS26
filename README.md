# iOS 26.0.1 for iPhone XR (N841AP)

A local verifier and experimental tethered boot/deployment wrapper for **iOS 26.0.1 (`23A355`)** on
the **A12 iPhone XR** (`iPhone11,8`, `N841AP`), starting from **iOS 18.7.12 (`22H390`)**.
It inventories user-supplied IPSWs and builds the firmware-derived boot inputs locally. On December 18, 2026, a live XR completed the nine installation stages and disk-boot image upload, but remained backlit with no visible UI. A successful end-to-end boot from this fresh installation has not been verified.
The tool currently follows the separate XR26 volume route. Preboot shared-cache, Data migration, launchd service-state, disk SSH and missing GPU/touch data repairs have now been applied to the test phone. A fresh boot still had backlight without UI; the UART shows early userland but repeated `usermanagerd` launches and no normal USB enumeration. See [boot diagnosis and repair](docs/BOOT_DIAGNOSTICS.md).

```sh
git clone https://github.com/Peterdobby/XR-iOS26.git
cd XR-iOS26
./xr26.sh
```

For three locally downloaded official IPSWs, use the two main commands:

```sh
./xr26.sh configure --firmware-dir /path/to/official-ipsws
./xr26.sh make-custom --fetch-ticket
./xr26.sh flash
```

To continue an interrupted installation while the XR is still in the maintenance ramdisk, select **R — Resume Flash** or run `./xr26.sh resume`. This starts execution over the existing USB SSH connection and checks the live XR identity before writing. It skips DFU ticket fetching and maintenance RAM upload. Keep the same workspace, IPSWs and SSH key. A failed SSH connection stops the resume without rebooting the device.

Resume also reuses a volume already mounted from the expected device at its target directory. For example, `/dev/disk1s9 on /mnt9` is reused without another mount command. A different device at the target, a volume mounted elsewhere, or an incompatible read-only mount is reported explicitly.

Resume reuses completed volumes using their device-local installation markers. `F` and `R` reuse the saved firmware, image plan and boot packaging reports from `M`, checking paths and sizes without rescanning gigabytes of local data. Transfer resume uses file sizes from the ramdisk's `mtree`: a complete staged DMG is reused, and `.partial` uploads append only the remaining bytes. Full remote image readback is disabled by default, so changes that preserve file size are not detected. Add `--verify-transfers` to opt in to full SHA-384 readback and partial-prefix verification, for example `./xr26.sh resume --verify-transfers`. A `files_synced` marker lets cleanup resume after tree copy finishes. An old checkpoint without a maintenance candidate fingerprint can use SSH resume.

The per-mount filesystem device number is excluded from persisted cache matching because it can change after a Mac restart or drive remount. `F` and `R` reuse prepared IPSWs by resolved path and byte size; this fast path does not detect same-size content changes. Explicit full verification also compares inode and timestamps before reusing its cached hash and CRC result. Existing six-field checkpoints remain compatible.

APFS checkpoint reads use one `xr26_roleblock read-range` invocation with newly built maintenance ramdisks. Older ramdisks are supported through ordered groups of 16 single-block reads per SSH command. The terminal shows transfer and checkpoint-scan progress; remaining time refers to that scan only. Every scan reads fresh metadata and keeps checksum and transaction selection checks. Data preparation omits the redundant role scan after file copying, and role application shares each fresh before/after scan with its planner, reducing a new Data installation from seven full checkpoint scans to four while retaining write-before hashes, write-after readback and checks on unrelated superblocks. Code changes take effect on a subsequent CLI invocation; an already running installer keeps its loaded code. The native range command additionally requires a newly built and booted maintenance ramdisk.

After upload, tree copying runs locally on the XR. The host displays the helper's output as it arrives and prints elapsed time every 15 seconds when it is silent. Newly built maintenance ramdisks report file counts, copied/skipped MiB and average copy rate about every two seconds between files; metadata already preserved by `copyfile` is repaired only when it differs. Large individual files can delay a device update. There is no extra full-tree scan to obtain a total, so this stage does not promise a percentage or remaining-time estimate. Updating the host does not change an already running copy; the new helper takes effect the next time a maintenance ramdisk is built and booted.

`Finished syncing /mnt9` means the system tree copy returned successfully; later volume cleanup, Data, Preboot, component deployment and disk boot remain separate steps. This route writes new XR26 volumes and retains the native iOS 18 system. Rebooting into iOS 18 after a population-stage failure is consistent with that route and does not mean that nothing was written. An incomplete population attempt records `device_write_attempted: true` and `device_write_performed: null` (unknown), plus its failure, instead of incorrectly claiming no writes occurred.

For temporary APFS images, the host ejects the backing disk from the start of `hdik` output, rather than the parent of its final synthesized APFS volume. Unmounting the filesystem alone does not release a backing DMG on the staging volume; see the [hdik manual](https://keith.github.io/xcode-man-pages/hdik.8.html). Eject errors are only accepted if that backing device has actually disappeared. Completed volume markers survive an unmount failure and are reused after returning to maintenance; `R` requires a live maintenance USB SSH connection, so a device already booted into iOS 18 must boot the maintenance environment again first. This host fix does not require rebuilding the maintenance ramdisk.

Preboot preparation mounts AppOS read-only at the ramdisk's existing `/mnt1` directory. It checks that this directory exists and that its mountpoints are free before mounting any writable volume. It does not create `/tmp/xr26_app` on the read-only ramdisk root. An occupied mountpoint is reported without dismounting its current device. Preboot layout v2 stores actual SysOS shared-cache files in physical Preboot before the early mount wrapper runs, and upgrades matching older markers instead of retaining circular cache links. Completed Data and current-layout Preboot markers are reused by SSH resume.

`transport-result.json` is a mutable record of a boot attempt, not firmware payload. Repackaging excludes it from payload manifests, and validation ignores that exact entry in older manifests. Existing candidates do not need rebuilding when this report changes or is absent; raw boot images and signed containers retain their payload checks.

For an already installed XR that reaches early userspace but does not show the UI, `repair-userland --execute --ssh-key /path/to/existing/rsa-key` prepares a generic Data migration marker and disk SSH access over a live maintenance connection. It refreshes only the disk TrustCache and raw boot source, retaining existing IPSW and installed image data. A fresh pwned-DFU ticket is required on the next `boot-disk-candidate --execute --fetch-ticket --capture-serial`. The marker uses public 23A355 fields and writes only when absent; device activation records are left as found. See [boot diagnosis](docs/BOOT_DIAGNOSTICS.md).

`repair-services --execute --ssh-key /path/to/existing/rsa-key` reconciles the archived V56 camera-on launchd profile on XR26-Data: it preserves unrelated keys, leaves camera services enabled, and disables Pearl biometric and passd services in both system and UID 501 lists. It saves the pre-change bytes privately. `repair-assets --execute --ssh-key /path/to/existing/rsa-key` adds only missing official A12 AGX/UB Metal bundle data and the two reviewed N841 touch timing plists to the installed system. The current repair staged 15 GPU files (3,463,629 bytes) and two timing files (207 bytes), with full readback, without retransmitting the original 210 assets. Both require a live maintenance USB connection. The next live disk boot still did not reach the UI, so further userland diagnosis is required.

For `--fetch-ticket`, put the target XR in usbliter8 pwned DFU first. `make-custom` can also use `--ticket /path/to/current.im4m`. Without a current ticket it builds raw inputs, then `flash` stops before any device write.
The maintenance Dropbear build accepts RSA keys. The CLI reuses a compatible local RSA key or generates one in its private application directory; an explicit `--ssh-key` must point to an unencrypted RSA key.

The GitHub checkout includes macOS host executables for `ipsw`, `img4`, and `tsschecker` in [`bin/`](bin/README.md). The CLI detects them automatically. The pinned `ipsw` universal archive is unpacked into the user's cache on first use. Install the usbliter8 remote app separately for `usbliter8ctl`; `irecovery`, `iproxy`, `ldid`, and Xcode are also required for their respective stages.

Interactive menu order: choose `1` to inspect host tools and free space, `2` to select a **directory** for the workspace and the three IPSWs, then `8` to verify the firmware. Press Enter at an IPSW prompt to accept its displayed path. Paste filesystem paths directly; shell-escaped commas such as `iPhone11\\,8` are also accepted. Choose `M` to build locally. The menu asks for missing `ipsw`/`img4` paths, an SSH private key, and whether to fetch a ticket from the XR in pwned DFU, select a local IM4M, or stop after raw bundle construction. Choosing ticket mode `3` builds raw bundles. To run a no-write `F` preflight, first rerun `M` with ticket mode `1` or `2`. If you choose to execute `F` from raw bundles and fetch a fresh ticket, the CLI now tickets and validates both candidates before starting device stages. `A` exposes individual stages for resume and inspection.

`make-custom` performs local IPSW checks, image extraction, runtime and component builds, early-boot overlay builds, A12 asset staging, stock component extraction, kernel and DeviceTree reconstruction, SSH maintenance ramdisk creation, TrustCache generation, and IMG4 packaging. With a current XR ticket it produces both ticketed candidates without V58 or V12k source packages. The repository distributes only the generic open-source SSH payload and source code. A ticket is never stored in Git. Without a ticket it leaves reproducible raw source bundles and records `boot_candidates_ready: false`. `flash` is a no-write readiness check by default. `flash --execute --loader /path/to/usbliter8ctl` runs the experimental device stages and stops after reboot. Add `--boot-after-install` to prompt for the required pwned DFU and attempt the tethered disk boot in the same invocation. Live installation and upload completed in the latest test; startup to the UI remains unverified.
For DCSD logging, add `--capture-serial --serial /dev/cu.usbserial-...` to the new boot or flash commands. The standard-library recorder saves raw UART bytes and a host-time index under the local workspace. It captured the live maintenance and disk boot traces used in this investigation.

`full --firmware-dir /path/to/official-ipsws --ipsw-tool /path/to/ipsw --img4-tool /path/to/img4 --fetch-ticket --tsschecker /path/to/tsschecker` runs `make-custom` followed by the no-write `flash` preflight. Add `--execute` only when ready for the experimental device stages. The source build needs the three IPSWs, local img4/ipsw tools, a public SSH key, and a current XR ticket.

An already installed iPhone XR can import its verified boot bundle with:

```sh
./xr26.sh adopt --existing-bundle /path/to/xr26-disk-boot-v58
./xr26.sh boot --execute
```

`adopt` verifies the size and SHA-256 of every file listed in an imported bundle's `readback.json`. It remains available for historical external bundles. The source-built candidates generated by `make-custom` are self-contained and use the in-repository transport path.
`audit-boot-lineage` remains a read-only tool for historical source packages. The primary build path is now `source_bootchain` in the `make-custom.json` report.
`install` checks the selected boot package's TrustCache v2 payload. `full` uses the source-built candidate TrustCache and checks all eight signed binaries before any device stage.

`trustcache --ipsw-tool /path/to/ipsw --img4-tool /path/to/img4` generates a separate local TrustCache v2 and IM4P candidate. It verifies the IM4P payload by extracting it again and records the input and output hashes. This command leaves the V58 boot package untouched. A candidate TrustCache is not a bootable package and does not satisfy `install`.
Add `--use-built` to select the eight files built by this CLI. The command checks their build-report hashes before merging CDHashes. The current local candidate contains all eight.

See the [complete CLI guide](docs/XR26_FULL_CLI.md) and [validation status](docs/VALIDATION.md)
for requirements, stage-by-stage use, DFU steps, and current limitations.
The [installation route decision](docs/INSTALL_ROUTE.md) explains why the current code follows the experimentally exercised XR26 volume path even though a full erase is permitted.

## What is included

- `xr26.sh` — top-level interactive launcher (zero third-party Python dependencies)
- `src/xr26_inspector/` — IPSW audit/CRC/SHA-256 resume, offline runtime and component preparation, asset staging, source-derived kernel, DeviceTree and ramdisk builders, ticketed IMG4 assembly, deployment planning, and guarded USB transport.
- `runtime/` — four arm64e Objective-C runtime compatibility sources and a text-only AppleKeyStore symbol stub

The same runtime source files are included as package data for wheel installs. A test checks that the top-level and packaged copies remain byte-identical. An offline wheel build and isolated virtual-environment install were exercised locally, including the `xr26-inspector` entry point and packaged runtime lookup.
A GitHub Actions workflow runs synthetic offline tests and checks that its wheel includes runtime source files without firmware or device-bound binaries. The workflow has not run on GitHub yet.

`./xr26.sh prepare` verifies the three IPSWs and compiles the four runtime libraries into the configured workspace under `xr26-inspector/runtime`. `./xr26.sh build-runtime` performs the same verified compilation step. The build report records source, linker input, toolchain, IPSW and output hashes. Repeated runs reuse matching local outputs. This does not assemble a system image or device boot bundle.

`./xr26.sh build-components --components-source /path/to/four/originals` weak-links and re-signs four locally supplied `.orig` system components. It checks their signing identifiers and preserved entitlements, then writes a build report. The operator must verify each original's provenance from the selected firmware. These newly signed files have new CDHashes.
With `--components-root /path/to/mounted/ipad/os`, the command reads the four originals directly from a mounted iPad OS image. It identifies the backing image via `hdiutil`, hashes it, and compares SHA-384 to the `OS` digest in the selected iPad IPSW's `BuildManifest.plist` before building.

`./xr26.sh stage-assets --ipad-root /path/to/mounted/ipad/system --stage-output /path/to/staging/h11_stage` copies selected A12 data assets and records their hashes.
The command now checks the mounted image SHA-384 against the selected iPad IPSW's `BuildManifest.plist` first. On the current iPad OS image it staged 210 data files, including all 208 paths in the older local staging manifests. It skips ARM64 CPU Mach-O code while preserving GPU Mach-O archives. The command does not mount or decrypt an image.

`./xr26.sh extract-image --image ipad-os` extracts the encrypted OS image from the selected local iPad IPSW, invokes a local `ipsw` binary to decrypt it, and checks the resulting DMG against the BuildManifest SHA-384. `ipad-system`, `phone-os` and the plain-DMG `phone-app` image are also available. The output remains in the local workspace and can be reused. This command does not mount the image.

`make-custom` also runs the source boot builder. It extracts XR iBoot/SEP/ISP inputs, iPad A12 kernel and ramdisk inputs, and iPhone 11 trustcache inputs directly from the selected IPSWs. The donor selector accepts the equivalent iPad A12 boards `j210ap`, `j211ap`, `j217ap` and `j218ap` when their required component digests agree. The builder applies the reviewed A12 compatibility patches, relocates XR display KEXTs from the iPhone 11 kernel, rebuilds XR and maintenance DeviceTrees, injects the repository role helper and generic Dropbear payload, merges TrustCache entries, and verifies every IMG4 payload after repacking. The generated raw bundles are `source-disk-bundle` and `source-maintenance-bundle`; ticketed outputs are `boot-candidate-v59` and `maintenance-candidate-v12o`. These names are compatibility names for the CLI and do not mean that an old V58/V12k package was used.

After a live maintenance upload reached 100% but USB SSH timed out, the source builder was revised to compile and trustcache a USB/SSH initializer, replace the stock restore launch job, and verify root ownership in the final ramdisk. The SSH transport now selects the device ID reported by usbmux. Rerun `M` when you want the latest maintenance image; dry-run `F` can still inspect an older valid candidate, while execute mode uses the candidate currently on disk. The revised ramdisk passed offline readback, while live USB SSH still needs a device retest.

`./xr26.sh prepare-offline --image-path /path/to/verified/ipad-os.dmg` runs IPSW checks, compiles the four runtime libraries, uses a read-only image mount to build the four weak-linked components, and stages A12 data assets. Omit `--image-path` to extract and decrypt the selected iPad IPSW first. A mount created by the command is detached afterward. It does not produce a bootable package or write to a device.
Supplying `--img4-tool` also builds the separate offline TrustCache candidate when an existing boot bundle is configured. `install --use-built` previews the freshly built eight binaries and staged assets against the selected boot bundle. The source-built candidate includes the new CDHashes before any device write.

`./xr26.sh boot-candidate` remains a compatibility command for importing an existing historical bundle. A normal `make-custom` run creates the source-derived candidate directly and the `boot` menu uses it automatically.

`./xr26.sh finalize-candidate --ticket /path/to/same-device-ticket.im4m --img4-tool /path/to/img4` verifies that the supplied ticket matches the source package. It wraps the changed TrustCache payload and checks all nine IMG4 containers by extracting their embedded tickets and payloads. The local candidate remains without `boot.sh`. This command cannot verify that the ticket matches the device's current nonce.
`boot-disk-candidate` checks the finalized source-derived candidate offline. With `--execute --loader /path/to/usbliter8ctl`, it verifies the target DFU identity and current nonce before RAM upload. This execute path has not been run on the phone. A successful transport return still leaves the iOS 26 boot result unknown until a post-boot observation is recorded.
`fetch-ticket --tsschecker /path/to/tsschecker` can request a ticket for the connected XR's current pwned-DFU nonce using the selected local XR IPSW manifest and Apple's TSS service. It verifies CHIP/BORD/ECID/BNCH and stores the device-bound response only in the local workspace. `make-custom --fetch-ticket` uses it before finalizing both candidates. `flash --execute --fetch-ticket` refreshes the maintenance candidate before upload and, with `--boot-after-install`, refreshes the disk candidate after the required DFU re-entry. Apple TSS availability for the selected build is an external prerequisite, and this live fetch path is not device-tested.

`./xr26.sh system-plan --main-image /path/to/iphone11-os.dmg --sys-image /path/to/ipad-systemos.dmg` verifies the three images needed for experimental `XR26-System`, `XR26-SysOS` and `XR26-AppOS` volumes against their selected IPSW manifests. The AppOS image defaults to the earlier `extract-image --image phone-app` output. It records the expected native volumes and marks device layout verification and writes as false. It is a read-only installation plan.

`./xr26.sh volume-check` uses USB SSH in an already booted maintenance environment to read the APFS volume names and DeviceTree identity. It does not mount or write volumes. `install --execute` repeats this check before its first remote mount or file write and requires `XR26-System` to map to `disk1s9`. The current connected phone is not in a verified maintenance SSH state, so this remote check has not been exercised on it.

`./xr26.sh populate-volumes` verifies the three system images and shows the read-only plan by default. Its `--execute` path is experimental and has not been run on the phone. It is limited to creating and filling `XR26-System`, `XR26-SysOS` and `XR26-AppOS` through maintenance SSH, with stream readback hashes, per-volume markers for resume, unmounts and fsck. It does not modify native Preboot or Data roles, install a boot package, or establish a successful iOS 26 boot.
`stage-device-fixes` is a later maintenance step. It copies the XR's own CMCapture N841 resources into N841 and D79 locations, the native ISP AFPP and ISP firmware, optional XR media/audio tuning directories, and initializes the software Keychain markers and master-key directory on the new Data volume. It also removes camera service disable entries when those local plists exist. The command performs a read-only identity and layout check by default; its execute branch has simulated SSH tests only. The 218-file host deployment count excludes these on-device copies and generated Keychain state.
`make-custom` also builds a signed `/sbin/mount` wrapper from repository C source and a one-instruction `usermanagerd` compatibility binary from the verified iPhone 11 OS image. It includes their CDHashes plus the three signed generic disk SSH tools in the disk boot candidate. `stage-boot-overlays` copies these binaries, the SSH tools and XR-native wireless firmware during a fresh `flash` and generates a device-specific SSH host key. The current raw disk source was refreshed with the three SSH hashes; booting it requires fresh ticketing. A fresh `make-custom` now stages the full allowlisted AGX/UB data bundles and N841 timing files from the selected official IPSWs.

`./xr26.sh apfs-role-audit --block-file /path/to/saved-apsb.bin` validates a local APFS superblock backup and reports its volume name, role and encryption flag. It is read-only. The existing V47 backups confirm the native encrypted Data role `0x40` and unencrypted `XR26-Data` role `0x20` before the experimental swap. The CLI does not yet locate or change those roles on a connected device.
The read-only container parser locates volume superblocks and physical block addresses through APFS checkpoints and its object map. It passed synthetic tests and a mounted official iPad OS image test. `volume-check --apfs-raw` uses the maintenance helper to apply that parser to a connected device, then checks raw names against BSD volume nodes. That live path has not been exercised because the phone is currently disconnected.
`plan-data-role --native-data-block /path/to/Data-before.bin --xr26-data-block /path/to/XR26-Data-before.bin` checks the two saved APFS superblocks and produces a byte-limited role transition plan. It specifies promotion of `XR26-Data` before demotion of native `Data`. The old V47 backups pass this check. The plan does not verify current physical addresses or write the phone.
With `--live-role`, the same command instead reads the maintenance environment's current APFS checkpoint and volume blocks, saves byte-exact backups, and identifies whether the role transition is already applied. This branch has simulated tests but has not been run on the disconnected XR. It does not write raw blocks.
`build-role-helper` compiles a new arm64 maintenance helper from repository C source. Its `set` operation accepts only the two reviewed Data-role transitions and requires the live block SHA-256 to equal the host's saved before-block. A native macOS fixture test rejects a wrong hash and confirms a correct synthetic role update. The resulting iOS binary remains in the local workspace and has not been tested on the phone.
`maintenance-candidate` and `finalize-maintenance` remain compatibility commands for historical V12k bundles. The source builder creates the maintenance ramdisk, TrustCache and all eight ticketed containers directly from the selected IPSWs.
`boot-maintenance-candidate` checks all 11 payload and eight ticketed-container hashes without device I/O. With `--execute --loader /path/to/usbliter8ctl`, it is designed to verify the connected XR's DFU identity and current nonce before uploading RAM images through local USB tools. This execute path has not run on the phone; its transport return value cannot establish a successful maintenance boot.
`apply-data-role` requires the hash-guarded helper version, a matching ECID and no mounted internal volumes. It saves and verifies live block backups, then changes `XR26-Data` before native `Data`, checking each after-block and unrelated volume blocks. It can resume after the first change. The device-write path has only simulated SSH tests and has not run on the phone.
`prepare-data` is the preceding stage. Its dry run checks the maintenance device identity and existing XR26 volumes. The execute path first verifies the completed `XR26-System` marker, then creates `XR26-Data` with the observed unencrypted role, seeds it from the iOS 26 Data template, unmounts, runs fsck, and confirms the native Data role is still unchanged. It has simulated tests only. Run `apply-data-role` after this stage and a fresh live readback.

Run `./xr26.sh device` while the phone is booted normally and connected over USB to read its model, iOS version and build. It writes a local `device-baseline.json` with a hash of the device identifier and exits with an error if the expected XR 18.7.12 baseline cannot be confirmed. A paired host is required for this read-only check.

No Apple firmware, signing tickets, or device-bound boot images are included in this repository.
They remain in your local workspace.
See [source and third-party notes](THIRD_PARTY.md) for the migrated runtime source provenance.

## Current limits

- Requires a computer-assisted pwned DFU tethered boot after every restart.
- Built-in CS42L75 speaker/microphone has no driver in the iPad A12 26.0.1 static kernelcache (`codecctl=0`); use Bluetooth or USB/Lightning audio.
- See [validation status](docs/VALIDATION.md) and [source and log audit](docs/END_TO_END_AUDIT.md) for the evidence and missing steps.
