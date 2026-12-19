# Boot diagnosis and Preboot repair

Completing the nine installation stages means the installer returned from its device operations. Completing the USB image uploads means the reviewed boot sequence was sent. Neither result establishes that SpringBoard started; the actual display and startup log still matter.

The December 18, 2026 attempt ended with backlight and no visible UI. Its `transport-result.json` recorded `uart_log: null`. A later passive UART read contained only NUL bytes, so it did not identify the failed startup stage. Local byte comparisons found the rebuilt kernel, DeviceTree, iBoot, ISP and SEP equal to V58. The installed filesystem layout still differed from the earlier experiment.

## Shared-cache layout

The previous installer excluded the SysOS `System/Library/Caches` directory, linked physical Preboot's OS cache directory to `/System/Library/Caches`, and linked the root `com.apple.dyld` path back to Preboot. Before the early mount wrapper overlays the SysOS volume, those links form a cycle. Layout v2 puts the actual official SysOS cache files in physical Preboot and preserves an old cache-directory symlink as a backup during migration. Matching v1 installation markers can be upgraded without recreating the existing OS/App backups. A v2 complete marker reuses the repaired layout.

This is a reproducible filesystem defect. Fresh device logs are still required to determine whether it caused this particular black screen and whether any later startup problem remains.

## Repair an already installed XR

Use the existing workspace, ticket sources and SSH key. These steps boot maintenance, update Preboot from the existing on-device SysOS/AppOS volumes, and attempt disk boot again. They do not upload the three system DMGs, initialize Data or repeat the role changes.

1. Put the XR in usbliter8 pwned DFU and keep DCSD connected. Boot maintenance with a ticket for the current nonce:

   ```sh
   ./xr26.sh boot-maintenance-candidate --execute --fetch-ticket \
     --capture-serial --serial /dev/cu.usbserial-YOUR-DCSD \
     --loader /path/to/usbliter8ctl
   ```

2. Repair Preboot using the existing source volumes:

   ```sh
   ./xr26.sh prepare-preboot --execute --ssh-key /path/to/the-existing-private-key
   ```

   The shared-cache files are copied locally on the XR. Existing System, SysOS, AppOS and Data contents remain in use. The operation records a complete layout-v2 marker only after cache-path checks succeed.

3. Put the XR in pwned DFU again and capture startup from the beginning:

   ```sh
   ./xr26.sh boot-disk-candidate --execute --fetch-ticket \
     --capture-serial --serial /dev/cu.usbserial-YOUR-DCSD \
     --loader /path/to/usbliter8ctl
   ```

Both boot-only commands fetch/repackage only when `--execute --fetch-ticket` is requested. They use the existing raw source bundles; a new IPSW build is unnecessary. UART logs are written under the workspace's `xr26-inspector/logs/maintenance` or `logs/disk` directory. A recorded kernel panic, dyld error or mount-wrapper line gives a useful failure location; backlight alone does not.

## Findings after the layout-v2 repair

The follow-up disk UART showed both mount phases succeeding, `XR26-System` and `XR26-Data` mounted, a trusted stock launchd cache and early boot completion. The display remained black. Compared with the archived V58 observation, `usermanagerd` launched repeatedly and normal USB enumeration did not appear in the captured interval. The log did not include an explicit `usermanagerd` exit reason or kernel panic. Maintenance read-only inspection found no `com.apple.migration.plist` on the newly seeded XR26-Data volume and no crash logs; the on-disk system also lacked Dropbear, as the mount wrapper reported. These observations motivate the separate generic migration-marker and disk-SSH repair. They do not establish either omission as the sole cause of the black screen.

While the XR is in maintenance USB SSH, `./xr26.sh repair-userland --execute --ssh-key /path/to/existing/rsa-key` installs only a missing reviewed 23A355 migration marker and signed disk SSH tools. It generates a fresh host key on the device and refreshes the local disk TrustCache/raw boot source without reopening the three IPSWs or uploading the system DMGs. The next disk boot must use `boot-disk-candidate --execute --fetch-ticket --capture-serial` so the current nonce and refreshed TrustCache are included. The command does not copy device-specific activation data.

The maintenance follow-up also compared the two launchd disable lists with archived V56 files. The fresh Data volume had only `com.apple.ftp-proxy-embedded=false` in `disabled.plist`; `disabled.501.plist` was absent. `repair-services` backed up the actual state, preserved that unrelated key, and set only `com.apple.biometrickitd.pearl=true` and `com.apple.passd=true` in both lists; camera entries remain absent. Archived V23/V56 tests support this profile, but its effect on the fresh installation is still unverified.

An audit of earlier V19 asset deployment found two more omissions in the fresh tool's asset filter. The official iPad A12 OS contains complete data-only `AGXMetalA12.bundle` and `UB.bundle` packages; only one `g11p` file from each was installed. The repair staged and read back 15 missing files totaling 3,463,629 bytes. It also copied the two reviewed official iPhone 11 N104 EventTimingProfiles into N841 paths (207 bytes), matching the earlier XR compatibility recipe. `repair-assets` sends only this delta. None of these files is an ARM64 CPU Mach-O.

The next disk boot included all repairs and a fresh ticket/TrustCache. Dropbear spawned, root and Data mounted, and launchd reached early boot completion, but the owner still saw backlight without UI. No normal USB enumeration or clear usermanagerd exit reason appeared in the captured interval. Read the current Data volume's userland crash and service records in maintenance before changing activation data or copying device-specific files from an older layout.

That read-only Data inspection located `/logs/usermanagerd.log.0` and `/log/com.apple.xpc.launchd/launchd.log`. One fresh installation reported `LoadAllUserSessions: diskLoadUserSessions failed` because the seeded Data volume lacked the generic `/keybags`, `/Users` and `/PersonaVolumes` directories. The source iPhone 11 OS image's `/private/var` skeleton lacks these paths. `data_prepare` now creates the generic directory layout and fixes `mobile/tmp` before the first boot; `repair-userland` applies the same idempotent repair to an already-created XR26-Data volume. Persona and user-session files remain device-generated.

Archived V17 files show `persona.kb` and `usersession.kb` are nested binary plists with generated user/session UUIDs. Their structure is evidence for diagnosis, not a universal firmware asset. Do not copy archived per-device files or fabricate a keybag from an unknown schema. The successful V49 baseline created the generic directories first and let Apple user-session initialization generate the files.

An archived V17 boot ran a one-instruction `keybagd` compatibility patch and logged `DIAGNOSTICS MODE ENABLED, SKIP INIT` before the Apple `UMD_INIT` task. The current fresh system used stock `keybagd` and logged failures loading `systembag.kb` on the SEP-less Data volume. Current and V17 `usermanagerd` executable/data sections are byte-identical apart from code-signing fields, so the reviewed usermanagerd patch is present. A new optional `repair-keybagd` command rebuilds the exact V17 `0x12EAC` instruction change from the selected 23A355 iPhone 11 OS image (`01010054` to `1f2003d5`), verifies the stock hash and entitlements, signs it, adds its CDHash to the disk TrustCache, and retains a verified `keybagd.orig` on the phone. This is a controlled compatibility trial; the role/layout also differs from V17, so a new UART and Data log are needed to evaluate its effect.

## December 19 live follow-up

The keybagd patch alone did not create a user session. A temporary source-built data-protection stub, mount wrapper and role-0x20 boot candidate reached `UMD_INIT`, but the Data volume still had no persona manifest. The V49 handoff identified five missing generic directories. After creating `keybags`, `PersonaVolumes`, `Users`, `db/UserManagement` and `Logs/CrashReporter` on XR26-Data, a later boot generated `persona.kb` and `usersession.kb` with UID 501. These are device-generated files; no archived keybag was copied.

The temporary components and migration marker were restored. The current APFS checkpoint then showed native encrypted Data at role 0 and unencrypted XR26-Data at role 0x40, so no additional role write was needed. A new-ticket normal boot enumerated as iPhone11,8 on USB; `ideviceinfo -s` returned iOS 26.0.1 (23A355), and disk SSH worked. The display has not reached a usable desktop. Launchd reports repeated SpringBoard `SIGTRAP`; `nanoregistryd` reports `EACCES` for `/var/mobile/Library/Caches`. The current Caches directory is UID/GID 501, mode 0700, and `com.apple.purplebuddy.plist` is absent. The immediate SpringBoard exception remains to be identified.

The V53 BridgeReporting and NanoBackup sources were rebuilt as signed arm64e frameworks and staged in physical Preboot with their CDHashes in a ticketed disk TrustCache. The next live boot still showed nanoregistryd failing to enter Caches before dyld loaded it. Its Caches mode 0700 is the same as the official phone11 OS skeleton; changing that mode alone is not a verified repair. SpringBoard still exited with SIGTRAP. The latest report is a service-level diagnosis, not a confirmed desktop.
