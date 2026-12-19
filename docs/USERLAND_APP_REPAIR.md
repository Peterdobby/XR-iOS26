# Userland app repair

This is the tested recovery path for an installed XR26 system whose desktop
contains only Phone and Settings after the first Data migration.

The repository does not ship Apple applications, IPSWs, or a Procursus archive.
The operator supplies the official iPhone 11 23A355 OS image and a generic
Procursus bootstrap archive locally.

## Order of operations

1. Verify the mounted iPhone 11 OS image with `app_repair.prepare_source`.
   It requires the 42 official bundles under
   `private/var/staged_system_apps`, checks every `Info.plist`, rejects
   symlinks, and creates an `mtree` SHA-256 specification.
2. In the maintenance ramdisk, copy the staged bundles to
   `XR26-System:/Applications` with `xr26_fastcopy`, then apply the source
   `mtree` specification. This repairs the 0700 bundle tree problem seen in
   the V32 trial while preserving file bytes.
3. Merge the complete generic Procursus tree into Data `/var/jb`. The tested
   tree contains 4,931 regular files and the `prep_bootstrap.sh` runtime.
4. Keep `/var/jb/bin/sh` linked to the stock `/bin/sh`; preserve the original
   Procursus link as `sh.xr26-original`. This is required for the launchd
   bootstrap context used by the successful V32 path.
5. Install `device/xr26_appregister.sh` at
   `/private/var/root/xr26-appregister.sh`. It fixes symlink ownership, waits
   for the user session, runs `prep_bootstrap.sh` and `dpkg`, and then invokes
   `uicache -f -a`.
6. Replace the signed launchd cache with the candidate from
   `launchd_app_repair`. Its detached signature and both CDHashes must be
   merged into the disk TrustCache. Keep the stock cache and every previous
   candidate as separate backups.
7. If migration must be skipped, run `migration_skip.stage` only after the
   reviewed `com.apple.migration.plist` is present. The SpringBoard marker is
   optional and is recorded as a trial; it is not treated as proof that the
   progress screen will disappear.

## Verification

The success gate is the LaunchServices log, not a zero exit code from an SSH
`uicache` process. Confirm all of the following after the next disk boot:

- the launchd wrapper log contains `XR26_LINK_OWNER_EXIT=0`, a successful
  `XR26_DPKG_EXIT`, and `XR26_APPREG_EXIT=0`;
- the log archive contains `SUCCESS Finished rebuilding LS database`;
- every bundle ID from the 42-bundle source manifest has a
  `registered app bundle` record;
- the device screen shows the restored icons.

The tested run registered 42/42 source bundle IDs and produced LaunchServices
records for Calculator, Safari, Maps, Camera, Photos, Messages and Compass.
