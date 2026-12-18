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
